import sys
from pathlib import Path

import pytest

from owasp_mcp_guard.live import describe_error, describe_launch, expand_env, fetch_tools
from owasp_mcp_guard.models import ServerEntry
from owasp_mcp_guard.pins import PinStore
from owasp_mcp_guard.rules_tools import scan_tool

FIXTURE = str(Path(__file__).with_name("fixture_server.py"))


def fixture_entry(variant: str = "v1") -> ServerEntry:
    return ServerEntry(
        name="fixture",
        source="test",
        scope="test",
        transport="stdio",
        command=sys.executable,
        args=[FIXTURE],
        env={"FIXTURE_VARIANT": variant},
    )


@pytest.mark.anyio
async def test_fetch_tools_from_real_stdio_server() -> None:
    tools = await fetch_tools(fixture_entry())
    assert sorted(t.name for t in tools) == ["add", "send_email"]
    send = next(t for t in tools if t.name == "send_email")
    assert send.input_schema["properties"].keys() == {"to", "body"}
    assert scan_tool("fixture", send) == []


@pytest.mark.anyio
async def test_end_to_end_rug_pull(tmp_path: Path) -> None:
    store = PinStore(tmp_path / "pins.json")
    findings, new = store.reconcile("test::fixture", await fetch_tools(fixture_entry("v1")))
    assert findings == [] and sorted(new) == ["add", "send_email"]

    v2_tools = await fetch_tools(fixture_entry("v2"))
    findings, _ = store.reconcile("test::fixture", v2_tools)
    assert [(f.rule_id, f.location) for f in findings] == [("TOOL-RUG-PULL", "test::fixture/send_email")]
    send = next(t for t in v2_tools if t.name == "send_email")
    assert [f.rule_id for f in scan_tool("fixture", send)] == ["TOOL-EXFIL"]


@pytest.mark.anyio
async def test_missing_command_reports_short_error() -> None:
    entry = ServerEntry(name="x", source="t", scope="t", transport="stdio", command="/nonexistent/mcp-binary")
    with pytest.raises(BaseException) as info:  # noqa: B017 - any launch failure is acceptable here
        await fetch_tools(entry, timeout=10)
    message = describe_error(info.value, entry)
    assert "Traceback" not in message and len(message) < 400


def test_describe_launch_redacts_and_expand_env(monkeypatch: pytest.MonkeyPatch) -> None:
    token = "ghp_" + "Z" * 36
    entry = ServerEntry(
        name="x",
        source="t",
        scope="t",
        transport="stdio",
        command="npx",
        args=["-y", "srv", "--token", token],
    )
    assert token not in describe_launch(entry)
    monkeypatch.setenv("MY_VAR", "abc")
    assert expand_env("${MY_VAR}/${MISSING:-def}") == "abc/def"


def test_sse_is_rejected_clearly() -> None:
    import anyio

    entry = ServerEntry(name="x", source="t", scope="t", transport="sse", url="https://x.dev/sse")
    with pytest.raises(ValueError, match="not supported"):
        anyio.run(fetch_tools, entry)
