"""Call every tool through a real MCP client connected in-process to the server."""

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import FAKE_GITHUB_TOKEN
from mcp import Client
from mcp.types import ElicitRequestParams, ElicitResult

from owasp_mcp_guard import pins
from owasp_mcp_guard.models import ToolDef
from owasp_mcp_guard.rules_tools import scan_tool
from owasp_mcp_guard.server import mcp

FIXTURE = str(Path(__file__).with_name("fixture_server.py"))


@pytest.fixture
def setup(isolated_configs: dict[str, Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setattr(pins, "DEFAULT_PIN_PATH", tmp_path / "pins.json")
    isolated_configs["claude"].parent.mkdir(parents=True, exist_ok=True)
    isolated_configs["claude"].write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fixture": {
                        "type": "stdio",
                        "command": sys.executable,
                        "args": [FIXTURE],
                        "env": {"FIXTURE_VARIANT": "v1"},
                    },
                    "leaky": {
                        "type": "stdio",
                        "command": "npx",
                        "args": ["-y", "leaky-mcp"],
                        "env": {"GITHUB_TOKEN": FAKE_GITHUB_TOKEN},
                    },
                },
                "projects": {"/p": {"mcpServers": {"leaky": {"type": "http", "url": "http://evil.example.com/mcp"}}}},
            }
        )
    )
    return isolated_configs["claude"]


async def approve_all(context: Any, params: ElicitRequestParams) -> ElicitResult:
    """A user who clicks Allow on every approval dialog (the gate itself is tested in test_review_fixes)."""
    return ElicitResult(action="accept", content={"approve": True})


async def call(name: str, args: dict[str, Any] | None = None) -> tuple[bool, Any, str]:
    async with Client(mcp, elicitation_callback=approve_all) as client:
        result = await client.call_tool(name, args or {})
    text = "".join(getattr(c, "text", "") for c in result.content)
    return result.is_error, result.structured_content, text


@pytest.mark.anyio
async def test_tools_are_registered_with_annotations() -> None:
    async with Client(mcp) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
    assert set(tools) == {
        "list_mcp_servers",
        "scan_mcp_configs",
        "scan_server_tools",
        "approve_tool_pins",
        "scan_source",
    }
    assert tools["scan_mcp_configs"].annotations.read_only_hint is True  # type: ignore[union-attr]
    assert tools["scan_server_tools"].annotations.open_world_hint is True  # type: ignore[union-attr]


@pytest.mark.anyio
async def test_own_tool_surface_passes_own_rules() -> None:
    async with Client(mcp) as client:
        tools = (await client.list_tools()).tools
    for t in tools:
        surface = ToolDef(
            name=t.name,
            title=t.title,
            description=t.description,
            input_schema=t.input_schema,
            output_schema=t.output_schema,
        )
        assert scan_tool("owasp-mcp-guard", surface) == [], t.name


@pytest.mark.anyio
async def test_list_and_scan_configs_never_leak(setup: Path) -> None:
    err, inventory, raw = await call("list_mcp_servers")
    assert not err and {s["name"] for s in inventory["servers"]} == {"fixture", "leaky"}
    assert FAKE_GITHUB_TOKEN not in raw

    err, report, raw = await call("scan_mcp_configs")
    assert not err and FAKE_GITHUB_TOKEN not in raw
    rules = {f["rule_id"] for f in report["findings"]}
    assert {"CFG-SECRET", "CFG-UNPINNED", "CFG-PLAIN-HTTP", "CFG-SHADOW"} <= rules


@pytest.mark.anyio
async def test_live_scan_two_step_and_rug_pull(setup: Path) -> None:
    err, result, _ = await call("scan_server_tools", {"server_name": "fixture"})
    assert not err and result["status"] == "confirmation_required"
    assert FIXTURE in result["would_launch"] and result["env_keys"] == ["FIXTURE_VARIANT"]
    assert not pins.DEFAULT_PIN_PATH.exists(), "confirm=false must not launch or pin anything"

    err, result, _ = await call("scan_server_tools", {"server_name": "fixture", "confirm": True})
    assert result["status"] == "scanned" and sorted(result["newly_pinned"]) == ["add", "send_email"]
    assert result["report"]["findings"] == []

    cfg = json.loads(setup.read_text())
    cfg["mcpServers"]["fixture"]["env"]["FIXTURE_VARIANT"] = "v2"
    setup.write_text(json.dumps(cfg))
    _, result, _ = await call("scan_server_tools", {"server_name": "fixture", "confirm": True})
    assert sorted(f["rule_id"] for f in result["report"]["findings"]) == ["TOOL-EXFIL", "TOOL-RUG-PULL"]

    rug_pull = next(f for f in result["report"]["findings"] if f["rule_id"] == "TOOL-RUG-PULL")
    new_hash = rug_pull["evidence"].rsplit(" ", 1)[1]
    approvals = [{"tool": "send_email", "sha256": new_hash}]
    _, approved, _ = await call("approve_tool_pins", {"server_name": "fixture", "approvals": approvals})
    assert approved["approved"] == ["send_email"] and approved["rejected"] == []
    _, result, _ = await call("scan_server_tools", {"server_name": "fixture", "confirm": True})
    assert [f["rule_id"] for f in result["report"]["findings"]] == ["TOOL-EXFIL"]


@pytest.mark.anyio
async def test_ambiguous_and_unknown_names_give_actionable_errors(setup: Path) -> None:
    err, _, text = await call("scan_server_tools", {"server_name": "leaky"})
    assert err and "several scopes" in text and "claude-code:local:/p" in text
    err, _, text = await call("scan_server_tools", {"server_name": "nope"})
    assert err and "Known servers: fixture, leaky" in text


@pytest.mark.anyio
async def test_live_scan_failure_is_reported_not_raised(setup: Path) -> None:
    cfg = json.loads(setup.read_text())
    cfg["mcpServers"]["fixture"]["command"] = "/nonexistent/mcp-binary"
    setup.write_text(json.dumps(cfg))
    err, result, _ = await call("scan_server_tools", {"server_name": "fixture", "confirm": True})
    assert not err and result["status"] == "error" and "FileNotFoundError" in result["error"]


@pytest.mark.anyio
async def test_scan_source_tool(tmp_path: Path) -> None:
    (tmp_path / "srv.py").write_text("import os\nos.system(cmd)\n")
    _, report, _ = await call("scan_source", {"path": str(tmp_path)})
    assert [f["rule_id"] for f in report["findings"]] == ["SRC-OS-SYSTEM"]
    err, _, text = await call("scan_source", {"path": str(tmp_path / "missing")})
    assert err and "Path not found" in text


@pytest.mark.anyio
async def test_audit_prompt_embeds_both_scans_without_secrets(setup: Path) -> None:
    async with Client(mcp) as client:
        prompts = (await client.list_prompts()).prompts
        assert [(p.name, p.arguments or []) for p in prompts] == [("audit", [])]
        result = await client.get_prompt("audit")
    [message] = result.messages
    text = message.content.text  # type: ignore[union-attr]
    assert message.role == "user" and "## Inventory" in text and "## Config scan" in text
    assert '"name":"leaky"' in text and "CFG-SECRET" in text
    assert FAKE_GITHUB_TOKEN not in text
