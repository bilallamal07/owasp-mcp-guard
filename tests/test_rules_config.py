import json
from pathlib import Path

from conftest import FAKE_GITHUB_TOKEN, FAKE_OPENAI_KEY

from owasp_mcp_guard.models import ServerEntry
from owasp_mcp_guard.rules_config import scan_entries


def entry(name: str = "s", **kw: object) -> ServerEntry:
    defaults: dict[str, object] = {"source": "/tmp/c.json", "scope": "claude-code:user", "transport": "stdio"}
    return ServerEntry(name=name, **{**defaults, **kw})  # type: ignore[arg-type]


def rules(entries: list[ServerEntry]) -> list[str]:
    return sorted(f.rule_id for f in scan_entries(entries))


def test_clean_config_has_no_findings() -> None:
    clean = entry(
        command="npx",
        args=["-y", "@modelcontextprotocol/server-memory@2025.8.4"],
        env={"GITHUB_TOKEN": "${GITHUB_TOKEN}", "LOG_LEVEL": "debug", "KEY_FILE": "/etc/key.pem"},
    )
    remote = entry(
        "r",
        transport="http",
        url="https://mcp.example.com/mcp",
        headers={"Authorization": "Bearer ${API_TOKEN}"},
    )
    assert rules([clean, remote]) == []


def test_secret_in_env_header_args_and_url() -> None:
    e = entry(
        command="node",
        args=["s.js", "--api-key", "hunter2hunter2", FAKE_OPENAI_KEY],
        env={"GITHUB_PERSONAL_ACCESS_TOKEN": FAKE_GITHUB_TOKEN},
    )
    r = entry(
        "r",
        transport="http",
        url="https://x.dev/mcp?token=abcdefgh12345",  # gitleaks:allow - fake test value
        headers={"Authorization": "Bearer abcdefghijkl"},
    )
    findings = [f for f in scan_entries([e, r]) if f.rule_id == "CFG-SECRET"]
    assert len(findings) == 5
    dumped = json.dumps([f.model_dump() for f in findings])
    for raw in (FAKE_GITHUB_TOKEN, FAKE_OPENAI_KEY, "hunter2hunter2", "abcdefgh12345", "abcdefghijkl"):
        assert raw not in dumped
    assert all(f.owasp_id == "MCP01" for f in findings)


def test_perms_flagged_only_when_file_holds_secrets(tmp_path: Path) -> None:
    cfg = tmp_path / "c.json"
    cfg.write_text("{}")
    cfg.chmod(0o644)
    secret = entry(source=str(cfg), command="node", env={"API_TOKEN": FAKE_GITHUB_TOKEN})
    assert "CFG-PERMS" in rules([secret])
    assert "CFG-PERMS" not in rules([entry(source=str(cfg), command="node")])


def test_transport_rules() -> None:
    assert rules([entry(transport="http", url="http://mcp.example.com/mcp")]) == ["CFG-PLAIN-HTTP"]
    assert rules([entry(transport="http", url="http://localhost:5678/mcp")]) == []
    assert rules([entry(transport="http", url="https://mcp.example.com/mcp")]) == ["CFG-NO-VISIBLE-AUTH"]


def test_unpinned_packages() -> None:
    unpinned = [
        entry("a", command="npx", args=["-y", "@playwright/mcp"]),
        entry("b", command="npx", args=["-y", "@playwright/mcp@latest"]),
        entry("c", command="uvx", args=["mcp-server-fetch"]),
        entry(
            "d",
            command="docker",
            args=["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/github/github-mcp-server"],
        ),
    ]
    pinned = [
        entry("e", command="npx", args=["-y", "@playwright/mcp@0.0.41"]),
        entry("f", command="uvx", args=["mcp-server-fetch==2025.4.7"]),
        entry("g", command="docker", args=["run", "-i", "ghcr.io/github/github-mcp-server:v0.20.1"]),
        entry("h", command="node", args=["server.js"]),
    ]
    assert rules(unpinned) == ["CFG-UNPINNED"] * 4
    assert rules(pinned) == []


def test_unpinned_package_behind_a_wrapper_command() -> None:
    keychain = str(Path.home() / ".local/bin/mcp-keychain-env")
    unpinned = [
        entry("a", command=keychain, args=["PERPLEXITY_API_KEY", "npx", "-y", "server-perplexity-ask"]),
        entry("b", command="env", args=["FOO=1", "uvx", "mcp-server-fetch"]),
        entry("c", command="/usr/bin/env", args=["docker", "run", "-i", "ghcr.io/github/github-mcp-server"]),
    ]
    pinned = [
        entry("d", command=keychain, args=["PERPLEXITY_API_KEY", "npx", "-y", "server-perplexity-ask@0.1.3"]),
        entry("e", command="env", args=["FOO=1", "uvx", "mcp-server-fetch==2025.4.7"]),
    ]
    assert rules(unpinned) == ["CFG-UNPINNED"] * 3
    assert [f.evidence for f in scan_entries(unpinned[:1])] == ["npx server-perplexity-ask"]
    assert rules(pinned) == []


def test_shell_and_broad_fs() -> None:
    assert rules([entry(command="/bin/bash", args=["-c", "npx foo | tee log"])]) == ["CFG-SHELL"]
    fs = entry(command="npx", args=["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/Users/"])
    assert rules([fs]) == ["CFG-BROAD-FS"]
    narrow = entry(command="npx", args=["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/Users/me/proj"])
    assert rules([narrow]) == []


def test_shadow_definitions() -> None:
    same = [
        entry("canva", scope=f"p{i}", transport="http", url="https://mcp.canva.com/mcp", headers={"X": "${Y}"})
        for i in range(3)
    ]
    assert rules(same) == []
    different = [
        entry("n8n", command="node", args=["a.js"]),
        entry("n8n", scope="p", command="node", args=["b.js"]),
    ]
    assert rules(different) == ["CFG-SHADOW"]
