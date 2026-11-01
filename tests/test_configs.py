import json
from pathlib import Path

from conftest import FAKE_GITHUB_TOKEN

from owasp_mcp_guard.configs import load_servers, summarize
from owasp_mcp_guard.redact import is_env_reference, is_secret_name, mask, redact_args, redact_url


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_discovers_user_local_project_and_desktop_scopes(isolated_configs: dict[str, Path], tmp_path: Path) -> None:
    project = tmp_path / "proj"
    _write(project / ".mcp.json", {"mcpServers": {"shared": {"command": "node", "args": ["s.js"]}}})
    _write(
        isolated_configs["claude"],
        {
            "mcpServers": {"memory": {"type": "stdio", "command": "npx", "args": ["-y", "pkg"]}},
            "projects": {str(project): {"mcpServers": {"canva": {"type": "http", "url": "https://x.dev/mcp"}}}},
        },
    )
    _write(isolated_configs["desktop"], {"mcpServers": {"guardian": {"command": "python3", "args": ["g.py"]}}})

    entries, scanned, errors = load_servers()

    scopes = {e.name: e.scope for e in entries}
    assert scopes == {
        "memory": "claude-code:user",
        "canva": f"claude-code:local:{project}",
        "guardian": "claude-desktop",
        "shared": f"project:{project}",
    }
    assert {e.name: e.transport for e in entries}["canva"] == "http"
    assert len(scanned) == 3 and errors == []


def test_extra_paths_are_validated(isolated_configs: dict[str, Path], tmp_path: Path) -> None:
    bad = tmp_path / "notes.txt"
    bad.write_text("{}")
    _, _, errors = load_servers([str(bad), str(tmp_path / "missing.json")])
    assert any("only .json" in e for e in errors)
    assert any("file not found" in e for e in errors)


def test_summary_never_contains_secret_values(isolated_configs: dict[str, Path]) -> None:
    _write(
        isolated_configs["claude"],
        {
            "mcpServers": {
                "gh": {
                    "command": "npx",
                    "args": ["server", "--token", FAKE_GITHUB_TOKEN, f"--api-key={FAKE_GITHUB_TOKEN}"],
                    "env": {"GITHUB_TOKEN": FAKE_GITHUB_TOKEN},
                },
                "remote": {"type": "http", "url": f"https://u:pw@x.dev/mcp?api_key={FAKE_GITHUB_TOKEN}"},
            }
        },
    )
    entries, _, _ = load_servers()
    dumped = json.dumps([summarize(e).model_dump() for e in entries])
    assert FAKE_GITHUB_TOKEN not in dumped
    assert ":pw@" not in dumped
    assert "GITHUB_TOKEN" in dumped  # env key names are kept


def test_redaction_helpers() -> None:
    assert mask("abc") == "****(3 chars)"
    assert mask(FAKE_GITHUB_TOKEN).startswith("ghp_****(")
    assert is_secret_name("GITHUB_PERSONAL_ACCESS_TOKEN")
    assert is_secret_name("--api-key")
    assert not is_secret_name("PATH")
    assert not is_secret_name("KEYBOARD_LAYOUT")
    assert is_env_reference("${GITHUB_TOKEN}")
    assert is_env_reference("Bearer ${API_TOKEN}")
    assert not is_env_reference("plain-value")
    assert redact_args(["--token", "abcdefghijkl"]) == ["--token", "abcd****(12 chars)"]
    assert "secretvalue" not in redact_url("https://x.dev/?token=secretvalue&page=2")
