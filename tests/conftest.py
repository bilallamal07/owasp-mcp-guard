import json
from pathlib import Path
from typing import Any

import pytest

from owasp_mcp_guard import configs

# Built at runtime so no token-shaped literal is ever committed.
FAKE_GITHUB_TOKEN = "ghp_" + "A1b2C3d4" * 5
FAKE_OPENAI_KEY = "sk-" + "x9Y8z7W6" * 4


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def write_json(tmp_path: Path) -> Any:
    def _write(name: str, data: dict[str, Any]) -> Path:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        path.chmod(0o600)
        return path

    return _write


@pytest.fixture
def isolated_configs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Path]:
    """Point config discovery at tmp files instead of the real ~/.claude.json etc."""
    claude = tmp_path / "home" / ".claude.json"
    desktop = tmp_path / "home" / "claude_desktop_config.json"
    monkeypatch.setattr(configs, "CLAUDE_CODE_CONFIG", claude)
    monkeypatch.setattr(configs, "DEFAULT_CONFIGS", {claude: "claude-code", desktop: "claude-desktop"})
    return {"claude": claude, "desktop": desktop}
