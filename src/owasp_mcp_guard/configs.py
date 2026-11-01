"""Find and parse MCP client config files into ServerEntry records. Read-only."""

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from owasp_mcp_guard.models import ServerEntry, ServerSummary
from owasp_mcp_guard.redact import redact_args, redact_url

HOME = Path.home()
CLAUDE_CODE_CONFIG = HOME / ".claude.json"
DEFAULT_CONFIGS: dict[Path, str] = {
    CLAUDE_CODE_CONFIG: "claude-code",
    HOME / "Library/Application Support/Claude/claude_desktop_config.json": "claude-desktop",
    HOME / ".cursor/mcp.json": "cursor",
}


class RawServer(BaseModel):
    """One server block as written in a client config. Numbers are accepted where strings are expected."""

    model_config = ConfigDict(extra="ignore", coerce_numbers_to_str=True)

    type: str | None = None
    transport: str | None = None
    command: str | None = None
    args: list[str] | None = None
    url: str | None = None
    env: dict[str, str] | None = None
    headers: dict[str, str] | None = None


def is_readable_file(path: Path) -> bool:
    """Path.is_file() raises on EACCES/EPERM (e.g. macOS-protected folders); treat those as absent."""
    try:
        return path.is_file()
    except OSError:
        return False


def _entry(name: str, raw: RawServer, source: Path, scope: str) -> ServerEntry:
    return ServerEntry(
        name=name,
        source=str(source),
        scope=scope,
        transport=raw.type or raw.transport or ("http" if raw.url else "stdio"),
        command=raw.command,
        args=raw.args or [],
        url=raw.url,
        env=raw.env or {},
        headers=raw.headers or {},
    )


def _servers(block: Any, source: Path, scope: str) -> tuple[list[ServerEntry], list[str]]:
    """Validate each server on its own, so one bad block never hides the others."""
    if not isinstance(block, dict):
        return [], []
    entries: list[ServerEntry] = []
    errors: list[str] = []
    for name, cfg in block.items():
        if not isinstance(cfg, dict):
            errors.append(f"{name}: not a JSON object in {source}")
            continue
        try:
            entries.append(_entry(str(name), RawServer.model_validate(cfg), source, scope))
        except ValidationError as exc:
            # Field names only: pydantic's message would echo the (possibly secret) input value.
            fields = sorted({str(err["loc"][0]) for err in exc.errors() if err["loc"]})
            errors.append(f"{name}: invalid {', '.join(fields)} in {source}")
    return entries, errors


def parse_config(path: Path, label: str) -> tuple[list[ServerEntry], list[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top level is not a JSON object")
    entries, errors = _servers(data.get("mcpServers"), path, f"{label}:user" if label == "claude-code" else label)
    # Claude Code also keeps per-project servers inside ~/.claude.json.
    projects = data.get("projects")
    for project, pcfg in (projects if isinstance(projects, dict) else {}).items():
        if isinstance(pcfg, dict):
            more, more_errors = _servers(pcfg.get("mcpServers"), path, f"{label}:local:{project}")
            entries += more
            errors += more_errors
    return entries, errors


def project_mcp_files(claude_code_config: Path) -> dict[Path, set[str]]:
    """`<project>/.mcp.json` for every project Claude Code has opened, mapped to the server names you approved
    there in Claude Code (`enabledMcpjsonServers` minus `disabledMcpjsonServers`)."""
    try:
        data = json.loads(claude_code_config.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    projects = data.get("projects") if isinstance(data, dict) else None
    if not isinstance(projects, dict):
        return {}
    found: dict[Path, set[str]] = {}
    for project, pcfg in projects.items():
        path = Path(project) / ".mcp.json"
        if is_readable_file(path):
            pcfg = pcfg if isinstance(pcfg, dict) else {}
            enabled = set(pcfg.get("enabledMcpjsonServers") or []) - set(pcfg.get("disabledMcpjsonServers") or [])
            found[path] = enabled
    return found


def validate_extra_path(raw: str) -> Path:
    path = Path(raw).expanduser().resolve()
    if path.suffix != ".json":
        raise ValueError(f"{raw}: only .json config files are accepted")
    if not is_readable_file(path):
        raise ValueError(f"{raw}: file not found or not readable")
    return path


def load_servers(extra_paths: list[str] | None = None) -> tuple[list[ServerEntry], list[str], list[str]]:
    """Return (entries, scanned_sources, errors) for the default configs plus any extra paths."""
    targets: dict[Path, str] = {p: label for p, label in DEFAULT_CONFIGS.items() if is_readable_file(p)}
    approvals = project_mcp_files(CLAUDE_CODE_CONFIG) if is_readable_file(CLAUDE_CODE_CONFIG) else {}
    targets.update({p: f"project:{p.parent}" for p in approvals})
    errors: list[str] = []
    for raw in extra_paths or []:
        try:
            path = validate_extra_path(raw)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        targets.setdefault(path, f"file:{path}")

    entries: list[ServerEntry] = []
    scanned: list[str] = []
    for path, label in targets.items():
        try:
            parsed, server_errors = parse_config(path, label)
            errors += server_errors
            if path in approvals:
                for e in parsed:
                    e.project_unapproved = e.name not in approvals[path]
            entries += parsed
            scanned.append(str(path))
        except (OSError, ValueError) as exc:
            errors.append(f"{path}: could not parse ({type(exc).__name__})")
    return entries, scanned, errors


def summarize(entry: ServerEntry) -> ServerSummary:
    return ServerSummary(
        name=entry.name,
        scope=entry.scope,
        source=entry.source,
        transport=entry.transport,
        command=entry.command,
        args=redact_args(entry.args),
        url=redact_url(entry.url) if entry.url else None,
        env_keys=sorted(entry.env),
        header_keys=sorted(entry.headers),
        project_unapproved=entry.project_unapproved,
    )
