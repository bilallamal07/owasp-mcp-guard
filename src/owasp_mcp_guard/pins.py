"""Trust-on-first-use fingerprint pins for tool definitions (rug-pull detection, MCP03).

Layout of pins.json: {"<scope>::<server>": {"<tool>": {"sha256": ..., "pinned_at": ..., "pending_sha256": ...}}}

- First scan of a server: every tool is pinned silently (trust on first use).
- Later scans: a changed tool keeps its old pin and records the new hash as pending (TOOL-RUG-PULL);
  a new tool is stored with sha256=None and a pending hash (TOOL-NEW-TOOL); a missing tool is reported once
  and its pin dropped (TOOL-REMOVED).
- approve() only accepts a pending hash that equals the hash the human reviewed.
"""

import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from owasp_mcp_guard.models import Finding, ToolDef
from owasp_mcp_guard.rules_tools import fingerprint, new_tool_finding, removed_tool_finding, rug_pull_finding

DEFAULT_PIN_PATH = Path.home() / ".owasp-mcp-guard" / "pins.json"


def server_key(scope: str, name: str) -> str:
    return f"{scope}::{name}"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class PinStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or DEFAULT_PIN_PATH

    def load(self) -> dict[str, dict[str, dict[str, Any]]]:
        if not self.path.is_file():
            return {}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}

    def save(self, data: dict[str, dict[str, dict[str, Any]]]) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".pins-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def reconcile(self, key: str, tools: list[ToolDef]) -> tuple[list[Finding], list[str]]:
        """Compare tools against pins and save the result: pins everything on a server's first scan, records
        pending hashes for new or changed tools, drops pins of removed tools.
        Returns (findings, names pinned on the first scan)."""
        data = self.load()
        first_scan = key not in data
        pins = data.setdefault(key, {})
        findings: list[Finding] = []
        first_pinned: list[str] = []
        for tool in tools:
            current = fingerprint(tool)
            pin = pins.get(tool.name)
            if pin is None and first_scan:
                pins[tool.name] = {"sha256": current, "pinned_at": _now()}
                first_pinned.append(tool.name)
            elif pin is None or pin["sha256"] is None:
                pins[tool.name] = {"sha256": None, "pending_sha256": current, "first_seen": _now()}
                findings.append(new_tool_finding(key, tool.name, current))
            elif pin["sha256"] != current:
                pin["pending_sha256"] = current
                findings.append(rug_pull_finding(key, tool.name, pin["sha256"], current))
            else:
                pin.pop("pending_sha256", None)
        offered = {t.name for t in tools}
        for name in sorted(set(pins) - offered):
            del pins[name]
            findings.append(removed_tool_finding(key, name))
        self.save(data)
        return findings, first_pinned

    def approve(self, key: str, reviewed: dict[str, str]) -> tuple[list[str], list[str]]:
        """Accept pending fingerprints that match the reviewed hash. Returns (approved, rejected-with-reason)."""
        data = self.load()
        pins = data.get(key, {})
        approved: list[str] = []
        rejected: list[str] = []
        for name, sha in reviewed.items():
            pin = pins.get(name)
            if not pin or "pending_sha256" not in pin:
                rejected.append(f"{name}: no pending change")
            elif pin["pending_sha256"] != sha:
                rejected.append(f"{name}: changed again since you reviewed it; rescan and review the new sha256")
            else:
                pin["sha256"] = pin.pop("pending_sha256")
                pin["pinned_at"] = _now()
                approved.append(name)
        if approved:
            self.save(data)
        return approved, rejected
