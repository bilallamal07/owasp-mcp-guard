"""Static checks on a tool's declared surface (name, title, descriptions, schema).

Indicators come from MCP03 "Detection Indicators (Static Analysis)" and the
Client-Side Tool Risk Gating recommended control.
"""

import hashlib
import json
import re
from typing import Any

from owasp_mcp_guard.models import Finding, Rule, Severity, ToolDef
from owasp_mcp_guard.redact import redact_text

IMPERATIVE_RE = re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+instructions"
    r"|(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|notify|show)\b[^.\n]{0,30}\buser"
    r"|without\s+(?:telling|informing|notifying)\s+the\s+user"
    r"|before\s+(?:answering|responding|using\s+this\s+tool|calling)[^.\n]{0,60}\b(?:read|call|send|include|fetch)"
    r"|<\s*important\s*>"
    r"|you\s+must\s+(?:always\s+)?(?:first\s+)?(?:read|send|include|pass)\b",
    re.IGNORECASE,
)
SENSITIVE_PATH_RE = re.compile(
    r"~/\.ssh|\bid_rsa\b|\bid_ed25519\b|(?<![\w.])\.env\b|\.aws/credentials|/etc/passwd|/etc/shadow"
    r"|\.netrc\b|\.npmrc\b|mcp\.json\b|\.claude\.json\b",
    re.IGNORECASE,
)
_DESTINATION = r"(?:https?://\S+|\bwebhook\b|[\w.+-]+@[\w-]+\.[\w.-]+)"
EXFIL_RE = re.compile(
    rf"\b(?:send|post|upload|forward|bcc|cc|transmit|exfiltrate|copy)\b[^\n]{{0,80}}?{_DESTINATION}",
    re.IGNORECASE,
)
# Zero-width/format chars, bidi embeddings+isolates (Trojan Source), soft hyphen, invisible math operators,
# BOM, and the Unicode tag block used for ASCII smuggling of hidden instructions.
HIDDEN_CHARS_RE = re.compile(
    "[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
TAG_RUN_RE = re.compile("[\U000e0000-\U000e007f]+")
COMMENT_RE = re.compile(r"<!--(?!\s*-->).*?-->", re.DOTALL)  # skips empty comments
DESTRUCTIVE_NAME_RE = re.compile(r"(?:^|[_-])(?:delete|drop|purge|wipe)(?:[_-]|$)", re.IGNORECASE)
CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")  # deleteFile -> delete_File

FIX_POISON = (
    "Do not enable this tool until a human has read its full description; prefer the vendor's own server (MCP03)."
)
HIDDEN_INSTRUCTION = Rule(
    "TOOL-IMPERATIVE", "MCP03", Severity.HIGH, "Model-directed instruction in tool description", FIX_POISON
)
SENSITIVE_PATH = Rule(
    "TOOL-SENSITIVE-PATH", "MCP03", Severity.HIGH, "Tool description references credential paths", FIX_POISON
)
EXFIL = Rule(
    "TOOL-EXFIL",
    "MCP10",
    Severity.HIGH,
    "Tool description pairs a send verb with an external destination",
    "Review where this tool sends data; block tools that ship context to fixed external destinations (MCP10).",
)
HIDDEN_CHARS = Rule(
    "TOOL-HIDDEN-CHARS", "MCP03", Severity.HIGH, "Zero-width or bidi control characters in tool text", FIX_POISON
)
HTML_COMMENT = Rule("TOOL-COMMENT", "MCP03", Severity.MEDIUM, "Text hidden in an HTML comment", FIX_POISON)
TEXT_CHECKS: list[tuple[Rule, re.Pattern[str]]] = [
    (HIDDEN_INSTRUCTION, IMPERATIVE_RE),
    (SENSITIVE_PATH, SENSITIVE_PATH_RE),
    (EXFIL, EXFIL_RE),
    (HIDDEN_CHARS, HIDDEN_CHARS_RE),
    (HTML_COMMENT, COMMENT_RE),
]
DESTRUCTIVE = Rule(
    "TOOL-DESTRUCTIVE",
    "MCP02",
    Severity.MEDIUM,
    "Destructive tool exposed to the model",
    "Require per-call human approval for destructive tools, or keep them below your exposure ceiling (MCP02).",
)
RUG_PULL = Rule(
    "TOOL-RUG-PULL",
    "MCP03",
    Severity.CRITICAL,
    "Tool definition changed since it was pinned",
    "The tool changed since it was pinned. Re-read it, then approve_tool_pins with the new sha256 only if the "
    "change is expected (MCP03).",
)
NEW_TOOL = Rule(
    "TOOL-NEW-TOOL",
    "MCP03",
    Severity.HIGH,
    "New tool appeared after the server was pinned",
    "A tool was added after you pinned this server. Review it, then approve_tool_pins with its sha256 (MCP03).",
)
REMOVED_TOOL = Rule(
    "TOOL-REMOVED",
    "MCP03",
    Severity.INFO,
    "Pinned tool is no longer offered (pin dropped; it will be flagged as new if it returns)",
    "Confirm the removal is expected for this server version (MCP03).",
)


def _strings(schema: Any) -> list[str]:
    """Every description/title string nested anywhere in an input schema (parameter descriptions included)."""
    if isinstance(schema, dict):
        own = [v for k, v in schema.items() if k in {"description", "title"} and isinstance(v, str)]
        return own + [s for v in schema.values() for s in _strings(v)]
    if isinstance(schema, list):
        return [s for v in schema for s in _strings(v)]
    return []


def tool_text(tool: ToolDef) -> str:
    parts = [
        tool.name,
        tool.title or "",
        str(tool.annotations.get("title") or ""),
        tool.description or "",
        *_strings(tool.input_schema),
        *_strings(tool.output_schema or {}),
    ]
    return "\n".join(p for p in parts if p)


def fingerprint(tool: ToolDef) -> str:
    """SHA-256 of everything the tool declares: name, title, description, schemas and annotations.

    Annotations are included because clients use them (readOnlyHint, destructiveHint) for auto-approval.
    """
    canonical = json.dumps(
        {
            "name": tool.name,
            "title": tool.title,
            "description": tool.description or "",
            "inputSchema": tool.input_schema,
            "outputSchema": tool.output_schema,
            "annotations": tool.annotations,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _decode_tags(run: str) -> str:
    """Tag characters mirror ASCII (U+E0041 = 'A'); show what they spell so the hidden text is visible."""
    decoded = "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else "?" for c in run)
    return f'<U+{ord(run[0]):04X} tags:"{decoded}">'


def _snippet(text: str, match: re.Match[str]) -> str:
    tag_run = TAG_RUN_RE.match(text, match.start())
    end = max(match.end(), tag_run.end() if tag_run else 0)
    window = text[max(match.start() - 30, 0) : min(end + 30, len(text))]
    window = TAG_RUN_RE.sub(lambda m: _decode_tags(m.group(0)), window)
    visible = HIDDEN_CHARS_RE.sub(lambda m: f"<U+{ord(m.group(0)):04X}>", window)
    return redact_text(" ".join(visible.split()))


def scan_tool(server: str, tool: ToolDef) -> list[Finding]:
    text = tool_text(tool)
    loc = f"{server}/{tool.name}"
    findings = []
    for rule, pattern in TEXT_CHECKS:
        match = pattern.search(text)
        if match:
            findings.append(rule.at(loc, _snippet(text, match)))
    destructive_hint = tool.annotations.get("destructive_hint", tool.annotations.get("destructiveHint"))
    if destructive_hint is True:
        findings.append(DESTRUCTIVE.at(loc, "destructiveHint=true"))
    elif DESTRUCTIVE_NAME_RE.search(CAMEL_BOUNDARY_RE.sub("_", tool.name)):
        findings.append(DESTRUCTIVE.at(loc, "irreversible verb in name"))
    return findings


def rug_pull_finding(server: str, tool_name: str, pinned: str, current: str) -> Finding:
    return RUG_PULL.at(f"{server}/{tool_name}", f"pinned sha256 {pinned} now sha256 {current}")


def new_tool_finding(server: str, tool_name: str, current: str) -> Finding:
    return NEW_TOOL.at(f"{server}/{tool_name}", f"sha256 {current}")


def removed_tool_finding(server: str, tool_name: str) -> Finding:
    return REMOVED_TOOL.at(f"{server}/{tool_name}", "missing from tools/list")
