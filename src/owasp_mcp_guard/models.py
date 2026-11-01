"""Data shapes shared by every scanner. Titles follow the official OWASP MCP Top 10 (2025) roadmap."""

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

OWASP_TITLES: dict[str, str] = {
    "MCP01": "Token Mismanagement and Secret Exposure",
    "MCP02": "Privilege Escalation via Scope Creep",
    "MCP03": "Tool Poisoning",
    "MCP04": "Software Supply Chain Attacks and Dependency Tampering",
    "MCP05": "Command Injection and Execution",
    "MCP06": "Intent Flow Subversion",
    "MCP07": "Insufficient Authentication and Authorization",
    "MCP08": "Lack of Audit and Telemetry",
    "MCP09": "Shadow MCP Servers",
    "MCP10": "Context Injection and Over-Sharing",
}


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    rule_id: str
    owasp_id: str
    severity: Severity
    title: str
    location: str
    evidence: str = Field(description="What matched. Secret values are always masked.")
    remediation: str


@dataclass(frozen=True)
class Rule:
    """The fixed part of a finding. Each check declares its Rule once and stamps it with `at` per match."""

    rule_id: str
    owasp_id: str
    severity: Severity
    title: str
    remediation: str

    def at(self, location: str, evidence: str, title: str | None = None) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            owasp_id=self.owasp_id,
            severity=self.severity,
            title=title or self.title,
            location=location,
            evidence=evidence,
            remediation=self.remediation,
        )


class ServerEntry(BaseModel):
    """One MCP server as declared in a config file. Holds raw values: never return it to a caller."""

    name: str
    source: str
    scope: str
    transport: str
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    url: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    project_unapproved: bool = False  # a project .mcp.json server you have not approved in Claude Code


class ServerSummary(BaseModel):
    """Caller-safe view of a ServerEntry: args and URL redacted, env and header values dropped."""

    name: str
    scope: str
    source: str
    transport: str
    command: str | None
    args: list[str]
    url: str | None
    env_keys: list[str]
    header_keys: list[str]
    project_unapproved: bool = Field(description="True for a shared project-config server not approved in Claude Code.")


class ToolDef(BaseModel):
    """The declared surface of a tool, as returned by tools/list."""

    name: str
    title: str | None = None
    description: str | None = None
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = Field(default_factory=dict)


class ScanReport(BaseModel):
    findings: list[Finding]
    counts_by_owasp: dict[str, int]
    counts_by_severity: dict[str, int]
    scanned: list[str] = Field(description="Config files, servers or source files that were scanned.")
    errors: list[str] = Field(default_factory=list)


_SEVERITY_ORDER = list(Severity)


def build_report(findings: list[Finding], scanned: list[str], errors: list[str] | None = None) -> ScanReport:
    ordered = sorted(findings, key=lambda f: (_SEVERITY_ORDER.index(f.severity), f.owasp_id, f.location))
    by_owasp = Counter(f"{f.owasp_id} {OWASP_TITLES[f.owasp_id]}" for f in ordered)
    by_severity = Counter(f.severity.value for f in ordered)
    return ScanReport(
        findings=ordered,
        counts_by_owasp=dict(sorted(by_owasp.items())),
        counts_by_severity={s.value: by_severity[s.value] for s in Severity if by_severity[s.value]},
        scanned=scanned,
        errors=errors or [],
    )
