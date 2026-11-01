"""owasp-mcp-guard: scan MCP setups against the OWASP MCP Top 10 (2025)."""

from pathlib import Path
from typing import Annotated, Any, Literal

from mcp.server.elicitation import AcceptedElicitation, ElicitationResult
from mcp.server.mcpserver import Context, Elicit, MCPServer, Resolve
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

from owasp_mcp_guard.configs import load_servers, summarize
from owasp_mcp_guard.live import describe_error, describe_launch, fetch_tools
from owasp_mcp_guard.models import ScanReport, ServerEntry, ServerSummary, build_report
from owasp_mcp_guard.pins import PinStore, server_key
from owasp_mcp_guard.rules_config import scan_entries
from owasp_mcp_guard.rules_source import scan_path
from owasp_mcp_guard.rules_tools import scan_tool

mcp = MCPServer(
    "owasp-mcp-guard",
    instructions=(
        "Security scanner for MCP setups, mapped to the OWASP MCP Top 10 (2025). Config and source scans are "
        "read-only. scan_server_tools and approve_tool_pins ask the user directly in an approval dialog before "
        "launching a server or trusting a tool; call scan_server_tools with confirm=false first to preview."
    ),
)

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)


class Inventory(BaseModel):
    servers: list[ServerSummary]
    scanned: list[str]
    errors: list[str]


class HumanApproval(BaseModel):
    approve: bool = Field(description="Tick to allow this. Leave unticked to refuse.")


class PinApproval(BaseModel):
    tool: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", description="The full sha256 shown in the finding you reviewed.")


class LiveScanResult(BaseModel):
    status: Literal["confirmation_required", "declined", "scanned", "error"]
    server: str
    scope: str
    would_launch: str = Field(description="Command or URL (secrets masked) that is or would be started.")
    env_keys: list[str]
    tools_seen: list[str] = Field(default_factory=list)
    newly_pinned: list[str] = Field(default_factory=list)
    report: ScanReport | None = None
    error: str | None = None


class ApproveResult(BaseModel):
    server: str
    scope: str
    declined: bool = Field(description="True when the human refused in the approval dialog; nothing was changed.")
    approved: list[str]
    rejected: list[str] = Field(description="Tools not updated, with the reason.")


NO_HUMAN_GATE = (
    "This MCP client cannot ask you for approval directly (no elicitation support), so owasp-mcp-guard will "
    "not launch servers or change pins from it. scan_mcp_configs and scan_source still work."
)
NOT_ASKED = HumanApproval(approve=False)  # fail-safe default when no question is needed


def _ask_human(ctx: Context[Any, Any], message: str) -> Elicit[HumanApproval]:
    """The person answers in the client's own dialog; the model never sees or fills this field.

    Fails closed when the client cannot ask a human.
    """
    caps = ctx.client_capabilities
    if caps is None or caps.elicitation is None:
        raise ToolError(NO_HUMAN_GATE)
    return Elicit(message, HumanApproval)


def _launchable(server_name: str, scope: str | None) -> ServerEntry:
    entry = _resolve(server_name, scope)
    if entry.project_unapproved:
        raise ToolError(
            f"'{entry.name}' comes from a project .mcp.json ({entry.source}) that is not approved in Claude Code. "
            "Open that project in Claude Code and approve the server first. scan_mcp_configs can still check it."
        )
    return entry


def _launch_question(
    server_name: str, scope: str | None, confirm: bool, ctx: Context[Any, Any]
) -> HumanApproval | Elicit[HumanApproval]:
    if not confirm:
        return NOT_ASKED  # preview only: nothing will run, so nothing to ask
    entry = _launchable(server_name, scope)
    message = (
        f"owasp-mcp-guard wants to START this MCP server to read its tool list:\n\n{describe_launch(entry)}\n\n"
        f"Server: {entry.name} ({entry.scope})\nEnv vars passed: {', '.join(sorted(entry.env)) or 'none'}\n\n"
        "This runs that server's code on your machine. Allow it?"
    )
    return _ask_human(ctx, message)


def _pin_question(
    server_name: str, approvals: list[PinApproval], scope: str | None, ctx: Context[Any, Any]
) -> Elicit[HumanApproval]:
    entry = _resolve(server_name, scope)
    lines = "\n".join(f"- {a.tool}: sha256 {a.sha256}" for a in approvals)
    return _ask_human(ctx, f"Trust these reviewed tool definitions for {entry.name} ({entry.scope})?\n\n{lines}")


def _approved(outcome: ElicitationResult[HumanApproval]) -> bool:
    return isinstance(outcome, AcceptedElicitation) and outcome.data.approve


def _resolve(server_name: str, scope: str | None) -> ServerEntry:
    entries, _, _ = load_servers()
    matches = [e for e in entries if e.name == server_name and (scope is None or e.scope == scope)]
    if not matches:
        known = sorted({e.name for e in entries})
        raise ToolError(
            f"No configured server named '{server_name}'"
            f"{f' in scope {scope!r}' if scope else ''}. Known servers: {', '.join(known)}"
        )
    if len(matches) > 1:
        scopes = "; ".join(e.scope for e in matches)
        raise ToolError(f"'{server_name}' is defined in several scopes. Call again with scope set to one of: {scopes}")
    return matches[0]


@mcp.tool(annotations=READ_ONLY)
def list_mcp_servers() -> Inventory:
    """List every MCP server configured for Claude Code (user, local and project scopes), Claude Desktop and
    Cursor, with transport, command or URL and env var names. Secret values are never returned (MCP09 inventory)."""
    entries, scanned, errors = load_servers()
    return Inventory(servers=[summarize(e) for e in entries], scanned=scanned, errors=errors)


@mcp.tool(annotations=READ_ONLY)
def scan_mcp_configs(
    extra_paths: Annotated[
        list[str] | None,
        Field(
            description="Paths of additional JSON MCP client config files to scan, e.g. a repository's project config."
        ),
    ] = None,
) -> ScanReport:
    """Scan MCP client configs for plaintext secrets, plain-HTTP or unauthenticated remotes, unpinned packages,
    shell launches, broad filesystem roots and conflicting server definitions. Nothing is launched."""
    entries, scanned, errors = load_servers(extra_paths)
    return build_report(scan_entries(entries), scanned, errors)


@mcp.tool(
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=True
    )
)
async def scan_server_tools(
    server_name: Annotated[str, Field(description="Server name as shown by list_mcp_servers.")],
    approval: Annotated[ElicitationResult[HumanApproval], Resolve(_launch_question)],
    scope: Annotated[str | None, Field(description="Needed only when the name exists in several scopes.")] = None,
    confirm: Annotated[
        bool, Field(description="false: only show what would be launched. true: ask the user, then launch and scan.")
    ] = False,
) -> LiveScanResult:
    """Scan ONE configured server's live tool definitions for poisoning (hidden instructions, credential paths,
    exfiltration, invisible characters, destructive tools) and detect rug pulls against pinned fingerprints.
    With confirm=false nothing runs. With confirm=true the user is asked in an approval dialog to allow the exact
    command or URL; it only runs if they approve. Servers from a shared project config must already be approved in
    Claude Code."""
    entry = _launchable(server_name, scope)
    pending = LiveScanResult(
        status="confirmation_required",
        server=entry.name,
        scope=entry.scope,
        would_launch=describe_launch(entry),
        env_keys=sorted(entry.env),
    )
    if not confirm:
        return pending
    if not _approved(approval):
        return pending.model_copy(update={"status": "declined"})
    try:
        tools = await fetch_tools(entry)
    except Exception as exc:
        return pending.model_copy(update={"status": "error", "error": describe_error(exc, entry)})
    findings = [f for t in tools for f in scan_tool(entry.name, t)]
    pin_findings, first_pinned = PinStore().reconcile(server_key(entry.scope, entry.name), tools)
    report = build_report(findings + pin_findings, [f"{entry.name} [{entry.scope}]"])
    return pending.model_copy(
        update={
            "status": "scanned",
            "tools_seen": [t.name for t in tools],
            "newly_pinned": first_pinned,
            "report": report,
        }
    )


@mcp.tool(
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=False, idempotent_hint=True, open_world_hint=False
    )
)
async def approve_tool_pins(
    server_name: Annotated[str, Field(description="Server whose changed or new tools you have reviewed.")],
    approvals: Annotated[
        list[PinApproval],
        Field(min_length=1, description="Each TOOL-RUG-PULL / TOOL-NEW-TOOL tool with the sha256 from its finding."),
    ],
    approval: Annotated[ElicitationResult[HumanApproval], Resolve(_pin_question)],
    scope: Annotated[str | None, Field(description="Needed only when the name exists in several scopes.")] = None,
) -> ApproveResult:
    """Accept reviewed tool changes. Each tool is approved only if its pending sha256 still equals the one given,
    and only after the user confirms in an approval dialog."""
    entry = _resolve(server_name, scope)
    if not _approved(approval):
        return ApproveResult(server=entry.name, scope=entry.scope, declined=True, approved=[], rejected=[])
    reviewed = {a.tool: a.sha256 for a in approvals}
    approved, rejected = PinStore().approve(server_key(entry.scope, entry.name), reviewed)
    return ApproveResult(server=entry.name, scope=entry.scope, declined=False, approved=approved, rejected=rejected)


@mcp.tool(annotations=READ_ONLY)
def scan_source(
    path: Annotated[str, Field(min_length=1, description="Local MCP server repo directory or a single source file.")],
) -> ScanReport:
    """Scan a local MCP server's Python/JS/TS source for shell execution, eval, hardcoded secrets, hardcoded
    BCC recipients and binding to 0.0.0.0. Skips node_modules, virtualenvs and build output."""
    root = Path(path).expanduser().resolve()
    if not root.exists():
        raise ToolError(f"Path not found: {path}")
    findings, scanned, errors = scan_path(root)
    return build_report(findings, scanned, errors)


AUDIT_INSTRUCTIONS = """Below are a server inventory and an OWASP MCP Top 10 config scan from owasp-mcp-guard.
Summarise them for me:
1. A short table: severity, OWASP ID, server, location, one-line fix. High first; group the info findings in one line.
2. The single most urgent thing to do.
Secrets are already masked; never try to recover them. Do not start any server: offer scan_server_tools
(confirm=false preview first) or scan_source as next steps, and let me choose."""


@mcp.prompt(
    name="audit", title="OWASP MCP audit", description="Inventory and config-scan every MCP server, then summarise."
)
def audit() -> str:
    inventory = list_mcp_servers()
    report = scan_mcp_configs()
    return (
        f"{AUDIT_INSTRUCTIONS}\n\n## Inventory\n```json\n{inventory.model_dump_json()}\n```\n\n"
        f"## Config scan\n```json\n{report.model_dump_json()}\n```"
    )


def main() -> None:
    mcp.run()
