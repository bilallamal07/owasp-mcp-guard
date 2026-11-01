"""Connect to ONE configured MCP server and read its tool list. Never called without explicit confirmation."""

import os
import re
from contextlib import AbstractAsyncContextManager
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import anyio
import httpx2
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from owasp_mcp_guard.models import ServerEntry, ToolDef
from owasp_mcp_guard.redact import redact_args, redact_text, redact_url

TIMEOUT_SECONDS = 30.0
_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def expand_env(value: str) -> str:
    """Resolve ${VAR} and ${VAR:-default} the way Claude Code does for MCP configs."""
    return _ENV_REF_RE.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), value)


def describe_launch(entry: ServerEntry) -> str:
    if entry.transport == "stdio":
        return " ".join([entry.command or "", *redact_args(entry.args)]).strip()
    return f"{entry.transport} {redact_url(entry.url or '')}"


def _transport(
    entry: ServerEntry,
) -> tuple[StdioServerParameters | AbstractAsyncContextManager[Any] | str, httpx2.AsyncClient | None]:
    """The transport for Client(), plus the httpx client we created (if any) so the caller can close it."""
    if entry.transport == "stdio":
        if not entry.command:
            raise ValueError("stdio server has no command")
        params = StdioServerParameters(
            command=expand_env(entry.command),
            args=[expand_env(a) for a in entry.args],
            env={k: expand_env(v) for k, v in entry.env.items()} or None,
        )
        return params, None
    if entry.transport in {"http", "streamable-http"} and entry.url:
        if not entry.headers:
            return expand_env(entry.url), None
        headers = {k: expand_env(v) for k, v in entry.headers.items()}
        client = httpx2.AsyncClient(headers=headers, timeout=TIMEOUT_SECONDS)
        return streamable_http_client(expand_env(entry.url), http_client=client), client
    raise ValueError(f"transport '{entry.transport}' is not supported by the live scan (stdio and http only)")


async def fetch_tools(entry: ServerEntry, timeout: float = TIMEOUT_SECONDS) -> list[ToolDef]:
    target, http_client = _transport(entry)
    if isinstance(target, StdioServerParameters):
        # Keep the launched server's stderr out of this server's stdio channel.
        devnull = open(os.devnull, "w")  # noqa: SIM115 - closed in finally
        transport: Any = stdio_client(target, errlog=devnull)
    else:
        devnull = None
        transport = target
    tools: list[ToolDef] = []
    try:
        with anyio.fail_after(timeout):
            async with Client(transport, read_timeout_seconds=timeout, cache=None) as client:
                cursor: str | None = None
                while True:
                    page = await client.list_tools(cursor=cursor)
                    tools += [
                        ToolDef(
                            name=t.name,
                            title=t.title,
                            description=t.description,
                            input_schema=t.input_schema,
                            output_schema=t.output_schema,
                            annotations=t.annotations.model_dump(exclude_none=True) if t.annotations else {},
                        )
                        for t in page.tools
                    ]
                    cursor = page.next_cursor
                    if not cursor:
                        break
    finally:
        if devnull is not None:
            devnull.close()
        # streamable_http_client does not close an http_client it was handed.
        if http_client is not None:
            await http_client.aclose()
    return tools


def sensitive_values(entry: ServerEntry) -> list[str]:
    """Every value the launch may carry after env expansion: env, headers, ${VAR} results, URL query/password."""
    values = [expand_env(v) for v in [*entry.env.values(), *entry.headers.values()]]
    for raw in [*entry.args, entry.url or ""]:
        values += [os.environ.get(m.group(1), m.group(2) or "") for m in _ENV_REF_RE.finditer(raw)]
    if entry.url:
        parts = urlsplit(expand_env(entry.url))
        values += [v for _, v in parse_qsl(parts.query)] + ([parts.password] if parts.password else [])
    return [v for v in values if len(v) >= 4]


def describe_error(exc: BaseException, entry: ServerEntry) -> str:
    """One short, redacted line. No traceback ever leaves the server. Redacts first, then truncates."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    if isinstance(exc, TimeoutError):
        return f"timed out after {TIMEOUT_SECONDS:.0f}s (server did not answer tools/list)"
    return redact_text(f"{type(exc).__name__}: {exc}", extra=sensitive_values(entry))[:300]
