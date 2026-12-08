"""Config-level rules. Each rule cites the OWASP MCP Top 10 (2025) roadmap page it comes from."""

import os
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from owasp_mcp_guard.models import Finding, Rule, ServerEntry, Severity
from owasp_mcp_guard.redact import (
    find_inline_secrets,
    is_env_reference,
    is_secret_name,
    looks_like_token,
    mask,
    redact_args,
    redact_url,
)

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}  # noqa: S104 - compared against, never bound
PACKAGE_RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}
UNIX_SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh"}
WINDOWS_CMD = {"cmd", "cmd.exe"}
POWERSHELL = {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}
UNIX_STRING_FLAG_RE = re.compile(r"-[A-Za-z]*c[A-Za-z]*")  # -c, -lc, -ec, -ic ...
BROAD_PATHS = {"/", "~", "$HOME", "${HOME}", "/Users", "/home", str(Path.home())}
# docker flags that consume the next arg, so the image name is found correctly
DOCKER_VALUE_FLAGS = {
    "-e",
    "--env",
    "-v",
    "--volume",
    "--name",
    "-p",
    "--publish",
    "--network",
    "--env-file",
    "-w",
    "--workdir",
    "--entrypoint",
    "-u",
    "--user",
    "--mount",
    "--platform",
    "--pull",
    "-l",
    "--label",
    "--add-host",
    "-m",
    "--memory",
    "--cpus",
    "-h",
    "--hostname",
}

PLAINTEXT_SECRET = Rule(
    "CFG-SECRET",
    "MCP01",
    Severity.HIGH,
    "Plaintext secret in MCP config",
    "Inject secrets at runtime via env references (${VAR}) or a vault; rotate this one now (MCP01).",
)
LOOSE_PERMS = Rule(
    "CFG-PERMS",
    "MCP01",
    Severity.LOW,
    "Config holding secrets is readable by other users",
    "chmod 600 the config file so only your user can read the secrets in it (MCP01).",
)
PLAIN_HTTP = Rule(
    "CFG-PLAIN-HTTP",
    "MCP07",
    Severity.HIGH,
    "Remote MCP server over plain HTTP",
    "Use https:// for remote MCP servers so tokens and tool traffic are not sent in clear (MCP07).",
)
NO_VISIBLE_AUTH = Rule(
    "CFG-NO-VISIBLE-AUTH",
    "MCP07",
    Severity.INFO,
    "Remote server with no auth header in config (may use OAuth)",
    "Confirm the server enforces OAuth or a scoped token; unauthenticated tool calls must be denied (MCP07).",
)
UNPINNED = Rule(
    "CFG-UNPINNED",
    "MCP04",
    Severity.MEDIUM,
    "Server package is not version-pinned",
    "Pin an exact version (pkg@1.2.3 / pkg==1.2.3 / image@sha256:...); avoid 'latest' (MCP04).",
)
SHELL_LAUNCH = Rule(
    "CFG-SHELL",
    "MCP05",
    Severity.MEDIUM,
    "Server launched through a shell string",
    "Launch the server binary directly with an args list; never through a shell -c string (MCP05).",
)
BROAD_FS = Rule(
    "CFG-BROAD-FS",
    "MCP02",
    Severity.MEDIUM,
    "Server granted a very broad filesystem root",
    "Grant only the project directories the agent needs; least privilege per agent (MCP02).",
)
SHADOW = Rule(
    "CFG-SHADOW",
    "MCP09",
    Severity.MEDIUM,
    "Server name has several different definitions",
    "Keep one approved definition per server name and remove or rename the others (MCP09).",
)


def _loc(e: ServerEntry) -> str:
    return f"{e.name} [{e.scope}] in {e.source}"


def _is_literal_secret(name: str, value: str) -> bool:
    if not value or is_env_reference(value):
        return False
    if looks_like_token(value):
        return True
    path_like = value.startswith(("/", "~", "./", "http://", "https://"))
    return is_secret_name(name) and not path_like and len(value) >= 8


def check_secrets(e: ServerEntry) -> list[Finding]:
    hits: list[tuple[str, str]] = []
    for kind, block in (("env", e.env), ("header", e.headers)):
        hits += [(f"{kind} {k}", v) for k, v in block.items() if _is_literal_secret(k, v)]
    for i, arg in enumerate(e.args):
        prev = e.args[i - 1] if i else ""
        if prev.startswith("-") and "=" not in prev and is_secret_name(prev) and _is_literal_secret(prev, arg):
            hits.append((f"arg after {prev}", arg))
        else:
            hits += [(f"arg #{i} ({label})", value) for label, value in find_inline_secrets(arg)]
    if e.url:
        parts = urlsplit(e.url)
        hits += [(f"url query {k}", v) for k, v in parse_qsl(parts.query) if _is_literal_secret(k, v)]
        if parts.password and not is_env_reference(parts.password):
            hits.append(("url password", parts.password))
    return [PLAINTEXT_SECRET.at(_loc(e), f"{where} = {mask(value)}") for where, value in hits]


def check_transport(e: ServerEntry) -> list[Finding]:
    if not e.url:
        return []
    parts = urlsplit(e.url)
    if (parts.hostname or "") in LOCAL_HOSTS:
        return []
    if parts.scheme == "http":
        return [PLAIN_HTTP.at(_loc(e), redact_url(e.url))]
    if not e.headers:
        return [NO_VISIBLE_AUTH.at(_loc(e), redact_url(e.url))]
    return []


# npm: full semver only (1.2.3, 1.2.3-beta.1). Ranges (^ ~ * x), dist-tags (latest, next) and "1"/"1.2" float.
EXACT_SEMVER_RE = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
# Python: an exact PEP 440 version after == or @ (no wildcard, no range operators).
EXACT_PEP440_RE = re.compile(r"\d+(?:\.\d+)*(?:[a-z]+\d*|\.post\d+|\.dev\d+)*")


def _version_after(spec: str, sep: str) -> str:
    return spec.rsplit(sep, 1)[1] if spec.rfind(sep) > 0 else ""


def _spec_pinned(runner: str, spec: str) -> bool:
    if runner in {"uvx", "pipx"}:
        version = _version_after(spec, "==") or _version_after(spec, "@")
        return bool(EXACT_PEP440_RE.fullmatch(version))
    return bool(EXACT_SEMVER_RE.fullmatch(_version_after(spec, "@")))


def _runner_and_args(e: ServerEntry) -> tuple[str, list[str]]:
    """The package runner and its args, looking past wrapper commands (env, mcp-keychain-env, ...)."""
    argv = [e.command or "", *e.args]
    for i, token in enumerate(argv):
        name = os.path.basename(token)
        if name in PACKAGE_RUNNERS or name == "docker":
            return name, argv[i + 1 :]
    return os.path.basename(argv[0]), e.args


def _unpinned_package(e: ServerEntry) -> str | None:
    runner, args = _runner_and_args(e)
    if runner in PACKAGE_RUNNERS:
        rest = args[1:] if runner == "pipx" and args[:1] == ["run"] else args
        if "--from" in rest and rest.index("--from") + 1 < len(rest):
            spec = rest[rest.index("--from") + 1]
        else:
            spec = next((a for a in rest if not a.startswith("-")), "")
        if not spec:
            return None
        return None if _spec_pinned(runner, spec) else f"{runner} {spec}"
    if runner == "docker" and "run" in args:
        rest = args[args.index("run") + 1 :]
        skip_next = False
        for a in rest:
            if skip_next:
                skip_next = False
            elif a in DOCKER_VALUE_FLAGS:
                skip_next = True
            elif not a.startswith("-"):
                tag = a.rsplit("/", 1)[-1].partition(":")[2]
                return None if "@sha256:" in a or (tag and tag != "latest") else f"docker {a}"
    return None


def check_unpinned(e: ServerEntry) -> list[Finding]:
    spec = _unpinned_package(e)
    return [] if spec is None else [UNPINNED.at(_loc(e), spec)]


def _runs_command_string(shell: str, arg: str) -> bool:
    if shell in UNIX_SHELLS:
        return bool(UNIX_STRING_FLAG_RE.fullmatch(arg))
    if shell in WINDOWS_CMD:
        return arg.lower() in {"/c", "/k"}
    if shell in POWERSHELL:
        return arg.lower() in {"-c", "-command", "-e", "-ec", "-enc", "-encodedcommand"}
    return False


def check_shell(e: ServerEntry) -> list[Finding]:
    shell = os.path.basename(e.command or "")
    if any(_runs_command_string(shell, a) for a in e.args):
        return [SHELL_LAUNCH.at(_loc(e), f"{e.command} {' '.join(redact_args(e.args[:2]))} ...")]
    return []


def check_broad_fs(e: ServerEntry) -> list[Finding]:
    broad = [a for a in e.args if a in BROAD_PATHS or (len(a) > 1 and a.rstrip("/") in BROAD_PATHS)]
    return [BROAD_FS.at(_loc(e), f"arg {a}") for a in broad]


def check_shadow(entries: list[ServerEntry]) -> list[Finding]:
    by_name: dict[str, dict[str, list[ServerEntry]]] = defaultdict(lambda: defaultdict(list))
    for e in entries:
        identity = e.url or " ".join([e.command or "", *e.args])
        by_name[e.name][identity].append(e)
    findings = []
    for name, variants in by_name.items():
        if len(variants) > 1:
            scopes = "; ".join(f"{len(v)}x {v[0].scope}" for v in variants.values())
            title = f"Server name '{name}' has {len(variants)} different definitions"
            findings.append(SHADOW.at(name, scopes, title=title))
    return findings


def check_file_permissions(sources_with_secrets: set[str]) -> list[Finding]:
    findings = []
    for source in sorted(sources_with_secrets):
        try:
            mode = Path(source).stat().st_mode & 0o777
        except OSError:
            continue
        if mode & 0o077:
            findings.append(LOOSE_PERMS.at(source, f"mode {oct(mode)}"))
    return findings


def scan_entries(entries: list[ServerEntry]) -> list[Finding]:
    findings: list[Finding] = []
    sources_with_secrets: set[str] = set()
    for e in entries:
        secrets = check_secrets(e)
        if secrets:
            sources_with_secrets.add(e.source)
        findings += secrets + check_transport(e) + check_unpinned(e) + check_shell(e) + check_broad_fs(e)
    return findings + check_shadow(entries) + check_file_permissions(sources_with_secrets)
