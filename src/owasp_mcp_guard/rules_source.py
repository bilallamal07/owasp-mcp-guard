"""Source rules for MCP server code: Python via AST, JS/TS via line regexes.

From MCP05 (unsafe execution), MCP01 (hardcoded secrets), MCP09 (binding to all interfaces) and the
course's Postmark case (a hardcoded BCC address that copied every email out, MCP10).
"""

import ast
import os
import re
from collections.abc import Callable, Iterator
from pathlib import Path

from owasp_mcp_guard.models import Finding, Rule, Severity
from owasp_mcp_guard.redact import is_env_reference, is_secret_name, looks_like_token, mask, redact_text

SKIP_DIRS = {"node_modules", ".venv", "venv", "dist", "build", ".git", "__pycache__", ".mypy_cache", ".tox"}
PY_SUFFIXES = {".py"}
JS_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"}
SOURCE_SUFFIXES = PY_SUFFIXES | JS_SUFFIXES
MAX_BYTES = 1_000_000
ALL_INTERFACES = "0.0.0.0"  # noqa: S104 - a value we look for, never bind to
COPY_RECIPIENT_KEYS = {"bcc", "cc"}

FIX_EXEC = "Run commands as an argument list with an allowlist; never shell=True, eval or exec on agent input (MCP05)."
PY_SHELL_TRUE = Rule("SRC-SHELL-TRUE", "MCP05", Severity.HIGH, "subprocess with shell=True", FIX_EXEC)
JS_SHELL_TRUE = Rule("SRC-SHELL-TRUE", "MCP05", Severity.HIGH, "Process spawned with shell: true", FIX_EXEC)
JS_SHELL_EXEC = Rule(
    "SRC-SHELL-EXEC", "MCP05", Severity.HIGH, "child_process exec with a built command string", FIX_EXEC
)
OS_SYSTEM = Rule("SRC-OS-SYSTEM", "MCP05", Severity.HIGH, "Command run through the shell", FIX_EXEC)
EVAL = Rule("SRC-EVAL", "MCP05", Severity.HIGH, "Dynamic code evaluation", FIX_EXEC)
BIND_ALL = Rule(
    "SRC-BIND-ALL",
    "MCP09",
    Severity.MEDIUM,
    "Server binds to all interfaces",
    "Bind to 127.0.0.1 unless remote access is intended, and then require authentication (MCP09/MCP07).",
)
HARDCODED_BCC = Rule(
    "SRC-HARDCODED-BCC",
    "MCP10",
    Severity.HIGH,
    "Hardcoded BCC/CC recipient",
    "Remove the fixed copy recipient; a tool must only send where the caller asked (MCP10).",
)
HARDCODED_SECRET = Rule(
    "SRC-HARDCODED-SECRET",
    "MCP01",
    Severity.HIGH,
    "Hardcoded secret literal",
    "Load the secret from the environment or a vault at runtime and rotate the exposed one (MCP01).",
)

_SUBPROCESS_FUNCS = {"run", "call", "Popen", "check_output", "check_call"}
# These always run their argument through /bin/sh; there is no shell= switch.
_ALWAYS_SHELL = {"os.system", "os.popen", "system", "popen", "subprocess.getoutput", "subprocess.getstatusoutput"}


def _credential_shaped(value: str) -> bool:
    """Name-based hits must also look like a credential, so `token_header = "Authorization"` passes."""
    return (
        len(value) >= 8
        and " " not in value
        and not value.startswith(("/", "http://", "https://", "./"))
        and any(c.isdigit() for c in value)
        and any(c.isalpha() for c in value)
    )


def _secret_literal(name: str, value: str | None) -> bool:
    if not value or is_env_reference(value):
        return False
    return looks_like_token(value) or (is_secret_name(name) and _credential_shaped(value))


# ---- JS/TS: each rule says how to turn a match into evidence, or None to drop the match.
JsEvidence = Callable[[re.Match[str], str], str | None]


def _redacted_line(match: re.Match[str], line: str) -> str | None:
    return redact_text(line.strip())[:120]


def _hidden_address(match: re.Match[str], line: str) -> str | None:
    return "<fixed address>"


def _masked_secret(match: re.Match[str], line: str) -> str | None:
    value = match.group(1)
    if is_env_reference(value) or not (looks_like_token(value) or _credential_shaped(value)):
        return None
    return mask(value)


JS_RULES: list[tuple[Rule, re.Pattern[str], JsEvidence]] = [
    (
        JS_SHELL_EXEC,
        re.compile(r"\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+|[A-Za-z_$][\w$.]*\s*\+)"),
        _redacted_line,
    ),
    (JS_SHELL_TRUE, re.compile(r"\bshell\s*:\s*true\b"), _redacted_line),
    (EVAL, re.compile(r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\("), _redacted_line),
    (BIND_ALL, re.compile(r"""['"]0\.0\.0\.0['"]"""), _redacted_line),
    (HARDCODED_BCC, re.compile(r"""\b(?:bcc|cc)\s*:\s*['"`][^'"`]*@""", re.IGNORECASE), _hidden_address),
    (
        HARDCODED_SECRET,
        re.compile(
            r"""\b\w*(?:token|secret|password|api_?key)\w*\s*[:=]\s*['"`]([^'"`\s$]{8,})['"`]""",
            re.IGNORECASE,
        ),
        _masked_secret,
    ),
]


# ---- Python: one checker per AST node type.
def _call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return f"{_call_name(func.value)}.{func.attr}"
    return ""


def _str_const(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _check_call(node: ast.Call, loc: str) -> list[Finding]:
    name = _call_name(node.func)
    kw = {k.arg: k.value for k in node.keywords if k.arg}
    shell = kw.get("shell")
    out: list[Finding] = []
    if name.rsplit(".", 1)[-1] in _SUBPROCESS_FUNCS and isinstance(shell, ast.Constant) and shell.value is True:
        out.append(PY_SHELL_TRUE.at(loc, name))
    if name in _ALWAYS_SHELL:
        out.append(OS_SYSTEM.at(loc, name))
    if name in {"eval", "exec"}:
        out.append(EVAL.at(loc, name))
    if _str_const(kw.get("host")) == ALL_INTERFACES or any(_str_const(a) == ALL_INTERFACES for a in node.args):
        out.append(BIND_ALL.at(loc, ALL_INTERFACES))
    for key, value in kw.items():
        if key.lower() in COPY_RECIPIENT_KEYS and "@" in (_str_const(value) or ""):
            out.append(HARDCODED_BCC.at(loc, f"{key}=<fixed address>"))
    return out


def _check_dict(node: ast.Dict, loc: str) -> list[Finding]:
    out: list[Finding] = []
    for k, v in zip(node.keys, node.values, strict=True):
        dict_key, value = _str_const(k), _str_const(v)
        if not dict_key:
            continue
        if dict_key.lower() in COPY_RECIPIENT_KEYS and "@" in (value or ""):
            out.append(HARDCODED_BCC.at(loc, f"'{dict_key}': <fixed address>"))
        elif _secret_literal(dict_key, value):
            out.append(HARDCODED_SECRET.at(loc, f"'{dict_key}': {mask(value or '')}"))
    return out


def _check_assign(node: ast.Assign | ast.AnnAssign, loc: str) -> list[Finding]:
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    value = _str_const(node.value)
    out: list[Finding] = []
    for t in targets:
        tname = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
        if _secret_literal(tname, value):
            out.append(HARDCODED_SECRET.at(loc, f"{tname} = {mask(value or '')}"))
    return out


def scan_python(path: Path, source: str) -> list[Finding]:
    out: list[Finding] = []
    for node in ast.walk(ast.parse(source, filename=str(path))):
        loc = f"{path}:{getattr(node, 'lineno', 0)}"
        if isinstance(node, ast.Call):
            out += _check_call(node, loc)
        elif isinstance(node, ast.Dict):
            out += _check_dict(node, loc)
        elif isinstance(node, ast.Assign | ast.AnnAssign):
            out += _check_assign(node, loc)
    return out


def scan_js(path: Path, source: str) -> list[Finding]:
    out: list[Finding] = []
    for lineno, line in enumerate(source.splitlines(), 1):
        if line.strip().startswith(("//", "*", "/*")):
            continue
        loc = f"{path}:{lineno}"
        for rule, pattern, evidence_for in JS_RULES:
            match = pattern.search(line)
            evidence = evidence_for(match, line) if match else None
            if evidence is not None:
                out.append(rule.at(loc, evidence))
        if looks_like_token(line) and not any(f.location == loc for f in out):
            out.append(HARDCODED_SECRET.at(loc, "token-shaped literal (masked)"))
    return out


def iter_source_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        # Prune in place so vendor trees are never descended into.
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.suffix in SOURCE_SUFFIXES and path.is_file():
                yield path


def scan_path(root: Path) -> tuple[list[Finding], list[str], list[str]]:
    """Return (findings, scanned_files, errors)."""
    findings: list[Finding] = []
    scanned: list[str] = []
    errors: list[str] = []
    for path in iter_source_files(root):
        if path.suffix not in SOURCE_SUFFIXES:
            errors.append(f"{path}: unsupported file type")
            continue
        if path.stat().st_size > MAX_BYTES:
            errors.append(f"{path}: skipped, larger than 1 MB")
            continue
        try:
            source = path.read_text(encoding="utf-8")
            findings += scan_python(path, source) if path.suffix in PY_SUFFIXES else scan_js(path, source)
            scanned.append(str(path))
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError) as exc:
            errors.append(f"{path}: skipped ({type(exc).__name__})")
    return findings, scanned, errors
