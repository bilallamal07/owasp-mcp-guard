"""Secret detection and masking. Nothing that leaves this package may contain a raw secret value."""

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# Name parts that mark a key, header or flag as holding a credential (MCP01).
_SECRET_NAME_PARTS = {
    "TOKEN",
    "KEY",
    "APIKEY",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PAT",
    "AUTH",
    "AUTHORIZATION",
    "CREDENTIAL",
    "CREDENTIALS",
    "BEARER",
}

# Well-known token shapes. Kept specific to avoid flagging ordinary long strings.
TOKEN_VALUE_RE = re.compile(
    r"(?:"
    r"gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{30,}"
    r"|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"
    r"|ntn_[A-Za-z0-9]{30,}"
    r"|pplx-[A-Za-z0-9]{30,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r")"
)

_ENV_REF_RE = re.compile(r"\$\{[^}]+\}|^\$[A-Za-z_][A-Za-z0-9_]*$")
_AUTH_SCHEME_RE = re.compile(r"^(?:bearer|basic|token)\b\s*", re.IGNORECASE)

# Secrets embedded in a larger string: `KEY=value` / `Header: value`, `Bearer value`, `scheme://user:pass@`.
_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_-]*)\s*[=:]\s*([^\s'\"&,;]{4,})")
_SCHEME_VALUE_RE = re.compile(r"\b(Bearer|Basic|Token)\s+([^\s'\"]{8,})", re.IGNORECASE)
_USERINFO_RE = re.compile(r"://[^/\s:@]+:([^/\s@]+)@")
_AUTH_SCHEMES = {"bearer", "basic", "token"}


def is_secret_name(name: str) -> bool:
    parts = re.split(r"[^A-Za-z0-9]+", name.upper())
    return any(part in _SECRET_NAME_PARTS for part in parts) or name.upper().endswith(("TOKEN", "APIKEY"))


def is_env_reference(value: str) -> bool:
    """True when the value only points at env vars (e.g. `${GITHUB_TOKEN}`, `Bearer ${X}`).

    A literal mixed with a reference (`abc123secret${X}`) still counts as a literal secret.
    """
    if not _ENV_REF_RE.search(value):
        return False
    rest = _AUTH_SCHEME_RE.sub("", _ENV_REF_RE.sub("", value).strip())
    return len(rest) < 4


def _path_like(value: str) -> bool:
    return value.startswith(("/", "~", "./", "http://", "https://"))


def find_inline_secrets(text: str) -> list[tuple[str, str]]:
    """(label, value) for every credential embedded in free text. Env references are not secrets."""
    found: list[tuple[str, str]] = []
    for m in _ASSIGN_RE.finditer(text):
        name, value = m.group(1), m.group(2)
        if is_secret_name(name) and value.lower() not in _AUTH_SCHEMES and not _path_like(value):
            found.append((name, value))
    found += [(m.group(1), m.group(2)) for m in _SCHEME_VALUE_RE.finditer(text)]
    found += [("url password", m.group(1)) for m in _USERINFO_RE.finditer(text)]
    found += [("token", m.group(0)) for m in TOKEN_VALUE_RE.finditer(text)]
    seen: set[str] = set()
    unique = []
    for label, value in found:
        if value not in seen and not is_env_reference(value):
            seen.add(value)
            unique.append((label, value))
    return unique


def looks_like_token(value: str) -> bool:
    return bool(TOKEN_VALUE_RE.search(value))


def mask(value: str) -> str:
    if len(value) <= 8:
        return f"****({len(value)} chars)"
    return f"{value[:4]}****({len(value)} chars)"


def redact_text(text: str, extra: list[str] | tuple[str, ...] = ()) -> str:
    """Mask embedded credentials and token shapes in free text, plus any `extra` known-sensitive values."""
    values = [v for _, v in find_inline_secrets(text)] + [v for v in extra if len(v) >= 4]
    for value in sorted(set(values), key=len, reverse=True):
        text = text.replace(value, mask(value))
    return text


def redact_url(url: str) -> str:
    parts = urlsplit(url)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "****@" + netloc.split("@", 1)[1]
    query = urlencode(
        [(k, mask(v) if is_secret_name(k) else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    )
    return redact_text(urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment)))


def redact_args(args: list[str]) -> list[str]:
    """Mask embedded credentials in each arg, and the whole value that follows a secret-named flag."""
    out: list[str] = []
    previous_is_secret_flag = False
    for arg in args:
        if previous_is_secret_flag and not arg.startswith("-") and not is_env_reference(arg):
            out.append(mask(arg))
        elif arg.startswith(("http://", "https://")):
            out.append(redact_url(arg))
        else:
            out.append(redact_text(arg))
        previous_is_secret_flag = arg.startswith("-") and "=" not in arg and is_secret_name(arg)
    return out
