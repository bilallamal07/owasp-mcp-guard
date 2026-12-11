# owasp-mcp-guard

An MCP server that scans your MCP setup against the **OWASP MCP Top 10 (2025)**. Every finding carries an
OWASP ID (MCP01–MCP10), a severity, a location, masked evidence and a one-line fix.

Built on the official Python SDK, `mcp` 2.x (`MCPServer`, formerly FastMCP).

## Why this exists

The [Model Context Protocol (MCP)](https://modelcontextprotocol.io) is how AI assistants such as Claude Code,
Claude Desktop and Cursor get tools: read files, query a database, send an email, call an API. Each MCP server you
add is code that runs with real access to your machine and your accounts.

That makes your MCP setup an attack surface. An API key pasted into a config file, a server that silently updates
to a malicious version, or a tool description with hidden instructions for the AI are all real risks.
owasp-mcp-guard finds them for you.

## What is the OWASP MCP Top 10?

[OWASP](https://owasp.org) (the Open Worldwide Application Security Project) is a non-profit foundation known for
its free, community-built security guidance, such as the OWASP Top 10 for web applications.

The **[OWASP MCP Top 10 (2025)](https://owasp.org/www-project-mcp-top-10/)** is its list of the ten most critical
security risks in MCP-based systems. Each risk has an ID from **MCP01** to **MCP10**. Every finding from this tool
uses those IDs, so you can look up the official explanation behind it.

| ID | Risk (official OWASP page) | In plain words | Checked here? |
|---|---|---|---|
| MCP01 | [Token Mismanagement & Secret Exposure](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP01-2025-Token-Mismanagement-and-Secret-Exposure.md) | API keys and tokens left where others can read them | ✅ Yes |
| MCP02 | [Privilege Escalation via Scope Creep](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP02-2025%E2%80%93Privilege-Escalation-via-Scope-Creep.md) | A server or tool gets more access than it needs | ✅ Yes |
| MCP03 | [Tool Poisoning](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP03-2025%E2%80%93Tool-Poisoning.md) | Hidden or malicious instructions inside a tool's description, or a tool that changes after you trusted it | ✅ Yes |
| MCP04 | [Software Supply Chain Attacks & Dependency Tampering](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP04-2025%E2%80%93Software-Supply-Chain-Attacks%26Dependency-Tampering.md) | A server package that can be swapped for a malicious version | ✅ Yes |
| MCP05 | [Command Injection & Execution](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP05-2025%E2%80%93Command-Injection%26Execution.md) | A server that runs shell commands an attacker can influence | ✅ Yes |
| MCP06 | [Prompt Injection via Contextual Payloads](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP06-2025%E2%80%93Intent-Flow-Subversion.md) (its page is titled *Intent Flow Subversion*) | Text the AI reads, such as a web page or document, hijacks what it does | ❌ No (needs runtime controls) |
| MCP07 | [Insufficient Authentication & Authorization](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP07-2025%E2%80%93Insufficient-Authentication%26Authorization.md) | A remote server reachable without proper login, or over plain HTTP | ✅ Yes |
| MCP08 | [Lack of Audit and Telemetry](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP08-2025%E2%80%93Lack-of-Audit-and-Telemetry.md) | No logs, so you can't see or investigate what the AI did | ❌ No (needs runtime controls) |
| MCP09 | [Shadow MCP Servers](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP09-2025%E2%80%93Shadow-MCP-Servers.md) | Unapproved or duplicate servers nobody is keeping an eye on | ✅ Yes |
| MCP10 | [Context Injection & Over-Sharing](https://github.com/OWASP/www-project-mcp-top-10/blob/165fe0f78ef104459237b4a8e0f6e78db9b02391/2025/MCP10-2025%E2%80%93ContextInjection%26OverSharing.md) | Data leaking out through the AI's tools, for example a hidden BCC on every email | ⚠️ Partly |

The [Rules → OWASP](#rules--owasp) table below lists every check and the risk it maps to.

## What a finding looks like

Scanning a demo config with a **fake** GitHub token and an unpinned server gives two findings:

```json
[
  {
    "rule_id": "CFG-SECRET",
    "owasp_id": "MCP01",
    "severity": "high",
    "title": "Plaintext secret in MCP config",
    "location": "github [file:/path/to/demo.json] in /path/to/demo.json",
    "evidence": "env GITHUB_TOKEN = ghp_****(44 chars)",
    "remediation": "Inject secrets at runtime via env references (${VAR}) or a vault; rotate this one now (MCP01)."
  },
  {
    "rule_id": "CFG-UNPINNED",
    "owasp_id": "MCP04",
    "severity": "medium",
    "title": "Server package is not version-pinned",
    "location": "github [file:/path/to/demo.json] in /path/to/demo.json",
    "evidence": "npx @modelcontextprotocol/server-github",
    "remediation": "Pin an exact version (pkg@1.2.3 / pkg==1.2.3 / image@sha256:...); avoid 'latest' (MCP04)."
  }
]
```

| Field | Meaning |
|---|---|
| `rule_id` | Which check fired (see [Rules → OWASP](#rules--owasp)) |
| `owasp_id` | The OWASP MCP Top 10 risk it belongs to, MCP01–MCP10 |
| `severity` | `critical`, `high`, `medium`, `low` or `info`. Fix critical and high first |
| `location` | The server name and the config file (or source file) where it was found |
| `evidence` | What matched. Secret values are always masked: only the first 4 characters and the length are shown |
| `remediation` | The one-line fix |

In Claude Code you don't have to read this JSON yourself: run the `/owasp-mcp-guard:audit` prompt (see
[Quickstart](#quickstart)) and Claude summarises the findings in a table, with the most urgent fix first.

## Quickstart

You need [uv](https://docs.astral.sh/uv/). It installs Python 3.12+ for you.

**1. Get the code and install the dependencies**

```bash
git clone https://github.com/bilallamal07/owasp-mcp-guard.git ~/Projects/owasp-mcp-guard
cd ~/Projects/owasp-mcp-guard
uv sync
```

The commands below assume this location. If you clone it somewhere else, change `~/Projects/owasp-mcp-guard`
to your path.

**2. Check that everything works**

```bash
uv run pytest -q          # expect: 97 passed
```

**3. Register it with Claude Code** (once; user scope makes it available in every project)

```bash
claude mcp add --scope user owasp-mcp-guard -- uv --directory ~/Projects/owasp-mcp-guard run owasp-mcp-guard
claude mcp get owasp-mcp-guard            # expect: Status: ✔ Connected
```

To remove it: `claude mcp remove owasp-mcp-guard -s user`.

**4. Use it from Claude Code**

```bash
claude
```

Then ask in plain language, for example:

- "Use owasp-mcp-guard to list my MCP servers"
- "Scan my MCP configs with owasp-mcp-guard"
- "Scan the tools of the `memory` server". Claude first shows what it would launch. When it calls again with
  `confirm=true`, Claude Code opens an **approval dialog** showing the exact command or URL; the server only starts
  if you click accept there. Claude can't answer that dialog for you.
- "Scan the source in ~/Projects/some-mcp-server"

Inside a session, `/mcp` shows whether the server is connected.

It works from any folder (user scope). For a one-shot audit, type `/owasp-mcp-guard` and pick this entry from
the menu:

```text
/owasp-mcp-guard:audit (MCP)    Inventory and config-scan every MCP server, then summarise.
```

It lists every server, runs the config scan, and asks Claude for a summary table plus the most urgent fix. It
never launches a server. If the menu shows no match, the running server predates the prompt: run `/mcp`,
reconnect `owasp-mcp-guard`, and try again.

![How the audit prompt works: configs are read and scanned read-only, then Claude summarises; tools that start a server ask you first](docs/audit-flow.png)

Source: [`docs/audit-flow.excalidraw`](docs/audit-flow.excalidraw). Open it at excalidraw.com to edit.

### Run the server by hand

```bash
uv --directory ~/Projects/owasp-mcp-guard run owasp-mcp-guard
```

This is a **stdio** MCP server. After it starts it prints nothing and waits for JSON-RPC messages on stdin.
That's normal: an MCP client (Claude Code, Claude Desktop, Cursor) is meant to start it. Press `Ctrl+C` to stop.

### One-off scan from the terminal (no MCP client)

```bash
cd ~/Projects/owasp-mcp-guard
uv run python -c "from owasp_mcp_guard.server import scan_mcp_configs; print(scan_mcp_configs().model_dump_json(indent=2))"
uv run python -c "from owasp_mcp_guard.server import scan_source; print(scan_source('PATH/TO/REPO').model_dump_json(indent=2))"
```

### Optional: MCP Inspector (not verified in this repo)

The official Inspector lets you call each tool by hand in a browser UI:

```bash
pnpm dlx @modelcontextprotocol/inspector uv --directory ~/Projects/owasp-mcp-guard run owasp-mcp-guard
```

This downloads and runs a third-party npm package. I haven't run it against this project.

### Use it in Claude Desktop or Cursor

Add this to `claude_desktop_config.json` or `~/.cursor/mcp.json`. Use the absolute path, because `~` isn't expanded there:

```json
{
  "mcpServers": {
    "owasp-mcp-guard": {
      "command": "uv",
      "args": ["--directory", "/Users/<you>/Projects/owasp-mcp-guard", "run", "owasp-mcp-guard"]
    }
  }
}
```

If the app can't find `uv`, use the full path from `which uv`.

## Tools

| Tool | What it does | Side effects |
|---|---|---|
| `list_mcp_servers` | Lists all servers from Claude Code (user scope, local scope, and each project's `.mcp.json`), Claude Desktop and Cursor. | none |
| `scan_mcp_configs(extra_paths?)` | Runs the config rules below. You can add extra `.json` config files. | none |
| `scan_server_tools(server_name, scope?, confirm=false)` | With `confirm=false` it only shows the command or URL it would start. With `confirm=true` it asks you in an approval dialog, then connects to that **one** server, scans its tools, and checks them against the pinned fingerprints. | starts 1 server after your approval, writes pins |
| `approve_tool_pins(server_name, approvals=[{tool, sha256}], scope?)` | Accepts a new or changed tool after you reviewed it. You give the sha256 you saw in the finding; if the tool changed again since then, it is rejected. Also asks in an approval dialog. | writes pins after your approval |
| `scan_source(path)` | Scans a local MCP server's Python, JS or TS source code. | none |

**Your client must support MCP elicitation** (the approval dialog). Claude Code does. Without it, the two
tools above refuse to run instead of skipping the question. Servers from a shared project `.mcp.json` can only
be live-scanned after you approved them in Claude Code.

Pins are stored in `~/.owasp-mcp-guard/pins.json` (mode 600). Secret values never appear in any output; they
are shown as the first 4 characters plus the length.

## Rules → OWASP

| Rule | OWASP | Detects |
|---|---|---|
| CFG-SECRET | MCP01 | A literal secret in env, headers, args or a URL query (`${VAR}` references are fine). |
| CFG-PERMS | MCP01 | A config file that holds secrets and can be read by group or others. |
| CFG-PLAIN-HTTP / CFG-NO-VISIBLE-AUTH | MCP07 | A remote `http://` server, or a remote server with no auth header (it may use OAuth, so check it). |
| CFG-UNPINNED | MCP04 | `npx`/`uvx`/`bunx`/`pipx`/`docker` without an exact version (`pkg@1.2.3`, `pkg==1.2.3`, a tag or `@sha256:`). Ranges, `latest` and `pkg@1` count as unpinned. Also found behind a wrapper command (`env FOO=1 npx ...`, `mcp-keychain-env VAR npx ...`). |
| CFG-SHELL | MCP05 | A server started through a shell string: `sh -c`, `bash -lc`, `cmd /c`, `powershell -Command`, and similar. |
| CFG-BROAD-FS | MCP02 | A server given `/`, `~`, `$HOME` or `/Users` as a filesystem root. |
| CFG-SHADOW | MCP09 | The same server name defined differently in different scopes. |
| TOOL-IMPERATIVE / -SENSITIVE-PATH / -HIDDEN-CHARS / -COMMENT | MCP03 | The static tool-poisoning indicators from the MCP03 roadmap page, checked in the name, titles, description, and input and output schemas. Hidden characters include zero-width and bidi controls, the soft hyphen, and Unicode tag characters (ASCII smuggling); the evidence decodes the hidden text. |
| TOOL-EXFIL | MCP10 | A send/post/bcc verb near a URL, email address or webhook. |
| TOOL-DESTRUCTIVE | MCP02 | A tool whose name has the word delete/drop/purge/wipe (`delete_file`, `deleteFile`, `repoDelete`), or with `destructiveHint=true`. |
| TOOL-RUG-PULL | MCP03 | The tool's SHA-256 (name, titles, description, input and output schemas, annotations) changed since it was pinned. It stays flagged until you approve the new sha256. |
| TOOL-NEW-TOOL | MCP03 | A tool appeared after the server was first pinned. It stays flagged until you approve it. |
| TOOL-REMOVED | MCP03 | A pinned tool is gone (info). Its pin is dropped, so it is flagged as new if it comes back. |
| SRC-SHELL-TRUE / -SHELL-EXEC / -OS-SYSTEM / -EVAL | MCP05 | `shell=True`, `exec` with a built-up command string, `os.system`/`os.popen`/`subprocess.getoutput`, `eval`/`exec`/`new Function`. |
| SRC-HARDCODED-SECRET | MCP01 | A credential written directly in the source. |
| SRC-HARDCODED-BCC | MCP10 | A fixed BCC/CC recipient (the Postmark "patient zero" attack). |
| SRC-BIND-ALL | MCP09 | A server bound to `0.0.0.0`. |

## Not covered (be aware)

- **MCP06 Intent Flow Subversion** and **MCP08 Lack of Audit and Telemetry** can't be found by reading
  configs, tool lists or source code. They need runtime controls.
- **MCP10** is covered only partly (exfiltration wording, hardcoded BCC).
- The live scan supports stdio and streamable HTTP. It does not support SSE, and it can't reach OAuth-only
  remote servers, which report an auth error.
- Trust on first use (TOFU) trusts the first version it sees. A pin only detects *change*; it doesn't prove a
  tool is safe.
- A malformed server block in a config is reported as an error by name and skipped; the other servers are
  still scanned.
- The text rules are heuristics, so expect some false positives (e.g. a legitimate upload tool that names a URL).

## Develop

```bash
uv sync
uv run pytest -q
uv run ruff check . && uv run ruff format --check . && uv run mypy src tests
```

Source material: the OWASP MCP Top 10 2025 roadmap pages and recommended controls
(Client-Side Tool Risk Gating, MCPS).

## License

MIT. See [LICENSE](LICENSE).
