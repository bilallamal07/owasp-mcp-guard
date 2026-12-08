# owasp-mcp-guard — build log (2026-11-01)

Plan: ~/.claude/plans/glimmering-sauteeing-star.md

- [x] 1. Scaffold the project (uv, mcp 2.3.0, httpx2, anyio). pip-audit found no known vulnerabilities.
  - The SDK is v2: `FastMCP` was renamed to `mcp.server.mcpserver.MCPServer`, and the client is `mcp.Client`.
    I checked this against the installed source.
- [x] 2. models, redact, configs. Found 21 real servers (6 user, 13 local, 1 Desktop, 1 Cursor). No secret values in the summary.
- [x] 3. Config rules. On the real configs: 3 high, 12 medium, 7 info. All secrets masked, 0 token-shaped strings in the report.
- [x] 4. Tool rules and TOFU pins. Each MCP03 indicator, the Postmark BCC case, and the pin/approve lifecycle are tested.
- [x] 5. Live scan. Tested end to end against a real stdio fixture server, including a rug pull. confirm=false launches nothing.
- [x] 6. Source rules. Vulnerable and safe fixtures for Python and JS. The project's own 16 files give 0 findings.
- [x] 7. MCPServer with 5 tools, tested through an in-process `mcp.Client`. ruff, format and `mypy --strict` are clean.
- [x] 8. Registered at user scope. `claude mcp get owasp-mcp-guard` shows Connected.
- [x] 9. README written.

## Verified
- `uv run pytest -q`: 37 passed
- `ruff check`, `ruff format --check`, `mypy src tests` (strict): clean
- `pip-audit`: no known vulnerabilities

## Working notes
- Added beyond the plan: SRC-HARDCODED-BCC (the course's Postmark case can't be seen in tool descriptions).
- The self-scan flagged our own descriptions for mentioning `.mcp.json` (TOOL-SENSITIVE-PATH). I kept the rule
  strict and reworded the descriptions. A regression test now checks that our own tool surface passes our rules.
- MCP06 uses the official roadmap title ("Intent Flow Subversion"), not the `references/` title.

## Code review fixes (2026-11-01)
Each item got a failing test first (`tests/test_review_fixes.py`), then the fix.
- [x] Secret leaks: args `--flag=value` / `KEY=value` / Bearer, URL passwords, error messages redacted before
  truncation, JS evidence redacted.
- [x] Pins: the fingerprint covers titles, output schema and annotations; new tools give TOOL-NEW-TOOL, removed
  ones TOOL-REMOVED; approval takes the reviewed sha256 and rejects a tool that changed again.
- [x] Human gate (design change): a nonce was proposed, but the model can read a nonce and pass it back itself.
  Used MCP elicitation instead (SDK `Resolve`/`Elicit`): an approval dialog the model can't fill in.
  It fails closed when the client has no elicitation support. Tested on the 2026-07-28 and legacy protocol paths,
  plus a forged `approval` argument (rejected, not in the input schema).
- [x] Unapproved project `.mcp.json` servers can't be live-scanned.
- [x] Hidden characters: tag block (ASCII smuggling, decoded in the evidence), bidi isolates, soft hyphen. A guard
  test keeps literal invisible characters out of our own source.
- [x] Pinning: exact semver / PEP 440 only; more docker value flags; `bash -lc`, `cmd /c`, `powershell -Command`.
- [x] #11 A malformed server block (Pydantic per server) is reported by name and skipped; the rest still scan.
- [x] #12 Unreadable project folders (EACCES) no longer crash the config scan.
- [x] #13 The httpx2 client made for header-auth HTTP servers is closed after the live scan.
- [x] Minors: `subprocess.getoutput`/`getstatusoutput` always flagged; camelCase destructive names; `os.walk`
  prunes vendor dirs; `pydantic` declared as a direct dependency.
- [x] Self-scan gap: the test now includes the output schema, which caught one description mentioning
  `.mcp.json`; reworded.

### Verified after the fixes
- `uv run pytest -q`: 94 passed
- `ruff check`, `ruff format --check`, `mypy src tests` (strict): clean
- `pip-audit`: no known vulnerabilities
- Real configs: 22 servers, 3 sources, 0 parse errors, 22 findings. The value-leak check matched 2 values, both
  non-secret (a localhost URL that another server also uses as its address, and the public Supabase `project_ref`).
- Live stdio self-scan of the registered server: 5 tools, 0 findings. `claude mcp get owasp-mcp-guard`: Connected.
- Not verified: the approval dialog inside Claude Code itself. Elicitation support is confirmed only from
  strings in the Claude Code 2.1.316 binary and from in-process SDK tests.

## Clean Code pass (2026-11-01)
- [x] One `Rule` type (models.py) replaces the duplicated 7-argument `_finding`/`_f` helpers; every rule's
  metadata is declared once. rules_* files went from 831 to 679 lines.
- [x] `scan_python` split into `_check_call` / `_check_dict` / `_check_assign`; one BCC/CC test for both.
- [x] JS rules carry their own evidence function, so the rule-ID branches in `scan_js` are gone. The TOOL-COMMENT
  special case moved into the regex.
- [x] `PinStore.check` renamed `reconcile` (it writes); `rug_pulls`/`new` renamed `pin_findings`/`first_pinned`.
  The `newly_pinned` output field is unchanged (public API).
- [x] Deleted unused `PinStore.pending()`; `SOURCE_SUFFIXES` named once.
- Verified: snapshot of scanner output (real configs, synthetic configs, a source corpus hitting every SRC rule,
  tool defs hitting every TOOL rule) is identical before/after, except one intended fix: an empty `<!-- -->`
  before a real hidden comment used to hide it (regression test added). 95 passed; ruff, mypy clean.

## `audit` prompt / slash command (2026-11-01)
- [x] `@mcp.prompt` `audit` (no args) runs `list_mcp_servers` + `scan_mcp_configs` server-side and returns one
  user message with both JSON results and summary instructions; never launches a server.
- [x] Test: prompt listed through a real client, message holds both sections, fake token absent. 96 passed; ruff, mypy clean.
- [x] Real stdio launch (`uv --directory ... run owasp-mcp-guard`): prompt listed, message 13,883 chars, 0 high.
- Claude Code 2.1.316 shows MCP prompts as `/<server>:<prompt> (MCP)` (internal name `mcp__<server>__<prompt>`),
  so the menu entry is `/owasp-mcp-guard:audit (MCP)`. Not yet seen in the UI: needs a `/mcp` reconnect first.

## Done 2026-12-08
- [x] CFG-UNPINNED looks past wrapper commands: the first npx/uvx/bunx/pnpx/pipx/docker token anywhere in
  command + args is the runner. Test first (`test_unpinned_package_behind_a_wrapper_command`), then the fix.
  Real configs: 7 -> 8 unpinned (`perplexity-ask` behind `mcp-keychain-env` now caught). 97 passed; ruff, format,
  mypy strict clean.
- [x] Live scan run on a real third-party server (`memory`) inside Claude Code: approval dialog works, rug-pull
  detection fired on the 1.0.0 -> 2.2.3 change, pins approved after review.

## Open / not done
- Known limit: a non-runner server whose args contain a path ending in `/npx` (or `/docker`, ...) would be read as a
  runner. Unlikely; no real config hits it.
- `pnpm dlx` / `npm exec` are not recognised as package runners.
