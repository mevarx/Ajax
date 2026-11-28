# Hermes Agent

**Label:** Documented; not installed or tool-called. On 2026-11-28
`hermes plugins validate` and `hermes plugins doctor --ci` passed on a packaged
copy with Hermes Agent v0.23.3. Doctor reported runtime discovery, manifest
parsing, import, and registration passed; it did not start the MCP child or
call a tool, so this is not a skill-discovery or tool-call test.

The root `plugin.json`, `mcp.json`, and `skills/` form the portable package
Hermes loads. Build and install the CLI first; the MCP entry runs `ajax mcp`.

```sh
go install ./cmd/ajax
./plugins/package.sh hermes /tmp/ajax-hermes
hermes plugins validate /tmp/ajax-hermes
hermes plugins install <git-url-or-owner/repo> --no-enable
hermes plugins enable ajax
```

After enabling, confirm the qualified skill appears as `ajax:ajax` and the
server's tools appear in the session inventory, typically
`mcp__ajax__review_staged` and `mcp__ajax__review_range`. `hermes mcp test` may
inspect native config only; it is not proof that a portable package's server
was discovered.

Portable `mcp.json` does not carry a personal workspace path. If Hermes starts
the child outside the repository being reviewed, add an operator-local
`mcp_servers.ajax` entry with the correct working directory (when supported by
the installed version) instead of changing the shared package. Never put
credentials in `mcp.json`; portable `env` values are package data, not a secret
store.
