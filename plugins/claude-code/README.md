# Claude Code

**Label:** Documented; not installed or tool-called. On 2026-11-28 the packaged
copy passed `claude plugin validate --strict` with Claude Code 2.1.325 (only
icon and marketplace-install advice). Validation is not a tool-call test.

This overlay turns the root package into a Claude Code plugin:

- `.claude-plugin/plugin.json` - plugin metadata.
- `.mcp.json` - stdio server entry (`ajax mcp`).
- root `skills/ajax/SKILL.md` - canonical skill, namespaced `ajax:ajax`.

```sh
./plugins/package.sh claude-code /tmp/ajax-claude
claude plugin validate --strict /tmp/ajax-claude
claude --plugin-dir /tmp/ajax-claude
claude mcp list
```

Use an absolute `command` in `.mcp.json` when Claude Code is launched from a GUI
and does not inherit your shell `PATH`. The plugin's root `.mcp.json` is the
authoritative MCP file; do not also add the server under `~/.claude/.mcp.json`.

stdio MCP is Claude Code-only. On claude.ai and Cowork the bundled server does
not run, so those surfaces are skill-only; do not present the MCP tools as
available there.
