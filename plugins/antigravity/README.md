# Google Antigravity

**Label:** Experimental, documented, not tested. The CLI and desktop App were
not installed; verify each surface separately because plugin and MCP behavior
can differ.

Antigravity does not load the root Agent Plugins package as its own manifest.
Use the overlay:

- `.antigravity-plugin/plugin.json` - Antigravity manifest, which takes
  precedence over a root `plugin.json` in multi-tool repositories.
- `mcp_config.json` - the only bundled MCP file Antigravity reads.
- root `skills/ajax/SKILL.md` - namespaced skill.

```sh
./plugins/package.sh antigravity /tmp/ajax-antigravity
agy plugin validate --strict /tmp/ajax-antigravity
agy plugin install /tmp/ajax-antigravity
agy plugin list
```

Antigravity ignores `.mcp.json` and `mcp.json`; do not rename the config.
Global servers live in `~/.gemini/config/mcp_config.json`, workspace servers in
`<workspace>/.agents/mcp_config.json`. Use an absolute `command` for GUI use.

The package has no logo, so it is not ready for Marketplace submission; local
validation/install is the supported path here.
