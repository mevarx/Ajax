# Devin CLI

**Label:** Documented, not tested. Devin CLI was not installed or signed in
while preparing this package.

Devin loads Claude-layout and Agent Plugins packages, but this overlay makes
the format explicit:

- `.devin-plugin/plugin.json` - Devin manifest.
- `.mcp.json` - plugin MCP servers; it wins over a portable `mcp.json` with the
  same server name.
- root `skills/ajax/SKILL.md` - namespaced skill.

```sh
./plugins/package.sh devin /tmp/ajax-devin
devin plugins install --local /tmp/ajax-devin
devin mcp list
```

The plugin ships `.mcp.json`, so do not additionally run
`devin mcp add ajax -- ajax mcp` for the same installation; that creates a
second registration. Use the manual command only when you are not using the
plugin's MCP entry.

The local plugin installation links the directory; it is not published. A local
stdio server is unavailable to Devin cloud sessions, which run in a remote
environment. Treat cloud MCP access as blocked unless Ajax is installed in that
environment and the workspace is configured there; do not imply support from a
local install.
