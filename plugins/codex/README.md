# OpenAI Codex

**Label:** Documented, not tested. The local Codex client was not installed
while preparing this package.

Codex accepts the root Agent Plugins package (`plugin.json` + `mcp.json` +
`skills/`). The overlay adds `.codex-plugin/plugin.json`, the documented
compatibility fallback, plus `.mcp.json`.

For a local repository marketplace, put the marketplace file at the marketplace
root, not inside the plugin:

```text
$REPO_ROOT/.agents/plugins/marketplace.json   # plugins[] entries, source.path
```

Then `codex plugin marketplace add <owner/repo>` and install/enable the plugin.
Use the plugin's MCP entry **or** register the server directly in
`~/.codex/config.toml`, not both:

```toml
[mcp_servers.ajax]
command = "ajax"
args = ["mcp"]
```

Run Codex from the repository to review, or set the operator's cwd in its
config. Cloud Codex runs elsewhere; a local stdio server is unavailable there
unless the binary is installed in that environment. Do not claim cloud support
from a local config check.
