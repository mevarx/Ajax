# Ajax agent integrations

The repository root is the canonical **Agent Plugins 1.0.0** package:
`plugin.json`, `mcp.json`, `skills/ajax/SKILL.md`. Each host directory is a thin
overlay or recipe, not a second implementation. `package.sh` copies the root
package and one overlay into an empty directory so the result explains itself
offline.

```sh
./plugins/package.sh claude-code /tmp/ajax-claude
```

The server is launched as `ajax mcp`. Build it with `go install ./cmd/ajax` and
put the resulting `ajax` binary on the host's `PATH`, or replace `command` with
an absolute executable path in the host's own config. The package never
downloads, installs, updates, or signs in to anything.

## Implementation status

The real MCP binary was tested against a staged Git fixture. The [Hermes integration](hermes/README.md) was exercised in a scratch profile. The [Hermes swarm smoke test](../docs/actions-permissions-swarm.md) verifies a separate, isolated two-worker path; swarm commands are not exposed as MCP tools.

| Host | Surface | Overlay | Label |
| --- | --- | --- | --- |
| Hermes Agent | local runtime | none (portable root) | Installed in a scratch profile; staged tool call matched the CLI snapshot |
| Claude Code | local CLI | `.claude-plugin/`, `.mcp.json` | Documented; manifest validated, not installed |
| OpenAI Codex | local CLI/IDE | `.codex-plugin/`, `.mcp.json` | Documented, not tested |
| Cursor | IDE/CLI | `.cursor-plugin/`, `.cursor/mcp.json` | Documented, not tested |
| Google Antigravity | CLI and App (separate surfaces) | `.antigravity-plugin/`, `mcp_config.json` | Experimental, documented, not tested |
| Devin CLI | local CLI | `.devin-plugin/`, `.mcp.json` | Documented, not tested |
| Devin cloud | remote workspace | none | Blocked: a local stdio process is not available in the remote environment |

## The workspace is operator-configured

Both tools review the repository bound at launch through `AJAX_WORKSPACE` or,
if unset, the working directory. The model cannot override the workspace,
policy, command, or endpoint. Range review accepts only full local commit IDs. Hosts differ in the
working directory they give a bundled MCP server: some use the opened project,
others may use the installed plugin root. Before trusting a result, check that
the report's `scope` and `snapshot_id` correspond to the repository the user is
working in. If the host launches servers from the plugin root, use an
operator-local host config entry that sets the intended working directory, or
launch the host from the target repository. Do not add a workspace argument to
the tool surface.

## Do not register the server twice

Discovery-based hosts import several config sources. Installing this package
and also adding a manual `ajax` server entry produces two server processes and
duplicate tools. Keep the plugin's own MCP entry, or one manual entry, but not
both. The authoritative MCP file per host is named in each host directory.

## Generic manual stdio recipe

If a host's native plugin surface is unresolved, use its ordinary MCP client
configuration instead of claiming plugin support. Launch the server from the
repository to review, or set the host's own cwd option there:

```json
{
  "mcpServers": {
    "ajax": {
      "command": "/absolute/path/to/ajax",
      "args": ["mcp"]
    }
  }
}
```

For a GUI host that does not inherit `PATH`, the absolute `command` is
required. Keep the entry in one config source only.

## MCP revision

The transport implements the initialization-based MCP revisions through
`2025-11-25` and advertises that set during `initialize`. The stateless
`2026-07-28` revision (`server/discover` plus per-request `_meta`) is not
implemented; dual-era clients fall back to `initialize`. A host that only
supports the newer revision is unsupported, not silently emulated.

## No credentials, no network

The manifests contain no tokens, cookies, personal paths, or environment
secrets. The portable `mcp.json` maps `${workspaceFolder}` to `AJAX_WORKSPACE`
for Hermes. On a host that does not expand the placeholder, use a host-local
launch configuration and verify the snapshot before trusting results. The
deterministic gate needs no account, key, or network.
