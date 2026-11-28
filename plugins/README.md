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

The bounded transport is wired into `ajax mcp` and tested with the real binary
against a staged Git fixture. Individual harness installations are not verified.
Do not label a host supported before a clean-profile install starts the server
in the correct repository and a fixture tool call returns a report.

## Evidence labels

No host here is claimed as exercised. Nothing was installed, enabled, or
signed in while preparing this package; vendor documentation, the manifests in
this repository, and the installed read-only validators named per host were
checked.

| Host | Surface | Overlay | Label |
| --- | --- | --- | --- |
| Hermes Agent | local CLI/desktop | none (portable root) | Documented; manifest validated, not installed |
| Claude Code | local CLI | `.claude-plugin/`, `.mcp.json` | Documented; manifest validated, not installed |
| OpenAI Codex | local CLI/IDE | `.codex-plugin/`, `.mcp.json` | Documented, not tested |
| Cursor | IDE/CLI | `.cursor-plugin/`, `.cursor/mcp.json` | Documented, not tested |
| Google Antigravity | CLI and App, tested separately | `.antigravity-plugin/`, `mcp_config.json` | Experimental, documented, not tested |
| Devin CLI | local CLI | `.devin-plugin/`, `.mcp.json` | Documented, not tested |
| Devin cloud | remote workspace | none | Blocked: a local stdio process is not available in the remote environment |

## The workspace is operator-configured

Both tools review the repository the server process was launched in. The model
cannot pass a workspace, path, ref, URL, command, or policy. Hosts differ in the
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
secrets. `env` and `cwd` are deliberately omitted so the operator's host
configuration owns them. Ajax itself needs no account, key, or network.
