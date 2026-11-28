# Cursor

**Label:** Documented, not tested. Cursor was not installed while preparing
this package.

Cursor loads the root Agent Plugins package directly. The overlay adds a Cursor
native manifest and `.cursor/mcp.json`; in a packaged directory Cursor uses the
native manifest, while the root files remain available to other hosts. Do not
also add a second manual server entry for `ajax`.

```sh
./plugins/package.sh cursor /tmp/ajax-cursor
```

Install the packaged directory from Cursor's Customize/plugin flow, then verify
the skill and the two `ajax` tools in a session. For a manual project server
instead, `.cursor/mcp.json`:

```json
{"mcpServers": {"ajax": {"command": "ajax", "args": ["mcp"]}}}
```

GUI launches do not inherit a shell `PATH`; use the absolute `ajax` path in the
server config. Cursor can also import `.claude/` or other configs; keep one
registration to avoid duplicate tools.

The server reviews the directory Cursor gives the child process. Confirm the
report scope before trusting it, and use an operator-local cwd override if the
host starts the server elsewhere.
