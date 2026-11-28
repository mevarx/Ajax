# Hermes

Ajax is a portable Agent Plugins v1 package. The root `plugin.json`, `mcp.json`
and `skills/ajax/SKILL.md` are the files Hermes installs; this directory is
operator documentation, not a second plugin.

## Prerequisite

Build and install the CLI, keeping the executable on `PATH`:

```sh
go install github.com/mevarx/ajax/cmd/ajax@v0.1.0
ajax version
```

The release is source-only; use a patched Go toolchain to build Ajax.
A desktop-launched Hermes may not inherit a shell `PATH`. If discovery fails, use
an absolute executable path only in the operator's local MCP configuration.

## Install and verify

```sh
hermes plugins install https://github.com/mevarx/Ajax --ref <full-commit-sha> --no-enable
hermes plugins validate <checkout-at-that-sha>
hermes plugins enable ajax
hermes plugins doctor
```

Open a scratch Git repository with one staged text file, then ask Hermes to call
the discovered `review_staged` tool once. A staged synthetic GitHub token must
return `verdict: blocked` with the same snapshot ID as `ajax gate --staged
--format json`, exit status 1, and no token value in the result. A clean staged
file must return `pass`.

The plugin-ready workspace is supplied as `AJAX_WORKSPACE` from
`${workspaceFolder}`. The server binds that path at launch; the model cannot
choose a repository or policy. See the [security policy](https://github.com/mevarx/Ajax/blob/v0.1.0/SECURITY.md).

## Evidence status

- Package validation and a real MCP `review_staged` call were exercised locally
  against a scratch Hermes home and a staged fixture.
- The optional [GitHub Actions permissions swarm](https://github.com/mevarx/Ajax/blob/v0.1.0/docs/actions-permissions-swarm.md) is a CLI handoff, not an MCP tool. Two native Hermes children were exercised in a delegation-only test harness with a loopback model fixture. Normal desktop isolation and live-model accuracy were not verified.

## Troubleshooting

Run `ajax version` and `ajax doctor` from the target repository. `doctor` checks
that Git snapshot capture works; it does not scan findings or prove Hermes can
reach the server. If tools do not appear, run `hermes plugins doctor`, confirm
the plugin is enabled, restart the gateway as instructed, and verify the
`ajax` executable launched by the host. Exit 2 from a review means incomplete or
invalid input, never a pass.
