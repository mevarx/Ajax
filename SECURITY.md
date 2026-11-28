# Security policy

## Review boundary

Ajax reads an exact staged index or two pinned commit objects through Git. Its
deterministic gate does not execute reviewed code, fetch dependencies, probe
networks, or modify the repository. Optional AI review and the swarm handoff are
opt-in and can send redacted changed-source lines to an operator-approved model
endpoint. Redaction is bounded best effort, not a confidentiality guarantee.

A `pass` covers only the checks and files shown as complete in that report.
`blocked` and `incomplete` must never be treated as shipping approval. The MCP
server is read-only, exposes `review_staged` and `review_range`, and binds its
workspace at launch. It cannot choose a policy, path, ref, command, or model
endpoint at tool-call time.

## Build provenance

The reviewed source is portable; no release binary is embedded in this
repository. Operators must build or install the executable themselves and keep
it on the host `PATH` (or configure an absolute path in their local host config).
Ajax does not self-update or download code at runtime. A source commit does not
attest a binary that someone else built. A source-mode `govulncheck ./...`
result does not certify other toolchains, module versions, or build targets.
Use a patched Go toolchain and check the dependencies and build configuration
you actually ship.

## Reporting

Private vulnerability reporting is not currently enabled on the GitHub
repository. Do not open a public issue containing a live credential, exploit, or
unredacted sensitive source. Ask the maintainer for a private channel before
sharing those details, and revoke any exposed credential independently.

## Supported surface

| Surface | Status |
|---|---|
| CLI staged/range gate | Supported; tested locally |
| Read-only stdio MCP | Exercised through an installed Hermes plugin in a scratch home |
| Hermes native analyst swarm | [Two-worker `actions-write-all` smoke test](docs/actions-permissions-swarm.md) passed with a delegation-only parent, no callable child tools, and a loopback model fixture. Regular desktop/plugin isolation and live-model accuracy are not verified. |
| Other harness packages | Manifests present; native host execution not re-verified here |

## Dependency reporting

`govulncheck` findings must be reported against the exact Go toolchain and module
set used to build the candidate. Standard-library advisories depend on the build
toolchain, not only on `go.mod`.
