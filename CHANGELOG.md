# Changelog

## v0.1.1

- **Broader secret & rule coverage:** Added detection for AWS access keys (`secrets.aws-access-key`), third-party provider API tokens (`secrets.provider-token-format`), single-line escaped PEM private keys in string literals, GitHub Actions script injection (`workflow_policy.script-injection`), and Dockerfile hygiene (`container_policy.unpinned-base-image`, `container_policy.remote-download-exec`).
- **Diff-aware finding attribution:** Added `origin` (`introduced` / `inherited`) to `review.Finding` using exact Git hunk line ranges while keeping deterministic blocking verdicts unchanged.
- **Advisory snapshot generator:** Added `ajax advisories generate` to build validated `advisories.json` snapshots from OSV.dev while keeping `ajax gate` strictly offline.
- **Swarm & MCP enhancements:** Added `ajax swarm --staged --focus=workflow-injection`, plus read-only MCP `resources` (`ajax://schemas/policy`, `ajax://schemas/advisories`) and `prompts` (`triage-ajax-report`).

## v0.1.0

First source release of Ajax, an offline security gate for staged Git changes and pinned commit ranges.

- Review exact Git snapshots without running the reviewed code. Get a `pass`, `blocked`, or `incomplete` verdict in text, JSON, or SARIF.
- Check for newly introduced GitHub token-shaped strings and PEM private keys, policy risks in GitHub Actions and agent configuration, and Go module hygiene. Known-advisory checks for changed Go dependency manifests require an operator-supplied advisory snapshot.
- Run the read-only `review_staged` and `review_range` MCP tools from Hermes. The portable plugin binds the review to the selected workspace. Other host packages are available but have not been verified end to end.
- Use the optional `actions-write-all` analyst swarm to review workflow-wide and job-level GitHub Actions permissions separately. A two-child Hermes smoke test verified native dispatch and citation collection with a tool-free, loopback fixture. Live-model accuracy and normal desktop child isolation are not verified. Advisory replies cannot change the gate verdict.
- Use `ajax doctor` to check staged snapshot readiness and the [trusted GitHub Actions gate](https://github.com/mevarx/Ajax/blob/v0.1.0/docs/github-ci.md) to set up repository enforcement.

**Install from source:** `go install github.com/mevarx/ajax/cmd/ajax@v0.1.0`. Requires Go 1.26 or newer and Git; use a patched Go toolchain. No prebuilt binaries are attached.

[Usage](https://github.com/mevarx/Ajax/blob/v0.1.0/README.md) · [Swarm smoke test](https://github.com/mevarx/Ajax/blob/v0.1.0/docs/actions-permissions-swarm.md) · [Security policy](https://github.com/mevarx/Ajax/blob/v0.1.0/SECURITY.md)
