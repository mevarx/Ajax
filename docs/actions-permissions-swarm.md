# GitHub Actions permissions swarm

`permissions: write-all` grants every available write scope to a workflow or job. [GitHub recommends minimum `GITHUB_TOKEN` permissions](https://docs.github.com/en/actions/reference/security/secure-use#use-secrets-for-sensitive-information): set narrow workflow defaults and grant additional scopes only to jobs that need them. Ajax's deterministic gate already flags explicit `write-all`; this focused swarm gives two separate reviewers the workflow and job declarations to review.

## Review staged changes

```sh
ajax swarm --staged --focus=actions-write-all
ajax swarm collect --staged --focus=actions-write-all < replies.json
ajax gate --staged --format json
```

The parent hands each applicable packet to a separate analyst. Send only the packet ID, focus, and file numbers with line arrays—not file paths or other conversation context. The arrays contain fixed permission labels with blank placeholders to preserve line numbers. They contain no step bodies, job names, or raw YAML. Only explicit `write-all` lines are valid positive citations, and the collector rechecks them against the current index. A missing reply or omitted evidence is partial (exit 2). Restaging invalidates old replies. Compare all snapshot IDs before presenting the independent gate verdict and the advisory results together.

The mode covers changed `.github/workflows/*.yml` and `*.yaml` files at the repository root, up to eight files per role and eight citations per reply. It does not infer organization or repository defaults, inspect deployment settings, or decide whether specific write scopes are necessary. Use the gate for complete reporting under the configured policy; an empty advisory report is not approval.

## Reproduce the native Hermes test

Build the Ajax binary, then run the smoke script with the Python interpreter from a Hermes source checkout that has the upstream test fixtures and runtime dependencies installed. Use paths appropriate to your OS (`ajax.exe` and `.venv/Scripts/python.exe` on Windows).

```sh
go build -o /path/to/ajax ./cmd/ajax
/path/to/hermes/.venv/bin/python scripts/smoke/hermes-actions-swarm.py /path/to/hermes /path/to/ajax
```

The smoke uses a scratch Hermes home and a delegation-only parent. It dispatches two actual Hermes children, checks distinct child IDs, asserts that both provider requests carry **no callable tools** and only the assigned packet as review input, and runs the built Ajax collector and gate against a synthetic Git fixture. On Hermes `v0.23.4` (`8fc0374447313e276f6b9a2764bfc750190c966a`), it found workflow line **2** and job line **5**, returned `blocked` in the independent gate, reported a missing reply as partial, rejected stale and false citations, and passed after the fixture was restaged with `read-all`.

The provider is a deterministic loopback test double. This verifies native dispatch, packet isolation and collection in that harness—not live-model accuracy, automatic routing from the installed skill, or the tool permissions of a normal desktop session. [Hermes documents that standard delegation inherits tools](https://hermes-agent.nousresearch.com/docs/user-guide/features/delegation); if the host cannot enforce a tool-free worker boundary, report delegation unavailable and use the deterministic gate.
