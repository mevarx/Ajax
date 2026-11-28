# GitHub CI for Ajax

This document covers the two GitHub Actions workflows and the local scripts that
support them. It is written for maintainers who will configure branch rules and
for contributors who need a local equivalent.

> **Status: not remote-verified.** No workflow in this repository has run on
> GitHub. The workflows, the report validator, and the gate wrapper were
> exercised locally on 2026-11-28 (see [Local verification](#local-verification)),
> and the YAML passes `actionlint` v1.7.12. No branch rule, code-owner rule,
> merge queue, or Actions policy has been configured by this change. Until a
> maintainer adds the rules described in [Enforcement](#enforcement-what-github-must-also-enforce),
> `ajax-gate` is an ordinary (failing-closed) check, not an enforced gate.

## Two workflows, one trust boundary

| Workflow | Triggers | What a green run means | What it must never be used for |
| --- | --- | --- | --- |
| `.github/workflows/ajax-gate.yml` | `pull_request` and `merge_group` targeting `main` | a binary built from the **base revision** evaluated exactly the base and head commit ids of this run and returned a validated verdict | proving that the workflow file, the check name, or the branch rule was not changed by the pull request (it cannot, see [Enforcement](#enforcement-what-github-must-also-enforce)) |
| `.github/workflows/ci.yml` | `push` and `pull_request` on `main`, `workflow_dispatch` | the project builds, vets, and tests on Linux, macOS, and Windows with Go 1.26.0 (the floor in `go.mod`) and Go 1.26.11 | any security claim. It checks out and runs the pull request's own code and can be edited by the same pull request. |

Rule of thumb: **`ci` is feedback, `ajax-gate` is a verdict about two commit
ids.** Never present a `ci` run as enforcement, and never describe an
`ajax-gate` run as "verified", "attested", or "remote-verified".

## What the gate does

1. **Checkout the trusted base.** `actions/checkout` is pinned to a full commit
   SHA and runs with `ref: pull_request.base.sha` (or `merge_group.base_sha`)
   into `trusted-base/`. The pull request's merge ref and head ref are never
   checked out, so no candidate file can appear in the workspace.
2. **Fetch candidate objects only.** The candidate commit is fetched by ref into
   `refs/ajax/candidate` (`refs/pull/<n>/head` for a pull request, the
   merge-group head SHA for a merge queue). The step then verifies that the
   checkout landed on the base commit, that the fetched commit equals the
   event's head SHA, and, for `merge_group`, that the base is an ancestor of the
   head. It then removes the checkout credential from the local Git config and
   fails if any credential entry remains. No file from the candidate is written
   anywhere.
3. **Install a pinned Go toolchain.** `actions/setup-go` is pinned to a commit
   SHA and installs exactly `1.26.11` with `check-latest: false` and
   `cache: false`. The gate job runs with `GOPROXY=off`, `GOFLAGS=-mod=vendor`,
   `GOTOOLCHAIN=local`, and `CGO_ENABLED=0`, so the base build cannot download a
   module or a toolchain. Trusted tool dependencies already included in `vendor/` build without a
   module cache. A missing or inconsistent vendor tree fails the base build.
4. **Build Ajax from the base.** `go build -trimpath -buildvcs=false ./cmd/ajax`
   runs with `working-directory: trusted-base`. The binary that decides the
   verdict never contains candidate code, and the default policy is the one
   compiled into that base binary.
5. **Evaluate and validate.** `trusted-base/scripts/ci/trusted-gate.sh run`:
   - runs `ajax gate --base <base> --head <head> --format json` with the
     repository as its working directory;
   - validates the report with the **base copy** of
     `scripts/ci/gate_report_check.py`, which re-checks the verdict, the scope,
     the exact commit ids, the snapshot digest, the policy digest, every finding,
     every coverage entry, and the rule that a pass may not contain a blocking
     finding or a coverage gap;
   - requires the tool's exit status and the validated verdict to agree;
   - forces `incomplete` when the diff touches `.github/workflows/**` or
     `.github/actions/**`, because a change to a workflow definition can change
     the code that decides its own verdict;
   - runs `--format text` for a human-readable excerpt and `--format sarif` for
     developer tooling. Both are best effort: a missing or invalid SARIF export
     is reported as `unavailable` and never changes the verdict.
6. **Upload the reports** as a short-retention artifact and write a job summary
   with the verdict, the two commit ids, the counts, and the enforcement caveat.
   Only validated values (hex ids, integers, fixed text) and the tool's own
   report lines appear in the summary; no event metadata other than the two
   commit ids is interpolated into shell commands.

Timeouts: 20 minutes for the job, 10 minutes for the base build, 10 minutes for
the evaluation, and a 180-second hard kill around each `ajax` invocation.
`concurrency` cancels superseded pull-request runs, so only the newest candidate
can report; a cancelled required check does not pass.

## Identities

| Event | Base | Head | What the diff is |
| --- | --- | --- | --- |
| `pull_request` | `pull_request.base.sha` (base branch tip at event time) | `pull_request.head.sha` (last commit on the PR branch) | the tree delta between the two commits |
| `merge_group` | `merge_group.base_sha` | `merge_group.head_sha` (the merge-group commit) | the change the queue would land on that base |

Consequences worth knowing:

- The pull-request check is stable across re-runs: the payload is fixed, so the
  same two commit ids are evaluated again. A moved base branch does not silently
  reuse an old verdict — it produces a new run with a new base id.
- `git diff base head` is a **tree** comparison, not a cherry-pick. If the PR
  branch is behind the base branch, files added on the base branch appear as
  deletions; Ajax reports deletions as `not_applicable`. Content that exists in
  the head tree and not in the base tree is what gets evaluated.
- GitHub's test-merge commit (`refs/pull/<n>/merge`) is **not** used. It can move
  without a new head commit and is produced by merging, which is exactly the
  candidate-side work this design avoids. When the repository enables a merge
  queue, the `merge_group` head is the exact candidate tree and is evaluated
  instead.
- A merge conflict means there is no merge candidate. The check may still
  evaluate the two trees, but the branch cannot be merged.

## Fail-closed rules

| Condition | Verdict | Job |
| --- | --- | --- |
| validated `pass` for exactly the requested ids | `pass` | success (exit 0) |
| validated `blocked` | `blocked` | failure (exit 1) |
| no JSON report, unreadable report, or report that violates the contract | `incomplete` | failure (exit 2) |
| tool exit status and validated verdict disagree | `incomplete` | failure (exit 2) |
| base or head object missing from the checkout | `incomplete` | failure (exit 2) |
| merge-group base is not an ancestor of the merge-group head | `incomplete` | failure (exit 2) |
| diff touches `.github/workflows/**` or `.github/actions/**` | `incomplete` | failure (exit 2) |
| coverage gap (`unsupported`, `failed`, `timed_out`, `cancelled`) | `incomplete` | failure (exit 2) |
| job cancelled by a newer run, or timed out | no result | cancelled/failed, so it cannot satisfy a required check |
| workflow skipped by a path or branch filter | no result | the required check stays pending and blocks merging |

No `paths:` or `paths-ignore:` filter is used, precisely because a skipped
required check stays pending.

## Permissions, secrets, and network

- Workflow-level `permissions: contents: read`, repeated on the gate job. No
  other scope is requested anywhere in either workflow.
- No `secrets.*` reference. The only credential in the gate is the automatic
  `GITHUB_TOKEN`, used by `actions/checkout` to fetch the base and the PR ref,
  and removed from the local Git config immediately afterwards.
- No cache writes (`cache: false`), no `security-events: write`, no SARIF upload
  to code scanning, and no check-run or commit-status API writes.
- `GOPROXY=off` and `GIT_ALLOW_PROTOCOL=` (set by Ajax itself) keep the
  evaluation offline. A partial clone or a missing blob is reported as
  `incomplete`, never as a pass — the gate never fetches to fill a gap.

A fork pull request gets a read-only token with no secrets; that is the context
this design assumes. It never needs anything else.

## Enforcement: what GitHub must also enforce

This is the part a workflow cannot do for itself. All of it is repository
configuration, and **none of it is applied by this change**.

1. **Require the check.** Add `ajax-gate` as a required status check for `main`
   (branch protection rule or ruleset), with **GitHub Actions** as the expected
   source. A ruleset can restrict a required check to a specific app, which stops
   arbitrary integrations from posting a status with that name.
2. **Require up-to-date branches.** Without it, a green check on a candidate can
   be merged onto a base branch that moved afterwards. With it, the candidate is
   re-evaluated against the current base.
3. **Protect the workflow that produces the check.** Required checks are matched
   by name and source app, not by workflow file. Where available, prefer an
   independently maintained required workflow via an organization ruleset. The
   in-repo check alone is not a tamper-proof enforcement boundary. Two consequences:
   - `pull_request` runs the workflow file **from the pull request's merge ref**
     ([GitHub Docs: `pull_request`](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request)),
     so a pull request can edit the workflow that judges it, or add a second
     workflow with a job of the same name. GitHub offers no rule that pins a
     required check to one workflow file.
   - Any account with write access can set the state of a status check
     ([GitHub Docs: rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#required-status-checks)).
   Mitigation: require review from a code owner for `.github/workflows/**`
   (and ideally `.github/actions/**`), do not enable auto-merge for those
   changes, and treat a check produced by an unmerged workflow change as
   untrusted. The gate also reports `incomplete` whenever a diff touches those
   paths, so such a change cannot obtain a passing `ajax-gate` check from its
   own workflow.
4. **Bootstrap path.** Because of rule 3, the pull request that first adds or
   changes a workflow cannot pass its own gate. A maintainer has to review the
   workflow diff and merge it with an explicit admin/bypass action, then let the
   next pull request be checked normally. Document that in the merge message.
5. **Merge queue.** `merge_group` is included, but only a repository with a
   merge queue on `main` produces those runs. Dry-run one queued pull request
   before relying on it; a check that is required for the queue but never
   reported blocks the queue.

### Why not `pull_request_target`

`pull_request_target` runs the workflow file from the default branch, which is
the property this design lacks. It is still the wrong trade here:

- It runs with elevated trust by default (write-capable token and secrets), and
  the documented failure mode is exactly what this gate must avoid: fetching
  candidate code into a privileged job
  ([GitHub Docs: securely using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)).
- Public repositories now get a default Actions event policy that blocks
  `pull_request_target`; the docs state enforcement for affected repositories
  begins on 2026-12-02 unless the repository has an applicable policy.
- Its `GITHUB_SHA` is the base branch tip, not the pull request's merge ref, so
  a check produced there is not about the same commit the merge box evaluates.

Making the check tamper-proof would require a privileged default-branch workflow
that posts a check run with `checks: write`, or a GitHub App. That is
deliberately out of scope for a design whose stated boundary is "read-only, no
secrets". Do not add one without a separate threat model.

## Setup checklist for a maintainer

Nothing below has been done. Each item is a repository setting, not a file
change.

- [ ] Protect `main`: require a pull request, require the `ajax-gate` check from
      GitHub Actions, require branches to be up to date, restrict who can push.
- [ ] Require code-owner review for `.github/workflows/**`, `.github/actions/**`,
      `scripts/ci/**`, and `go.mod`/`go.sum`; disable auto-merge for those paths.
- [ ] Decide whether the first workflow-adding change will be admin-merged, and
      record the decision.
- [ ] If a merge queue is used, enable `merge_group` runs and dry-run one queue
      entry.
- [ ] Review the fork approval setting (workflow runs from forks may require
      maintainer approval, and approvals expire after 30 days).
- [ ] Optionally add a separate workflow that uploads the SARIF artifact to code
      scanning. It needs `security-events: write` and is intentionally not part
      of this read-only gate.

## Local verification

The same checks the workflows run are available locally:

```sh
# build, vet, gofmt, and test the checkout you are in (Linux, macOS, Git Bash)
bash scripts/ci/verify.sh
bash scripts/ci/verify.sh --race

# the same on Windows PowerShell 5.1+ or PowerShell 7
pwsh -NoProfile -File scripts/ci/verify.ps1

# shell/Python syntax, report-contract fixtures, SARIF fixtures, wrapper
# behaviour, and workflow invariants (no Git repository required)
bash scripts/ci/tests/run-tests.sh
```

`verify.sh` and `verify.ps1` refuse to run with a Go older than 1.26, set
`GOTOOLCHAIN=local` so a missing toolchain fails loudly instead of downloading
one, and fail on any unformatted Go file. They are contributor tooling; neither
is loaded from a trusted revision.

To validate one report by hand:

```sh
python3 scripts/ci/gate_report_check.py report \
  --report report.json --base "$BASE" --head "$HEAD"
# exit 0 pass, 1 blocked, 2 incomplete or invalid
```

To reproduce the gate wrapper against an existing checkout (this needs a
repository that already contains both commits):

```sh
AJAX_REPO_DIR=/path/to/checkout \
AJAX_BIN=/path/to/ajax \
AJAX_BASE_SHA="$BASE" AJAX_HEAD_SHA="$HEAD" AJAX_EVENT=pull_request \
AJAX_OUT_DIR=/tmp/ajax-report \
bash scripts/ci/trusted-gate.sh run
```

### What was run on 2026-11-28

- `bash scripts/ci/tests/run-tests.sh`: 62 checks, 0 failures (report contract,
  identity mismatch, coverage-gap rejection, credential-shaped text rejection,
  SARIF structure, schema agreement with `internal/review`, wrapper exit mapping
  and input guards, `bash -n` on every `run:` block in both workflows, workflow
  invariants).
- `bash scripts/ci/verify.sh` and `pwsh -NoProfile -File scripts/ci/verify.ps1`:
  gofmt, `go build ./...`, `go vet ./...`, `go test -count=1 ./...` on the
  then-current tree (Windows, Go 1.26.5).
- `actionlint` v1.7.12 on both workflows: no findings.
- `trusted-gate.sh run` against commit pairs in an existing local repository:
  a clean pair returned `pass` (exit 0), a pair whose diff touched
  `.github/workflows/**` returned `incomplete` (exit 2) with the workflow-change
  reason, and a pair whose blobs were unavailable (partial clone) returned
  `incomplete` (exit 2) instead of a pass.

These are historical local checks. [GitHub contributor CI](https://github.com/mevarx/Ajax/actions/workflows/ci.yml) tracks results by commit. Contributor CI does not establish that a downstream repository has enforced the trusted gate or configured its merge rules.

## Pinned actions

Both workflows reference each action by full commit SHA. The SHAs and the tags
they came from were resolved from the public GitHub API on 2026-11-28:

| Action | Tag | Commit SHA | Verified by |
| --- | --- | --- | --- |
| `actions/checkout` | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | `GET /repos/actions/checkout/commits/v7.0.1` |
| `actions/setup-go` | `v7.1.0` | `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` | `GET /repos/actions/setup-go/commits/v7.1.0` |
| `actions/upload-artifact` | `v7.0.2` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | `GET /repos/actions/upload-artifact/commits/v7.0.2` |

Each action's `action.yml` at the pinned commit was read to confirm the inputs
used here (`ref`, `path`, `fetch-depth`, `persist-credentials`, `clean`;
`go-version`, `check-latest`, `cache`; `name`, `path`, `if-no-files-found`,
`retention-days`). To bump an action, resolve the new tag to a commit from the
action's own repository, review the diff between the two SHAs, update the
workflow, and run `bash scripts/ci/tests/run-tests.sh` (it rejects any `uses:`
that is not pinned to a 40-character SHA).

Do not add a `uses:` for a third-party action to the gate workflow without the
same review. The gate's only third-party code is the three actions above.

## Report contract

The gate consumes the range-mode report described in the CLI contract:
`ajax gate --base <40-hex> --head <40-hex> --format json|sarif`, exit `0`
pass, `1` blocked, `2` incomplete or invalid invocation.

The validator requires:

- `schema_version: 1`, `scope: "range"`, a supported `verdict`, a 64-hex
  `snapshot_id`, and (for `pass`/`blocked`) `base_commit` and `head_commit`
  equal to the ids that were requested;
- an optional 64-hex `policy_digest`;
- findings with `rule`, a repository-relative `path`, a positive `line`, a
  `remediation`, and `disposition` of `blocking` or `excepted`;
- one coverage entry per changed path with `status` in `complete`,
  `not_applicable`, `unsupported`, `failed`, `timed_out`, `cancelled`, and a
  reason for every gap;
- consistency: `pass` has no blocking finding, no gap, no error; `blocked` has
  at least one blocking finding, no gap, no error; `incomplete` has an error, a
  gap, or preserved findings;
- no credential-shaped text anywhere in the document. A report that contains one
  is rejected rather than uploaded.

A report that omits `snapshot_id`, `base_commit`, or `head_commit` is accepted
only as `incomplete` (the tool does this when it cannot capture the requested
objects). Unknown members are rejected so that a schema change cannot silently
change the meaning of a pass. SARIF is checked structurally (`version: "2.1.0"`,
a run with `tool.driver.name`) and never affects the verdict.

If you change `Report`, `Finding`, or `Coverage` in `internal/review`, update
`scripts/ci/gate_report_check.py` in the same commit.
`scripts/ci/tests/run-tests.sh` compares the Go JSON tags with the validator's
allowed keys and fails when they drift.

## Limits and troubleshooting

- The core limits still apply: 512 changed paths, a 1 MiB diff manifest, 1 MiB
  per inspected blob, 512 findings, and a 30-second internal budget. A pull
  request that exceeds them reports a coverage gap and therefore `incomplete`.
  Large pull requests will be blocked by design; split them.
- Non-UTF-8 content, symlinks, and Git links staged for addition or modification
  are `unsupported`, so they also block. Deletions are `not_applicable`.
- The summary's `reason` comes from the gate's own error text, or from the first
  coverage gap when the report records no error. A path is never included, so a
  candidate cannot inject text into the table.
- `reason: Ajax produced no JSON report` means the invocation was not understood
  (for example, an older base binary without range mode) or the process died.
  The job fails; check `gate-json.stderr` in the artifact.
- `reason: the gate exit status (N) disagrees with the validated report` means
  the binary and the validator disagree. Treat it as a bug in the base revision,
  not as a pass.
- `sarif: unavailable` means the export failed, was too large, or the trusted
  base is too old to support it. It does not change the authoritative JSON verdict.
- The report artifact is retained for 7 days and contains paths, line numbers,
  and rule names only.
- The runner image is selected by label (`ubuntu-24.04`), not by digest, and the
  validator runs on the image's preinstalled `python3`. The three actions and the
  Go toolchain are pinned; the operating-system image and its Python are not.
  Pin the image or vendor the interpreter if that residual gap matters to you.

## Sources

- [Events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows) — `pull_request` merge ref, `merge_group` payload and `GITHUB_SHA`.
- [Securely using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target) — trust difference from `pull_request`, default event policy.
- [Troubleshooting required status checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks) — eligible events for PR checks, merge-queue requirement, check-run source semantics.
- [Available rules for rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets) — required status checks, source app, strict/up-to-date behaviour.
- [Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) — pin actions to a full-length commit SHA.
- [Approving workflow runs from forks](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/approve-runs-from-forks) — fork approval and its 30-day expiry.
