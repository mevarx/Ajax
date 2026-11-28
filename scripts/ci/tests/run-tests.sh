#!/usr/bin/env bash
# Tests for the CI scripts and the gate report contract.
#
# Runs without network access and without creating a Git repository, so it works
# on every supported platform from a plain checkout:
#
#   bash scripts/ci/tests/run-tests.sh
#
# Exit status: 0 when every check passes, 1 otherwise.
set -uo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd -P) || exit 1
ci_dir="$repo_root/scripts/ci"
validator="$ci_dir/gate_report_check.py"
gate="$ci_dir/trusted-gate.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ajax-ci-tests.XXXXXX") || {
	printf 'run-tests.sh: cannot create a temporary directory\n' >&2
	exit 1
}
trap 'rm -rf -- "$tmp"' EXIT

# Git Bash hands out POSIX paths, but python3 and go are native Windows
# binaries that need native paths. cygpath is only present on that platform.
native_path() {
	if command -v cygpath >/dev/null 2>&1; then
		cygpath -m -- "$1"
	else
		printf '%s\n' "$1"
	fi
}
repo_root=$(native_path "$repo_root")
ci_dir="$repo_root/scripts/ci"
validator="$ci_dir/gate_report_check.py"
gate="$ci_dir/trusted-gate.sh"
tmp=$(native_path "$tmp")
[[ -d $tmp ]] || {
	printf 'run-tests.sh: temporary directory is not usable: %s\n' "$tmp" >&2
	exit 1
}

if command -v python3 >/dev/null 2>&1; then
	py=python3
elif command -v python >/dev/null 2>&1; then
	py=python
else
	printf 'run-tests.sh: python3 is required\n' >&2
	exit 1
fi

checks=0
failures=0

pass_check() {
	checks=$((checks + 1))
	printf 'ok   %s\n' "$1"
}

fail_check() {
	checks=$((checks + 1))
	failures=$((failures + 1))
	printf 'FAIL %s\n' "$1"
	shift
	if (($# > 0)); then
		printf '     %s\n' "$*"
	fi
}

expect_exit() {
	local name=$1 expected=$2
	shift 2
	"$@" >"$tmp/stdout" 2>"$tmp/stderr"
	local got=$?
	if [[ $got -eq $expected ]]; then
		pass_check "$name"
	else
		fail_check "$name" "exit $got, want $expected: $(head -n 3 "$tmp/stderr" | tr '\n' ' ')"
	fi
}

BASE=$(printf 'a%.0s' {1..40})
HEAD=$(printf 'b%.0s' {1..40})

printf '== shell syntax ==\n'
for script in "$ci_dir"/*.sh "$ci_dir"/tests/*.sh; do
	[[ -f $script ]] || continue
	expect_exit "bash -n $(basename "$script")" 0 bash -n "$script"
done
expect_exit "python syntax gate_report_check.py" 0 "$py" -c \
	'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read(), filename=sys.argv[1])' "$validator"

printf '\n== fixtures ==\n'
"$py" - "$tmp" <<'PY' || exit 1
import json
import os
import sys

out = sys.argv[1]
BASE = "a" * 40
HEAD = "b" * 40
SNAP = "c" * 64
FINDING = {
    "rule": "secrets.github-token-format",
    "path": "src/app.go",
    "line": 12,
    "remediation": "Remove the token from the change.",
    "disposition": "blocking",
}
GAP = {"path": "assets/logo.bin", "status": "unsupported", "reason": "not UTF-8 text"}


def report(**overrides):
    body = {
        "schema_version": 1,
        "verdict": "pass",
        "scope": "range",
        "snapshot_id": SNAP,
        "policy_digest": "e" * 64,
        "base_commit": BASE,
        "head_commit": HEAD,
        "check": "secrets.github-token-format",
        "findings": [],
        "coverage": [{"path": "src/app.go", "status": "complete"}],
    }
    body.update(overrides)
    return body


def write(name, body, raw=False):
    mode = "w"
    with open(os.path.join(out, name), mode, encoding="utf-8", newline="\n") as handle:
        if raw:
            handle.write(body)
        else:
            json.dump(body, handle)
            handle.write("\n")


write("pass.json", report())
write("blocked.json", report(verdict="blocked", findings=[FINDING]))
write(
    "pass_with_excepted.json",
    report(findings=[dict(FINDING, disposition="excepted")]),
)
write(
    "blocked_with_excepted_only.json",
    report(verdict="blocked", findings=[dict(FINDING, disposition="excepted")]),
)
write("incomplete.json", report(verdict="incomplete", coverage=[GAP]))
write(
    "incomplete_with_finding.json",
    report(verdict="incomplete", findings=[FINDING], coverage=[GAP]),
)
write("pass_with_gap.json", report(coverage=[GAP]))
write("blocked_with_gap.json", report(verdict="blocked", findings=[FINDING], coverage=[GAP]))
write("pass_with_error.json", report(error="review timed out"))
write("wrong_base.json", report(base_commit="d" * 40))
write("wrong_head.json", report(head_commit="d" * 40))
write("upper_base.json", report(base_commit=BASE.upper()))
write("unknown_verdict.json", report(verdict="clean"))
write("unknown_member.json", report(reasons=[]))
write("unknown_finding_member.json", report(findings=[dict(FINDING, severity="high")]))
write("bad_line.json", report(findings=[dict(FINDING, line=-1)]))
write("path_finding.json", report(verdict="blocked", findings=[dict(FINDING, rule="secrets.github-token-format", path="[redacted].txt", line=0)]))
write("absolute_path.json", report(findings=[dict(FINDING, path="/fixture/outside.txt")]))
write("traversal_path.json", report(findings=[dict(FINDING, path="../outside.txt")]))
write("backslash_path.json", report(findings=[dict(FINDING, path="src\\app.go")]))
write("bad_snapshot.json", report(snapshot_id="not-a-digest"))
write("unknown_disposition.json", report(findings=[dict(FINDING, disposition="maybe")]))
write("bad_policy_digest.json", report(policy_digest="not-a-digest"))
write("missing_findings.json", {
    key: value for key, value in report().items() if key != "findings"
})
write("pass_without_base.json", {
    key: value for key, value in report().items() if key != "base_commit"
})
write("incomplete_without_identity.json", {
    "schema_version": 1,
    "verdict": "incomplete",
    "scope": "range",
    "policy_digest": "e" * 64,
    "check": "secrets.github-token-format",
    "findings": [],
    "coverage": [],
    "error": "range commit is unavailable or is not a commit object",
})
write("gap_without_reason.json", report(coverage=[{"path": "a.bin", "status": "failed"}]))
# Built from pieces so the repository never contains a token-shaped literal.
write("leak.json", report(check="ghp_" + "A" * 36))
write("empty.json", "", raw=True)
write("not_json.json", "{", raw=True)
write("sarif_ok.json", {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "Ajax"}}, "results": []}],
})
write("sarif_bad_version.json", {
    "version": "2.0.0",
    "runs": [{"tool": {"driver": {"name": "Ajax"}}}],
})
write("sarif_no_runs.json", {"version": "2.1.0", "runs": []})
PY

printf '\n== report contract ==\n'
check_report() {
	local name=$1 expected=$2 file=$3
	shift 3
	expect_exit "$name" "$expected" \
		"$py" "$validator" report --report "$tmp/$file" --base "$BASE" --head "$HEAD" "$@"
}

check_report "pass" 0 pass.json
check_report "pass with an excepted finding" 0 pass_with_excepted.json
check_report "blocked" 1 blocked.json
check_report "reject blocked without a blocking finding" 2 blocked_with_excepted_only.json
check_report "incomplete (coverage gap)" 2 incomplete.json
check_report "incomplete (gap preserves finding)" 2 incomplete_with_finding.json
check_report "reject pass with coverage gap" 2 pass_with_gap.json
check_report "reject blocked with coverage gap" 2 blocked_with_gap.json
check_report "reject pass with error" 2 pass_with_error.json
check_report "reject base identity mismatch" 2 wrong_base.json
check_report "reject head identity mismatch" 2 wrong_head.json
check_report "reject uppercase identity" 2 upper_base.json
check_report "reject unsupported verdict" 2 unknown_verdict.json
check_report "reject unknown report member" 2 unknown_member.json
check_report "reject unknown finding member" 2 unknown_finding_member.json
check_report "reject negative line number" 2 bad_line.json
check_report "accept path-only token finding" 1 path_finding.json
check_report "reject absolute path" 2 absolute_path.json
check_report "reject path traversal" 2 traversal_path.json
check_report "reject backslash path" 2 backslash_path.json
check_report "reject malformed snapshot id" 2 bad_snapshot.json
check_report "reject unsupported disposition" 2 unknown_disposition.json
check_report "reject malformed policy digest" 2 bad_policy_digest.json
check_report "reject missing member" 2 missing_findings.json
check_report "reject pass without base identity" 2 pass_without_base.json
check_report "accept incomplete without captured identity" 2 incomplete_without_identity.json
check_report "reject gap without reason" 2 gap_without_reason.json
check_report "reject credential-shaped text" 2 leak.json
check_report "reject empty report" 2 empty.json
check_report "reject invalid JSON" 2 not_json.json
check_report "reject wrong base argument" 2 pass.json --base "$(printf 'd%.0s' {1..40})"

printf '\n== summary output ==\n'
if "$py" "$validator" report --report "$tmp/pass.json" --base "$BASE" --head "$HEAD" \
	--summary-out "$tmp/summary.txt" >"$tmp/stdout" 2>"$tmp/stderr" &&
	grep -qx 'verdict=pass' "$tmp/summary.txt" &&
	grep -qx 'snapshot='"$(printf 'c%.0s' {1..64})" "$tmp/summary.txt"; then
	pass_check "pass summary is machine readable"
else
	fail_check "pass summary is machine readable" "$(cat "$tmp/stderr" 2>/dev/null)"
fi

printf '\n== report schema matches the Go contract ==\n'
expect_exit "validator keys match internal/review structs" 0 "$py" - "$repo_root" "$validator" <<'PY'
import importlib.util
import re
import sys

sys.dont_write_bytecode = True
root, validator = sys.argv[1], sys.argv[2]
with open(root + "/internal/review/review.go", encoding="utf-8") as handle:
    source = handle.read()


def tags(struct):
    match = re.search(r"type %s struct \{(.*?)\n\}" % struct, source, re.S)
    if not match:
        raise SystemExit("internal/review: type %s not found" % struct)
    return set(re.findall(r'json:"([a-z_]+)', match.group(1)))


spec = importlib.util.spec_from_file_location("gate_report_check", validator)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

for name, expected in (
    ("Report", module.REPORT_KEYS),
    ("Finding", module.FINDING_KEYS),
    ("Coverage", module.COVERAGE_KEYS),
):
    actual = tags(name)
    if actual != expected:
        raise SystemExit(
            "validator keys for %s do not match internal/review: "
            "missing in Go=%s, unknown to validator=%s"
            % (name, sorted(expected - actual), sorted(actual - expected))
        )
print("schema keys match")
PY

printf '\n== sarif contract ==\n'
expect_exit "accept valid SARIF" 0 "$py" "$validator" sarif --report "$tmp/sarif_ok.json"
expect_exit "reject SARIF 2.0.0" 2 "$py" "$validator" sarif --report "$tmp/sarif_bad_version.json"
expect_exit "reject SARIF without runs" 2 "$py" "$validator" sarif --report "$tmp/sarif_no_runs.json"

printf '\n== trusted-gate wrapper ==\n'
expect_exit "wrapper passes a clean report" 0 bash "$gate" check-report \
	--report "$tmp/pass.json" --base "$BASE" --head "$HEAD"
expect_exit "wrapper blocks a blocked report" 1 bash "$gate" check-report \
	--report "$tmp/blocked.json" --base "$BASE" --head "$HEAD"
expect_exit "wrapper fails closed on identity mismatch" 2 bash "$gate" check-report \
	--report "$tmp/wrong_base.json" --base "$BASE" --head "$HEAD"
expect_exit "wrapper rejects a malformed identity" 2 bash "$gate" check-report \
	--report "$tmp/pass.json" --base "abc" --head "$HEAD"
expect_exit "wrapper prints usage for no arguments" 2 bash "$gate"
expect_exit "wrapper help exits 0" 0 bash "$gate" --help

printf '\n== wrapper guards ==\n'
expect_exit "wrapper rejects a missing binary" 2 env \
	AJAX_BASE_SHA="$BASE" AJAX_HEAD_SHA="$HEAD" AJAX_EVENT=pull_request bash "$gate" run
expect_exit "wrapper rejects a malformed head id" 2 env \
	AJAX_BIN=/bin/sh AJAX_BASE_SHA="$BASE" AJAX_HEAD_SHA=xyz AJAX_EVENT=pull_request \
	bash "$gate" run
expect_exit "wrapper rejects an unknown event" 2 env \
	AJAX_BIN=/bin/sh AJAX_BASE_SHA="$BASE" AJAX_HEAD_SHA="$HEAD" AJAX_EVENT=push \
	bash "$gate" run
expect_exit "wrapper rejects a missing checkout" 2 env \
	AJAX_BIN=/bin/sh AJAX_REPO_DIR="$tmp/absent" AJAX_BASE_SHA="$BASE" AJAX_HEAD_SHA="$HEAD" \
	AJAX_EVENT=pull_request bash "$gate" run

printf '\n== workflow shell blocks ==\n'
blocks_file="$tmp/blocks.txt"
"$py" - "$repo_root" "$tmp" >"$blocks_file" <<'PY' || fail_check "extract workflow shell blocks" "python failed"
import glob
import os
import sys

sys.stdout.reconfigure(newline="\n")
root, out = sys.argv[1], sys.argv[2]
count = 0


def emit(text):
    global count
    target = os.path.join(out, "workflow-block-%d.sh" % count).replace(os.sep, "/")
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    count += 1
    print(target.replace("\\", "/"))


for path in sorted(glob.glob(os.path.join(root, ".github", "workflows", "*.yml"))):
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if stripped.startswith("run:") and stripped.endswith("|"):
            indent = len(line) - len(line.lstrip())
            body = []
            index += 1
            while index < len(lines):
                candidate = lines[index]
                if candidate.strip() == "":
                    body.append("")
                    index += 1
                    continue
                if len(candidate) - len(candidate.lstrip()) <= indent:
                    break
                body.append(candidate)
                index += 1
            widths = [len(item) - len(item.lstrip()) for item in body if item.strip()]
            cut = min(widths) if widths else 0
            emit("\n".join(item[cut:] if item.strip() else "" for item in body) + "\n")
            continue
        if stripped.startswith("run:"):
            command = stripped[len("run:"):].strip()
            if command and "${{" not in command:
                emit(command + "\n")
        index += 1
if count < 6:
    raise SystemExit("only %d run steps found; expected at least 6" % count)
PY
if [[ ! -s $blocks_file ]]; then
	fail_check "extract workflow shell blocks" "no blocks were extracted"
else
	while IFS= read -r block; do
		expect_exit "bash -n $(basename "$block")" 0 bash -n "$block"
	done <"$blocks_file"
fi

printf '\n== workflow invariants ==\n'
workflows="$repo_root/.github/workflows"
if grep -rn -E '\$\{\{[[:space:]]*secrets\.' "$workflows" >"$tmp/matches" 2>/dev/null; then
	fail_check "workflows reference no repository secrets" "$(head -n 2 "$tmp/matches" | tr '\n' ' ')"
else
	pass_check "workflows reference no repository secrets"
fi
if grep -rn -E ': *write' "$workflows" >"$tmp/matches" 2>/dev/null; then
	fail_check "workflows request no write permissions" "$(head -n 2 "$tmp/matches" | tr '\n' ' ')"
else
	pass_check "workflows request no write permissions"
fi
unpinned=$(grep -h -E '^[[:space:]]*uses:' "$workflows"/*.yml 2>/dev/null |
	sed -E 's/^[[:space:]]*uses:[[:space:]]*//' |
	grep -v -E '^\./|@[0-9a-f]{40}([[:space:]]|$)' || true)
if [[ -n $unpinned ]]; then
	fail_check "every action is pinned to a full commit SHA" "$(printf '%s' "$unpinned" | head -n 2 | tr '\n' ' ')"
else
	pass_check "every action is pinned to a full commit SHA"
fi
for trigger in pull_request merge_group; do
	if grep -q -E "^[[:space:]]{2}${trigger}:" "$workflows/ajax-gate.yml" 2>/dev/null; then
		pass_check "gate workflow triggers on $trigger"
	else
		fail_check "gate workflow triggers on $trigger"
	fi
done

printf '\n%d checks, %d failure(s)\n' "$checks" "$failures"
((failures == 0)) || exit 1
printf 'run-tests.sh: ok\n'
