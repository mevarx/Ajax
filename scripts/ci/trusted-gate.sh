#!/usr/bin/env bash
# Trusted-input wrapper around the Ajax enforcement gate.
#
# .github/workflows/ajax-gate.yml runs the copy of this script that lives on the
# base revision, not the copy in the pull request. The script never checks out,
# builds, interprets, or executes candidate content: it only asks Git about the
# two commit objects the workflow already fetched, then validates the report
# with the base copy of gate_report_check.py.
#
# Exit status: 0 pass, 1 blocked, 2 incomplete or invalid invocation.
#
# Usage:
#   trusted-gate.sh run
#   trusted-gate.sh check-report --report FILE --base SHA --head SHA
#   trusted-gate.sh help
#
# Environment for `run`:
#   AJAX_REPO_DIR  trusted base checkout (default: trusted-base)
#   AJAX_BIN       Ajax binary built from the trusted base revision (required)
#   AJAX_BASE_SHA  full lowercase base commit id (required)
#   AJAX_HEAD_SHA  full lowercase head commit id (required)
#   AJAX_EVENT     pull_request or merge_group (required)
#   AJAX_OUT_DIR   report directory (default: $RUNNER_TEMP/ajax-report or ./ajax-report)
#   GITHUB_STEP_SUMMARY  optional job summary file
#   PYTHON         python interpreter to use (default: python3, then python)

set -uo pipefail

readonly PROG="trusted-gate"
readonly MAX_SUMMARY_LINES=200
readonly MAX_TEXT_BYTES=65536

die() {
	printf '%s: %s\n' "$PROG" "$*" >&2
	exit 2
}

note() {
	printf '%s: %s\n' "$PROG" "$*" >&2
}

is_sha() {
	[[ ${1-} =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]
}

script_dir() {
	local dir
	dir=$(dirname -- "${BASH_SOURCE[0]}") || return 1
	(cd -- "$dir" && pwd -P)
}

python_bin() {
	if [[ -n ${PYTHON:-} ]]; then
		printf '%s\n' "$PYTHON"
		return 0
	fi
	if command -v python3 >/dev/null 2>&1; then
		printf 'python3\n'
		return 0
	fi
	if command -v python >/dev/null 2>&1; then
		printf 'python\n'
		return 0
	fi
	return 1
}

# Git Bash reports POSIX paths, but python3 and go are native Windows binaries.
# cygpath only exists on that platform, so this is an identity elsewhere.
native_path() {
	if command -v cygpath >/dev/null 2>&1; then
		cygpath -m -- "$1"
	else
		printf '%s\n' "$1"
	fi
}

usage() {
	cat <<'EOF'
Usage: trusted-gate.sh run
       trusted-gate.sh check-report --report FILE --base SHA --head SHA

  run           evaluate AJAX_BASE_SHA..AJAX_HEAD_SHA with the binary in
                AJAX_BIN and validate the JSON, text, and SARIF outputs.
  check-report  validate one JSON report against the given identities and exit
                0 (pass), 1 (blocked), or 2 (incomplete/invalid).

Exit status: 0 pass, 1 blocked, 2 incomplete or invalid invocation.
EOF
}

cmd_check_report() {
	local report="" base="" head=""
	while (($# > 0)); do
		case "$1" in
		--report)
			(($# >= 2)) || die "check-report: --report needs a value"
			report=$2
			shift 2
			;;
		--base)
			(($# >= 2)) || die "check-report: --base needs a value"
			base=$2
			shift 2
			;;
		--head)
			(($# >= 2)) || die "check-report: --head needs a value"
			head=$2
			shift 2
			;;
		*) die "check-report: unknown argument" ;;
		esac
	done
	[[ -n $report && -n $base && -n $head ]] ||
		die "check-report requires --report, --base and --head"
	is_sha "$base" || die "check-report: --base must be a full lowercase commit id"
	is_sha "$head" || die "check-report: --head must be a full lowercase commit id"

	local dir py
	dir=$(script_dir) || die "cannot locate the script directory"
	py=$(python_bin) || die "python3 is required to validate the report"
	report=$(native_path "$report") || die "cannot resolve the report path"
	"$py" "$(native_path "$dir/gate_report_check.py")" report \
		--report "$report" --base "$base" --head "$head"
}

# Print one report file with control characters removed and a hard size cap.
sanitize_file() {
	tr -d '\000-\010\013-\014\016-\037\177' <"$1" | head -c "$MAX_TEXT_BYTES" || true
}

append_findings() {
	local target=$1 text=$2 line count=0
	{
		printf '\nFindings (rule, path and line only; no credential values):\n\n'
		while IFS= read -r line; do
			((count < MAX_SUMMARY_LINES)) || {
				printf '    (truncated)\n'
				break
			}
			printf '    %s\n' "$line"
			count=$((count + 1))
		done <<<"$text"
	} >>"$target"
}

append_summary() {
	local dest=$1 verdict=$2 reason=$3 code=$4 snapshot=$5 findings=$6 blocking=$7 coverage=$8 gaps=$9 sarif=${10}
	[[ -n $dest ]] || return 0
	# Keep a tool-supplied reason inside one table cell.
	reason=${reason//|/\\|}
	{
		printf '### Ajax gate: `%s`\n\n' "$verdict"
		printf '| field | value |\n| --- | --- |\n'
		printf '| event | `%s` |\n' "$event"
		printf '| base | `%s` |\n' "$base"
		printf '| head | `%s` |\n' "$head"
		printf '| exit | %s |\n' "$code"
		[[ -n $snapshot ]] && printf '| snapshot | `%s` |\n' "$snapshot"
		printf '| findings | %s |\n' "$findings"
		printf '| blocking findings | %s |\n' "$blocking"
		printf '| coverage entries | %s |\n' "$coverage"
		printf '| coverage gaps | %s |\n' "$gaps"
		printf '| sarif | %s |\n' "$sarif"
		[[ -n $reason ]] && printf '| reason | %s |\n' "$reason"
		printf '\n**Enforcement caveat.** This check is produced by the pull request'\''s merge ref, so a pull request can change the workflow that produces it. It is not a remote attestation and Ajax cannot verify this run. Enforcement requires a branch ruleset that requires `ajax-gate` and requires code-owner review of `.github/workflows/**`; see `docs/github-ci.md`.\n'
	} >>"$dest"
}

cmd_run() {
	local repo=${AJAX_REPO_DIR:-trusted-base}
	local bin=${AJAX_BIN:-}
	local out=${AJAX_OUT_DIR:-}
	local event=${AJAX_EVENT:-}

	[[ -n $bin ]] || die "AJAX_BIN is not set"
	[[ -f $bin && -x $bin ]] || die "AJAX_BIN is not an executable file"
	is_sha "${AJAX_BASE_SHA:-}" || die "AJAX_BASE_SHA must be a full lowercase commit id"
	is_sha "${AJAX_HEAD_SHA:-}" || die "AJAX_HEAD_SHA must be a full lowercase commit id"
	case $event in
	pull_request | merge_group) ;;
	*) die "AJAX_EVENT must be pull_request or merge_group" ;;
	esac
	[[ -d $repo ]] || die "repository checkout not found: $repo"
	repo=$(native_path "$repo") || die "cannot resolve the repository checkout"

	if [[ -z $out ]]; then
		if [[ -n ${RUNNER_TEMP:-} ]]; then
			out="$RUNNER_TEMP/ajax-report"
		else
			out="$PWD/ajax-report"
		fi
	fi
	mkdir -p -- "$out" || die "cannot create the report directory"
	out=$(native_path "$out") || die "cannot resolve the report directory"
	[[ -d $out ]] || die "cannot resolve the report directory"

	local base=$AJAX_BASE_SHA head=$AJAX_HEAD_SHA
	local py
	py=$(python_bin) || die "python3 is required to validate the report"
	local validator
	validator=$(native_path "$(script_dir)/gate_report_check.py") ||
		die "cannot locate gate_report_check.py"
	[[ -f $validator ]] || die "gate_report_check.py is missing from the trusted checkout"

	git_q() {
		GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 \
			git -C "$repo" -c core.fsmonitor=false -c core.hooksPath=/dev/null \
			--no-replace-objects "$@"
	}

	git_q cat-file -e "${base}^{commit}" 2>/dev/null ||
		die "base commit object is unavailable in the trusted checkout"
	git_q cat-file -e "${head}^{commit}" 2>/dev/null ||
		die "head commit object is unavailable in the trusted checkout"
	if [[ $event == merge_group ]]; then
		git_q merge-base --is-ancestor "$base" "$head" 2>/dev/null ||
			die "merge-group base is not an ancestor of the merge-group head"
	fi

	# A change that edits workflow definitions can change the code that decides
	# its own verdict. Such a run can still find real problems, but its pass can
	# never be trusted, so the verdict is forced to incomplete.
	local trust_note="" diff_status=0
	git_q diff --quiet --no-renames --no-ext-diff --no-textconv \
		"$base" "$head" -- .github/workflows .github/actions 2>/dev/null || diff_status=$?
	case $diff_status in
	0) ;;
	1)
		trust_note="The change modifies workflow definitions under .github/, so a pass produced by this workflow is not a trusted pass. A maintainer must review the workflow diff and re-check the candidate after the workflow change lands."
		;;
	*) die "cannot inspect the changed paths" ;;
	esac

 # Load only conventional inputs from the trusted base checkout. The candidate
 # is never checked out here, and Ajax never auto-discovers review policy.
 local -a trusted_args=()
 if [[ -e "$repo/.ajax/trusted-policy.json" || -L "$repo/.ajax/trusted-policy.json" ]]; then
  trusted_args+=(--policy .ajax/trusted-policy.json)
 fi
 if [[ -e "$repo/.ajax/advisories.json" || -L "$repo/.ajax/advisories.json" ]]; then
  trusted_args+=(--advisories .ajax/advisories.json)
 fi

	run_tool() {
		local format=$1 dest=$2 rc=0
		# Ajax resolves the repository from its working directory, so the tool
		# runs inside the trusted checkout and never in the workflow workspace.
		if command -v timeout >/dev/null 2>&1; then
			(cd -- "$repo" &&
				timeout --signal=TERM --kill-after=10s 180s \
					"$bin" gate --base "$base" --head "$head" --format "$format" "${trusted_args[@]}") \
				>"$dest" 2>"$out/gate-$format.stderr" || rc=$?
		else
			(cd -- "$repo" &&
				"$bin" gate --base "$base" --head "$head" --format "$format" "${trusted_args[@]}") \
				>"$dest" 2>"$out/gate-$format.stderr" || rc=$?
		fi
		printf '%s\n' "$rc"
	}

	local json_report="$out/report.json"
	local json_code
	json_code=$(run_tool json "$json_report") || json_code=2

	local summary_file="$out/verdict.txt"
	rm -f -- "$summary_file"
	local verdict="incomplete" reason="" validated=2
	if [[ ! -s $json_report ]]; then
		reason="Ajax produced no JSON report (exit $json_code). The trusted base may not implement the --base/--head contract yet; the check fails closed."
	else
		validated=0
		"$py" "$validator" report --report "$json_report" --base "$base" \
			--head "$head" --summary-out "$summary_file" >/dev/null 2>"$out/validate.stderr" ||
			validated=$?
		case $validated in
		0) verdict="pass" ;;
		1) verdict="blocked" ;;
		*)
			verdict="incomplete"
			reason=$(head -c 512 "$out/validate.stderr" 2>/dev/null | tr -d '\r\n')
			;;
		esac
	fi

	# The tool's own exit status and the validated report must agree.
	if [[ -s $json_report ]]; then
		case "$json_code:$validated" in
		0:0 | 1:1 | 2:2) ;;
		0:* | 1:*)
			verdict="incomplete"
			reason="the gate exit status ($json_code) disagrees with the validated report${reason:+: $reason}"
			;;
		2:0 | 2:1)
			verdict="incomplete"
			reason="the gate did not complete the review but its report validated as a finished verdict; refusing to use it"
			;;
		*)
			verdict="incomplete"
			[[ -n $reason ]] || reason="the gate exited $json_code without completing the review"
			;;
		esac
	fi

	if [[ -n $trust_note ]]; then
		verdict="incomplete"
		reason=$trust_note
	fi

	local snapshot="" findings="0" blocking="0" coverage="0" gaps="0" error_text=""
	if [[ -s $summary_file ]]; then
		local key value
		while IFS='=' read -r key value; do
			case $key in
			snapshot) snapshot=$value ;;
			findings) findings=$value ;;
			blocking) blocking=$value ;;
			coverage) coverage=$value ;;
			gaps) gaps=$value ;;
			error) error_text=$value ;;
			esac
		done <"$summary_file"
	fi
	if [[ $verdict == incomplete && -z $reason ]]; then
		reason=${error_text:-the gate reported an incomplete review without a reason}
	fi

	# Developer-facing text and SARIF exports are best effort: they never change
	# the verdict, and an unsupported format is reported instead of hidden.
	local text_report="$out/report.txt"
	run_tool text "$text_report" >/dev/null || true
	[[ -s $text_report ]] || rm -f -- "$text_report"

	local sarif_report="$out/report.sarif" sarif_state="unavailable"
	local sarif_code
	sarif_code=$(run_tool sarif "$sarif_report") || sarif_code=2
	if [[ -s $sarif_report ]]; then
		if "$py" "$validator" sarif --report "$sarif_report" >/dev/null 2>"$out/sarif.stderr"; then
			sarif_state="valid SARIF 2.1.0"
		else
			sarif_state="invalid (discarded)"
			rm -f -- "$sarif_report"
		fi
	elif [[ $sarif_code == 0 || $sarif_code == 1 ]]; then
		sarif_state="missing (exit $sarif_code)"
		rm -f -- "$sarif_report"
	else
		sarif_state="unavailable (exit $sarif_code)"
		rm -f -- "$sarif_report"
	fi

	local final=2
	case $verdict in
	pass) final=0 ;;
	blocked) final=1 ;;
	*) final=2 ;;
	esac

	local summary_text=""
	if [[ -s $text_report ]]; then
		summary_text=$(sanitize_file "$text_report")
	fi

	local step_summary=${GITHUB_STEP_SUMMARY:-}
	append_summary "$step_summary" "$verdict" "$reason" "$final" "$snapshot" \
		"$findings" "$blocking" "$coverage" "$gaps" "$sarif_state"
	if [[ -n $step_summary && -n $summary_text ]]; then
		append_findings "$step_summary" "$summary_text"
	fi

	printf '%s: verdict=%s exit=%s\n' "$PROG" "$verdict" "$final"
	printf '%s: base=%s head=%s\n' "$PROG" "$base" "$head"
	[[ -n $reason ]] && printf '%s: reason: %s\n' "$PROG" "$reason"
	printf '%s: reports in %s\n' "$PROG" "$out"
	if [[ -z $step_summary && -n $summary_text ]]; then
		printf '%s\n' "$summary_text"
	fi

	exit "$final"
}

case "${1:-}" in
run)
	shift
	(($# == 0)) || die "run takes no arguments"
	cmd_run
	;;
check-report)
	shift
	cmd_check_report "$@"
	;;
-h | --help | help)
	usage
	;;
*)
	usage >&2
	exit 2
	;;
esac
