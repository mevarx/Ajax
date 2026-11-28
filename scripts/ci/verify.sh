#!/usr/bin/env bash
# Local verification for Ajax contributors.
#
# This is ordinary contributor CI: it builds, vets, and tests the checkout it is
# run in. It is not the security gate, it is not loaded from a trusted revision,
# and a pull request can change it. The enforcement check is
# .github/workflows/ajax-gate.yml, described in docs/github-ci.md.
#
# Usage: scripts/ci/verify.sh [--race]
#
# Requires Go 1.26 or newer on PATH. Git is needed by the fixture tests.
set -uo pipefail

race=0

usage() {
	cat <<'EOF'
Usage: scripts/ci/verify.sh [--race]

  --race   run the test suite with the race detector (Linux and macOS; needs
           a C toolchain). This is slower than the default run.
EOF
}

while (($# > 0)); do
	case "$1" in
	--race) race=1 ;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		printf 'verify.sh: unknown argument: %s\n' "$1" >&2
		usage >&2
		exit 2
		;;
	esac
	shift
done

fail() {
	printf 'verify.sh: %s\n' "$*" >&2
	exit 1
}

step() {
	printf '\n==> %s\n' "$*"
}

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P) ||
	fail "cannot locate the repository root"
cd -- "$repo_root" || fail "cannot enter $repo_root"

command -v go >/dev/null 2>&1 || fail "Go is not on PATH; install Go 1.26 or newer"
command -v git >/dev/null 2>&1 || fail "Git is not on PATH; the fixture tests need it"

go_version=$(go env GOVERSION 2>/dev/null) || fail "go env GOVERSION failed"
if [[ $go_version =~ ^go1\.([0-9]+) ]]; then
	if ((${BASH_REMATCH[1]} < 25)); then
		fail "Go 1.26 or newer is required; found $go_version"
	fi
else
	fail "cannot parse the Go version: $go_version"
fi

export GOFLAGS=${GOFLAGS:--mod=vendor}
export GOTOOLCHAIN=local

printf 'repository: %s\n' "$repo_root"
printf 'go:         %s\n' "$go_version"
printf 'git:        %s\n' "$(git --version)"
printf 'race:       %s\n' "$([[ $race == 1 ]] && echo enabled || echo disabled)"

step "gofmt"
if command -v gofmt >/dev/null 2>&1; then
	# Third-party sources stay as vendored. Format-check Ajax's own source trees.
	unformatted=$(gofmt -l cmd internal plugins 2>&1) || fail "gofmt failed"
	if [[ -n $unformatted ]]; then
		printf 'gofmt reported unformatted files:\n%s\n' "$unformatted" >&2
		exit 1
	fi
	printf 'all Go files are formatted\n'
else
	printf 'gofmt not found; skipping formatting check\n'
fi

step "go build ./..."
go build ./... || fail "go build failed"

step "go vet ./..."
go vet ./... || fail "go vet failed"

if [[ $race == 1 ]]; then
	step "go test -race -count=1 ./..."
	go test -race -count=1 ./... || fail "race-enabled tests failed"
else
	step "go test -count=1 ./..."
	go test -count=1 ./... || fail "tests failed"
fi

printf '\nverify.sh: ok\n'
