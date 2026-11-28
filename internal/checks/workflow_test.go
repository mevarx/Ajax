package checks

import (
	"errors"
	"strings"
	"testing"
)

const pinnedSHA = "0123456789abcdef0123456789abcdef01234567"

func findIssue(issues []Issue, rule string) (Issue, bool) {
	for _, issue := range issues {
		if issue.Rule == rule {
			return issue, true
		}
	}
	return Issue{}, false
}

func TestWorkflowClean(t *testing.T) {
	content := `name: CI
on:
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + pinnedSHA + `
      - uses: ./.github/actions/local
      - run: go test ./...
`
	issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
	if err != nil {
		t.Fatalf("Inspect(clean workflow): %v", err)
	}
	if len(issues) != 0 {
		t.Fatalf("clean workflow produced issues: %+v", issues)
	}
}

func TestWorkflowPermissions(t *testing.T) {
	t.Run("write-all", func(t *testing.T) {
		content := `name: CI
on: push
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`
		issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		issue, ok := findIssue(issues, "workflow_policy.write-all-permissions")
		if !ok || issue.Line != 3 {
			t.Fatalf("write-all issue = %+v (found %v), want line 3", issue, ok)
		}
	})

	t.Run("write-scope", func(t *testing.T) {
		content := `name: CI
on: push
permissions:
  contents: read
jobs:
  release:
    permissions:
      contents: write
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`
		issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		issue, ok := findIssue(issues, "workflow_policy.write-scope")
		if !ok || issue.Line != 8 {
			t.Fatalf("write-scope issue = %+v (found %v), want line 8", issue, ok)
		}
	})

	t.Run("missing", func(t *testing.T) {
		content := `name: CI
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`
		issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if _, ok := findIssue(issues, "workflow_policy.permissions-unset"); !ok {
			t.Fatalf("missing permissions not reported: %+v", issues)
		}
	})
}

func TestWorkflowUnpinnedActions(t *testing.T) {
	tests := []struct {
		name    string
		uses    string
		rule    string
		line    int
		wantErr bool
	}{
		{"tag", "actions/checkout@v4", "workflow_policy.unpinned-action", 10, false},
		{"branch", "actions/checkout@main", "workflow_policy.unpinned-action", 10, false},
		{"missing-ref", "actions/checkout", "workflow_policy.unpinned-action", 10, false},
		{"sha", "actions/checkout@" + pinnedSHA, "", 0, false},
		{"local", "./.github/actions/build", "", 0, false},
		{"docker-tag", "docker://alpine:3.19", "workflow_policy.unpinned-container", 10, false},
		{"docker-digest", "docker://alpine@sha256:" + strings.Repeat("a", 64), "", 0, false},
		{"expression", "${{ matrix.action }}", "", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := `name: CI
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
      - uses: ` + tt.uses + `
`
			issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Inspect(%q) unexpectedly succeeded", tt.uses)
				}
				return
			}
			if err != nil {
				t.Fatalf("Inspect(%q): %v", tt.uses, err)
			}
			if tt.rule == "" {
				if len(issues) != 0 {
					t.Fatalf("pinned use produced issues: %+v", issues)
				}
				return
			}
			issue, ok := findIssue(issues, tt.rule)
			if !ok || issue.Line != tt.line {
				t.Fatalf("issue = %+v (found %v), want %q at line %d", issue, ok, tt.rule, tt.line)
			}
		})
	}
}

func TestWorkflowPrivilegedTrigger(t *testing.T) {
	content := `name: CI
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`
	issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	issue, ok := findIssue(issues, "workflow_policy.privileged-trigger")
	if !ok || issue.Line != 3 {
		t.Fatalf("privileged trigger issue = %+v (found %v), want line 3", issue, ok)
	}
}

func TestWorkflowSecretsInheritAndSelfHosted(t *testing.T) {
	content := `name: CI
on: push
permissions:
  contents: read
jobs:
  call:
    uses: example/repo/.github/workflows/build.yml@` + pinnedSHA + `
    secrets: inherit
  local:
    runs-on: [self-hosted, linux]
    steps:
      - run: echo ok
`
	issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if issue, ok := findIssue(issues, "workflow_policy.secrets-inherit"); !ok || issue.Line != 8 {
		t.Fatalf("secrets inherit issue = %+v (found %v), want line 8", issue, ok)
	}
	if issue, ok := findIssue(issues, "workflow_policy.self-hosted-runner"); !ok || issue.Line != 10 {
		t.Fatalf("self-hosted issue = %+v (found %v), want line 10", issue, ok)
	}
}

func TestWorkflowDuplicateKeysAreIncomplete(t *testing.T) {
	content := `name: CI
on: push
permissions:
  contents: read
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`
	issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
	if err == nil || !errors.Is(err, errDuplicateKey) {
		t.Fatalf("duplicate key error = %v, want duplicate key error", err)
	}
	if len(issues) != 0 {
		t.Fatalf("ambiguous document produced issues: %+v", issues)
	}
}

func TestWorkflowUnsupportedYAML(t *testing.T) {
	base := `on: push
permissions: {contents: read}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`
	cases := []struct {
		name    string
		content string
	}{
		{"anchor", "defaults: &d\n  run:\n    shell: bash\n" + base},
		{"alias", "defaults: *d\n" + base},
		{"merge", "template: &d\n  runs-on: ubuntu-latest\n" + base},
		{"multidoc", base + "---\non: push\n"},
		{"nonmap-root", "- a\n- b\n"},
		{"tag", "name: !custom value\n" + base},
		{"qualified-tag", "name: !!python/object value\n" + base},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Inspect(".github/workflows/ci.yml", []byte(tc.content))
			if err == nil {
				t.Fatalf("unsupported YAML %q unexpectedly succeeded", tc.name)
			}
		})
	}
}

func TestWorkflowStructuralFailuresAreIncomplete(t *testing.T) {
	cases := []string{
		"name: x\non: push\npermissions: {contents: read}\njobs: [a]\n",
		"name: x\non: push\npermissions: [read]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
		"name: x\non: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps: not-a-list\n",
		"name: x\non: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + pinnedSHA + "\n        run: echo conflict\n",
		"name: x\non: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: [actions/checkout@v4]\n",
	}
	for _, content := range cases {
		issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
		if err == nil {
			t.Fatalf("structural failure unexpectedly succeeded: %q", content)
		}
		_ = issues
	}
}

func TestWorkflowPreservesIssuesBeforeStructuralFailure(t *testing.T) {
	content := `name: CI
on: push
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
  broken: not-a-map
`
	issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
	if err == nil {
		t.Fatal("expected incomplete workflow")
	}
	if len(issues) != 2 {
		t.Fatalf("issues before failure were lost: %+v", issues)
	}
	if issues[0].Rule != "workflow_policy.write-all-permissions" || issues[1].Rule != "workflow_policy.unpinned-action" {
		t.Fatalf("unexpected preserved issues: %+v", issues)
	}
}

func TestWorkflowIssueLimitIsIncompleteWithFindings(t *testing.T) {
	var b strings.Builder
	b.WriteString("name: CI\non: push\npermissions: {contents: read}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n")
	for i := 0; i < maxIssues+10; i++ {
		b.WriteString("      - uses: actions/checkout@v4\n")
	}
	issues, err := Inspect(".github/workflows/ci.yml", []byte(b.String()))
	if !errors.Is(err, errLimit) {
		t.Fatalf("issue limit error = %v, want limit error", err)
	}
	if len(issues) != maxIssues {
		t.Fatalf("got %d issues, want %d", len(issues), maxIssues)
	}
}

func TestWorkflowDepthLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("name: x\non: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
	b.WriteString("extra: ")
	for i := 0; i < 101; i++ {
		b.WriteString("[")
	}
	for i := 0; i < 101; i++ {
		b.WriteString("]")
	}
	b.WriteString("\n")
	_, err := Inspect(".github/workflows/ci.yml", []byte(b.String()))
	if err == nil {
		t.Fatal("deep flow nesting unexpectedly succeeded")
	}
}

func TestWorkflowServicesAndScalarContainer(t *testing.T) {
	content := `name: CI
on: push
permissions: read-all
jobs:
  test:
    runs-on: ubuntu-latest
    container: golang:1.25
    services:
      db:
        image: postgres:16
        options: --cap-add=SYS_ADMIN
    steps:
      - run: echo ok
`
	issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(issues) != 3 {
		t.Fatalf("got %d issues, want 3: %+v", len(issues), issues)
	}
	if _, ok := findIssue(issues, "workflow_policy.unpinned-container"); !ok {
		t.Fatalf("unpinned container missing: %+v", issues)
	}
	if _, ok := findIssue(issues, "workflow_policy.privileged-container"); !ok {
		t.Fatalf("privileged service missing: %+v", issues)
	}
}

func TestWorkflowPrivilegedContainer(t *testing.T) {
	content := `name: CI
on: push
permissions: {contents: read}
jobs:
  test:
    runs-on: ubuntu-latest
    container:
      image: alpine@sha256:` + strings.Repeat("a", 64) + `
      options: --privileged
    steps:
      - run: echo ok
`
	issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	issue, ok := findIssue(issues, "workflow_policy.privileged-container")
	if !ok || issue.Line != 9 {
		t.Fatalf("privileged container issue = %+v (found %v), want line 9", issue, ok)
	}
}

func TestWorkflowLocalActionCannotEscape(t *testing.T) {
	content := `name: CI
on: push
permissions: {contents: read}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: ./../outside
`
	if _, err := Inspect(".github/workflows/ci.yml", []byte(content)); err == nil {
		t.Fatal("local action path traversal unexpectedly succeeded")
	}
}

func TestActionManifestChecks(t *testing.T) {
	t.Run("composite", func(t *testing.T) {
		content := `name: Build
description: Example
runs:
  using: composite
  steps:
    - uses: actions/checkout@v4
`
		issues, err := Inspect(".github/actions/build/action.yml", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		issue, ok := findIssue(issues, "workflow_policy.unpinned-action")
		if !ok || issue.Line != 6 {
			t.Fatalf("composite action issue = %+v (found %v), want line 6", issue, ok)
		}
	})

	t.Run("docker", func(t *testing.T) {
		content := `name: Build
runs:
  using: docker
  image: docker://alpine:3.19
`
		issues, err := Inspect(".github/actions/build/action.yaml", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if _, ok := findIssue(issues, "workflow_policy.unpinned-container"); !ok {
			t.Fatalf("docker action image not flagged: %+v", issues)
		}
	})

	t.Run("node-runtime", func(t *testing.T) {
		content := `name: Build
runs:
  using: node20
  main: dist/index.js
`
		issues, err := Inspect(".github/actions/build/action.yml", []byte(content))
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if len(issues) != 0 {
			t.Fatalf("node action produced issues: %+v", issues)
		}
	})

	t.Run("unsupported-using", func(t *testing.T) {
		content := "name: Build\nruns:\n  using: future-runtime\n"
		if _, err := Inspect(".github/actions/build/action.yml", []byte(content)); err == nil {
			t.Fatal("unknown action runtime unexpectedly succeeded")
		}
	})
}
