package checks

import (
	"strings"
	"testing"
)

func TestWorkflowScriptInjection(t *testing.T) {
	bad := `on: issue_comment
permissions: read-all
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.comment.body }}"
`
	issues, err := Inspect(".github/workflows/greet.yml", []byte(bad))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(issues) != 1 || issues[0].Rule != ruleWorkflowScriptInjection || issues[0].Line != 7 {
		t.Fatalf("issues = %+v, want script-injection on line 7", issues)
	}

	good := `on: issue_comment
permissions: read-all
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - env:
          BODY: ${{ github.event.comment.body }}
        run: echo "$BODY"
`
	issues, err = Inspect(".github/workflows/greet.yml", []byte(good))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues, got %+v", issues)
	}
}

func TestDockerfileChecks(t *testing.T) {
	df := `FROM golang:1.26 AS builder
RUN curl -fsSL https://example.com/tool.sh | bash
FROM builder AS final
FROM scratch
FROM alpine@sha256:` + strings.Repeat("a", 64) + `
`
	issues, err := Inspect("Dockerfile", []byte(df))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(issues) != 2 {
		t.Fatalf("got %d issues, want 2: %+v", len(issues), issues)
	}
	if issues[0].Rule != ruleContainerUnpinnedBaseImage || issues[0].Line != 1 {
		t.Fatalf("issues[0] = %+v", issues[0])
	}
	if issues[1].Rule != ruleContainerDownloadExec || issues[1].Line != 2 {
		t.Fatalf("issues[1] = %+v", issues[1])
	}
}
