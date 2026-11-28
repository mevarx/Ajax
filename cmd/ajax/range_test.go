package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGateUsesPinnedCommitRangeNotIndexOrWorktree(t *testing.T) {
	dir := initRepo(t)
	writeFixture(t, dir, "settings.env", "clean\n")
	gitFixture(t, dir, "add", "--", "settings.env")
	gitFixture(t, dir, "commit", "-qm", "base fixture")
	base := gitFixture(t, dir, "rev-parse", "HEAD")
	writeFixture(t, dir, "settings.env", "ghp_"+strings.Repeat("A", 36)+"\n")
	gitFixture(t, dir, "add", "--", "settings.env")
	gitFixture(t, dir, "commit", "-qm", "candidate fixture")
	head := gitFixture(t, dir, "rev-parse", "HEAD")
	writeFixture(t, dir, "settings.env", "other index\n")
	gitFixture(t, dir, "add", "--", "settings.env")
	var stdout, stderr bytes.Buffer
	args := []string{"gate", "--base", base, "--head", head, "--format", "json"}
	code := run(context.Background(), dir, args, &stdout, &stderr)
	checkRedaction(t, stdout.String()+stderr.String())
	var r struct {
		observedReport
		Scope      string
		BaseCommit string `json:"base_commit"`
		HeadCommit string `json:"head_commit"`
	}
	if code != 1 || json.Unmarshal(stdout.Bytes(), &r) != nil || r.Scope != "range" || r.BaseCommit != base || r.HeadCommit != head || len(r.Findings) != 1 || r.Findings[0].Path != "settings.env" {
		t.Fatalf("exact commit range did not block with attribution: exit=%d, report=%+v", code, r)
	}
	stdout.Reset()
	stderr.Reset()
	args[2] = base[:7]
	if code := run(context.Background(), dir, args, &stdout, &stderr); code != 2 {
		t.Fatalf("abbreviated object names must be rejected; exit=%d", code)
	}
}

func TestTrustedPolicyExceptionDoesNotHideEvidence(t *testing.T) {
	dir := initRepo(t)
	token := "ghp_" + strings.Repeat("A", 36)
	writeFixture(t, dir, "settings.env", token)
	gitFixture(t, dir, "add", "--", "settings.env")
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	data := fmt.Sprintf(`{"schema_version":1,"exceptions":[{"rule":"secrets.github-token-format","path":"settings.env","owner":"fixture","reason":"synthetic test","expires":%q}]}`, time.Now().UTC().AddDate(0, 0, 1).Format(time.RFC3339))
	if err := os.WriteFile(policyPath, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	code := run(context.Background(), dir, []string{"gate", "--staged", "--format", "json", "--policy", policyPath}, &out, &stderr)
	checkRedaction(t, out.String()+stderr.String())
	var got struct {
		Verdict      string
		PolicyDigest string `json:"policy_digest"`
		Findings     []struct{ Disposition string }
	}
	if code != 0 || json.Unmarshal(out.Bytes(), &got) != nil || got.Verdict != "pass" || len(got.PolicyDigest) != 64 || len(got.Findings) != 1 || got.Findings[0].Disposition != "excepted" {
		t.Fatalf("trusted exception not auditable: %+v, exit=%d", got, code)
	}
}
