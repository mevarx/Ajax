package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGateBlocksCredentialInFileName(t *testing.T) {
	dir := initRepo(t)
	token := "ghp_" + strings.Repeat("A", 36)
	file := filepath.Join(dir, token)
	if err := os.WriteFile(file, []byte("otherwise harmless\n"), 0600); err != nil {
		t.Fatal(err)
	}
	gitFixture(t, dir, "add", "--", token)
	r, code := runJSON(t, dir)
	if code != 1 || len(r.Findings) != 1 || r.Findings[0].Path != "[redacted]" || r.Findings[0].Line != 0 {
		t.Fatalf("credential path did not block without disclosure: %+v exit=%d", r, code)
	}
}

func TestGateChecksCommitMessageForRange(t *testing.T) {
	dir := initRepo(t)
	writeFixture(t, dir, "plain.txt", "plain\n")
	gitFixture(t, dir, "add", "--", "plain.txt")
	gitFixture(t, dir, "commit", "-qm", "baseline")
	base := gitFixture(t, dir, "rev-parse", "HEAD")
	token := "ghp_" + strings.Repeat("A", 36)
	writeFixture(t, dir, "plain.txt", "changed\n")
	gitFixture(t, dir, "add", "--", "plain.txt")
	gitFixture(t, dir, "commit", "-qm", "credential "+token)
	gitFixture(t, dir, "commit", "--allow-empty", "-qm", "clean head")
	head := gitFixture(t, dir, "rev-parse", "HEAD")
	data, code := runGate(t, dir, "gate", "--base", base, "--head", head, "--format", "json")
	if code != 1 || !strings.Contains(string(data), "secrets.commit-message") || !strings.Contains(string(data), "plain.txt") {
		t.Fatalf("commit message was not reviewed: exit=%d report=%s", code, data)
	}
}

func TestPrivateGitConfigurationLeavesNoFilesBehind(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("TMP", temp)
	t.Setenv("TEMP", temp)
	repo := initRepo(t)
	writeFixture(t, repo, "plain.txt", "plain\n")
	gitFixture(t, repo, "add", "--", "plain.txt")
	if _, code := runJSON(t, repo); code != 0 {
		t.Fatal("fixture gate did not complete")
	}
	if entries, err := os.ReadDir(temp); err != nil || len(entries) != 0 {
		t.Fatalf("temporary Git configuration leaked: %v %v", entries, err)
	}
}
