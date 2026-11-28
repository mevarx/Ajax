package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGateUsesStagedBytesAndDoesNotPrintCredential(t *testing.T) {
	dir := initRepo(t)
	token := "ghp_" + strings.Repeat("A", 36)
	writeFixture(t, dir, "settings.env", "ACCESS="+token+"\n")
	gitFixture(t, dir, "add", "--", "settings.env")
	writeFixture(t, dir, "settings.env", "ACCESS=clean-working-copy\n")
	report, code := runJSON(t, dir)
	if code != 1 || report.Verdict != "blocked" || len(report.Findings) != 1 || report.Findings[0].Path != "settings.env" || report.Findings[0].Line != 1 {
		t.Fatalf("want one staged finding at settings.env:1 and exit 1; got %s, %d", report.Verdict, code)
	}
	gitFixture(t, dir, "add", "--", "settings.env")
	writeFixture(t, dir, "settings.env", "ACCESS="+token+"\n")
	report, code = runJSON(t, dir)
	if code != 0 || report.Verdict != "pass" || len(report.Findings) != 0 {
		t.Fatalf("unstaged credential affected result: %s, %d", report.Verdict, code)
	}
}

func TestGatePreservesFindingWhenOtherCoverageIsIncomplete(t *testing.T) {
	dir := initRepo(t)
	writeFixture(t, dir, "blocked.env", "secret=ghp_"+strings.Repeat("A", 36)+"\n")
	writeFixture(t, dir, "image.bin", "\x00\xff")
	gitFixture(t, dir, "add", "--", "blocked.env", "image.bin")
	r, code := runJSON(t, dir)
	if code != 2 || r.Verdict != "incomplete" || len(r.Findings) != 1 || len(r.Coverage) != 2 {
		t.Fatalf("want incomplete with both coverage entries and one finding; got %+v, %d", r, code)
	}
	if c := r.Coverage[1]; c.Path != "image.bin" || c.Status != "unsupported" || c.Reason == "" {
		t.Fatalf("unexpected binary coverage: %+v", c)
	}
}

func TestGateBlocksAddedCopyButNotInheritedToken(t *testing.T) {
	dir := initRepo(t)
	token := "ghp_" + strings.Repeat("A", 36)
	writeFixture(t, dir, "prior.env", "OLD="+token+"\n")
	gitFixture(t, dir, "add", "--", "prior.env")
	gitFixture(t, dir, "commit", "-qm", "fixture baseline")
	writeFixture(t, dir, "prior.env", "# comment added\nOLD="+token+"\n")
	gitFixture(t, dir, "add", "--", "prior.env")
	r, code := runJSON(t, dir)
	if code != 0 || len(r.Findings) != 0 || r.SnapshotID == "" {
		t.Fatalf("existing token treated as new: %+v, %d", r, code)
	}
	writeFixture(t, dir, "prior.env", "# comment added\nOLD="+token+"\nNEW="+token+"\n")
	gitFixture(t, dir, "add", "--", "prior.env")
	again, code := runJSON(t, dir)
	if code != 1 || len(again.Findings) != 1 || again.Findings[0].Line != 3 || again.SnapshotID == r.SnapshotID {
		t.Fatalf("added copy not identified on correct snapshot and line: %+v, %d", again, code)
	}
	repeat, _ := runJSON(t, dir)
	if repeat.SnapshotID != again.SnapshotID {
		t.Fatal("snapshot identity changed without staged changes")
	}
}

func TestGateDoesNotReadIntentToAddOrUntrackedContent(t *testing.T) {
	dir := initRepo(t)
	token := "ghp_" + strings.Repeat("A", 36)
	writeFixture(t, dir, "intent.env", token)
	writeFixture(t, dir, "untracked.env", token)
	gitFixture(t, dir, "add", "-N", "--", "intent.env")
	r, code := runJSON(t, dir)
	if code != 0 || len(r.Coverage) != 0 || len(r.Findings) != 0 {
		t.Fatalf("review included unscheduled bytes: %+v, %d", r, code)
	}
}

func TestGateReportsDeletionAsNotApplicable(t *testing.T) {
	dir := initRepo(t)
	writeFixture(t, dir, "old.txt", "old\n")
	gitFixture(t, dir, "add", "--", "old.txt")
	gitFixture(t, dir, "commit", "-qm", "fixture baseline")
	gitFixture(t, dir, "rm", "--", "old.txt")
	r, code := runJSON(t, dir)
	if code != 0 || len(r.Coverage) != 1 || r.Coverage[0].Path != "old.txt" || r.Coverage[0].Status != "not_applicable" {
		t.Fatalf("deletion was lost or treated as a new file: %+v, %d", r, code)
	}
}

func TestGateUsesAlternateIndex(t *testing.T) {
	dir := initRepo(t)
	writeFixture(t, dir, "default.txt", "clean\n")
	gitFixture(t, dir, "add", "--", "default.txt")
	t.Setenv("GIT_INDEX_FILE", filepath.Join(t.TempDir(), "alternate-index"))
	writeFixture(t, dir, "alternate.env", "ghp_"+strings.Repeat("A", 36))
	gitFixture(t, dir, "add", "--", "alternate.env")
	r, code := runJSON(t, dir)
	if code != 1 || len(r.Findings) != 1 || r.Findings[0].Path != "alternate.env" || len(r.Coverage) != 1 {
		t.Fatalf("alternate index not isolated from default index: %+v, %d", r, code)
	}
}

func TestGateDoesNotPassAnUnmergedIndex(t *testing.T) {
	dir := initRepo(t)
	writeFixture(t, dir, "conflict.txt", "candidate\n")
	oid := gitFixture(t, dir, "hash-object", "-w", "--", "conflict.txt")
	cmd := exec.Command("git", "update-index", "--index-info")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader("100644 " + oid + " 2\tconflict.txt\n")
	if err := cmd.Run(); err != nil {
		t.Fatalf("could not construct conflicted fixture index: %v", err)
	}
	r, code := runJSON(t, dir)
	if code != 2 || len(r.Coverage) != 1 || r.Coverage[0].Path != "conflict.txt" || r.Coverage[0].Reason != "unmerged index entry" {
		t.Fatalf("conflict was not represented as incomplete: %+v, %d", r, code)
	}
}

func TestGateOutsideGitRepositoryIsIncomplete(t *testing.T) {
	dir := t.TempDir()
	// CI or the user's temporary directory may itself be inside a worktree.
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	r, code := runJSON(t, dir)
	if code != 2 || r.Verdict != "incomplete" || r.SnapshotID != "" {
		t.Fatalf("nonrepository was treated as a successful scan: %+v, %d", r, code)
	}
}

type observedReport struct {
	Verdict    string
	SnapshotID string `json:"snapshot_id"`
	Findings   []struct {
		Path string
		Line int
	}
	Coverage []struct {
		Path   string
		Status string
		Reason string
	}
}

func runJSON(t *testing.T, dir string) (observedReport, int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), dir, []string{"gate", "--staged", "--format", "json"}, &stdout, &stderr)
	checkRedaction(t, stdout.String()+stderr.String())
	var report observedReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode gate report: %v (exit %d)", err, code)
	}
	return report, code
}

func checkRedaction(t *testing.T, s string) {
	t.Helper()
	if strings.Contains(s, "ghp_"+strings.Repeat("A", 36)) {
		t.Fatal("synthetic credential leaked into output")
	}
}

func initRepo(t *testing.T) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "empty-gitconfig"))
	dir := t.TempDir()
	template := t.TempDir()
	gitFixture(t, dir, "init", "-q", "--template="+template, "-b", "fixture")
	gitFixture(t, dir, "config", "user.name", "Ajax Fixture")
	gitFixture(t, dir, "config", "user.email", "ajax-fixture@example.invalid")
	gitFixture(t, dir, "config", "core.autocrlf", "false")
	return dir
}

func gitFixture(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fixture git %s: %v", args[0], err)
	}
	return strings.TrimSpace(string(out))
}

func writeFixture(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}
