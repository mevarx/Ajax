package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runGate(t *testing.T, dir string, args ...string) ([]byte, int) {
	t.Helper()
	var out, stderr bytes.Buffer
	code := run(context.Background(), dir, args, &out, &stderr)
	checkRedaction(t, out.String()+stderr.String())
	return out.Bytes(), code
}

func TestGateReportsWorkflowPolicyOnStagedBytes(t *testing.T) {
	dir := initRepo(t)
	folder := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	manifest := "name: fixture\non: push\npermissions: read-all\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: sample/example@v1\n"
	writeFixture(t, folder, "check.yml", manifest)
	gitFixture(t, dir, "add", "--", ".github/workflows/check.yml")
	data, code := runGate(t, dir, "gate", "--staged", "--format", "sarif")
	var sarif struct {
		Version string
		Runs    []struct{ Results []json.RawMessage }
	}
	if code != 1 || json.Unmarshal(data, &sarif) != nil || sarif.Version != "2.1.0" || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) == 0 {
		t.Fatalf("SARIF failed to report workflow issue, exit %d: %s", code, data)
	}
}

func TestGateDistinguishesMissingFeedFromAdvisoryMatch(t *testing.T) {
	dir := initRepo(t)
	writeFixture(t, dir, "go.mod", "module example.com/app\n\ngo 1.25.0\n\nrequire example.com/lib v1.2.3\n")
	gitFixture(t, dir, "add", "--", "go.mod")
	if r, code := runJSON(t, dir); code != 2 || len(r.Coverage) != 1 || !strings.Contains(r.Coverage[0].Reason, "offline feed") {
		t.Fatalf("advisory scope unsupported but verdict was %+v, %d", r, code)
	}
	dirOfFeed := t.TempDir()
	feed := filepath.Join(dirOfFeed, "trusted.json")
	expiration := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	writeFixture(t, dirOfFeed, "trusted.json", `{"schema_version":1,"expires":"`+expiration+`","entries":[{"module":"example.com/lib","version":"v1.2.3"}]}`)
	args := []string{"gate", "--staged", "--format", "json", "--advisories", feed}
	data, code := runGate(t, dir, args...)
	if code != 1 || !bytes.Contains(data, []byte("dependency.known-affected-version")) {
		t.Fatalf("known advisory did not block, exit %d", code)
	}
	writeFixture(t, dirOfFeed, "trusted.json", `{"schema_version":1,"expires":"`+expiration+`","entries":[]}`)
	if _, code := runGate(t, dir, args...); code != 0 {
		t.Fatalf("clean trusted fixture did not pass, exit %d", code)
	}
}
