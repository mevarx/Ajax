package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSwarmActionsWriteAllProjectsStagedPermissions(t *testing.T) {
	dir := initRepo(t)
	const workflow = ".github/workflows/fixture.yml"
	const staged = "on: push\npermissions: write-all\njobs:\n  lint:\n    permissions: write-all\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo never-forward-this\n"
	if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(workflow)), 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, dir, workflow, staged)
	writeFixture(t, dir, "main.go", "package never_forward_source\n")
	gitFixture(t, dir, "add", "--", workflow, "main.go")
	writeFixture(t, dir, workflow, strings.ReplaceAll(staged, "write-all", "read-all"))
	data, code := runGate(t, dir, "swarm", "--staged", "--focus=actions-write-all")
	var bundle struct {
		Snapshot string `json:"snapshot_id"`
		Packets  []struct {
			ID     string `json:"packet_id"`
			Role   string
			Status string
			Files  []struct {
				Path  string
				Lines []string
			}
		} `json:"packets"`
	}
	if code != 0 || json.Unmarshal(data, &bundle) != nil || len(bundle.Packets) != 2 || len(bundle.Snapshot) != 64 {
		t.Fatalf("expected two focused staged packets, exit=%d", code)
	}
	for i, want := range []struct {
		role           string
		line, excluded int
	}{{"actions-workflow-scope", 2, 5}, {"actions-job-scope", 5, 2}} {
		p := bundle.Packets[i]
		if p.Role != want.role || p.Status != "ready" || len(p.Files) != 1 || p.Files[0].Path != workflow {
			t.Fatalf("unexpected packet for %s", want.role)
		}
		lines := p.Files[0].Lines
		if len(lines) < 5 || lines[want.line-1] != "permissions: write-all" || lines[want.excluded-1] != "" {
			t.Fatalf("unexpected staged permissions for %s", want.role)
		}
	}
	if strings.Contains(string(data), "never-forward-this") || strings.Contains(string(data), "never_forward_source") || strings.Contains(string(data), "read-all") {
		t.Fatal("focused packets leaked out-of-scope or unstaged text")
	}
}
