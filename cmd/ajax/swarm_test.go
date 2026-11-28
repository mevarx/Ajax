package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSwarmPacketsUseIndexAndDoNotClaimExecution(t *testing.T) {
	dir := initRepo(t)
	writeFixture(t, dir, "worker.go", "package staged\n// api_key: never-send\n")
	gitFixture(t, dir, "add", "worker.go")
	writeFixture(t, dir, "worker.go", "package unstaged\n")
	data, code := runGate(t, dir, "swarm", "--staged")
	var plan struct {
		Snapshot string                          `json:"snapshot_id"`
		Packets  []struct{ Role, Status string } `json:"packets"`
	}
	if code != 0 || json.Unmarshal(data, &plan) != nil || len(plan.Snapshot) != 64 || len(plan.Packets) != 3 {
		t.Fatalf("missing snapshot packets: code=%d", code)
	}
	if plan.Packets[0].Status != "ready" || plan.Packets[2].Status != "not_applicable" || !strings.Contains(string(data), "package staged") || strings.Contains(string(data), "never-send") || strings.Contains(string(data), "unstaged") {
		t.Fatal("incorrect scope, status or redaction")
	}
}
