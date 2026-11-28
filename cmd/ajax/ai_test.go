package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAIReviewRunsThreeIsolatedAdvisoryRolesOnStagedEvidence(t *testing.T) {
	dir := initRepo(t)
	secret := "ghp_" + strings.Repeat("A", 36)
	writeFixture(t, dir, "handler.go", "package service\n// staged-only marker\nvar fixture string = \""+secret+"\"\n")
	folder := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, folder, "review.yml", "name: fixture\n")
	gitFixture(t, dir, "add", "--", "handler.go", ".github/workflows/review.yml")
	writeFixture(t, dir, "handler.go", "package service\n// worktree-only marker\n")
	var calls atomic.Int32
	ready := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 3 {
			close(ready)
		}
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
			t.Error("workers did not overlap")
			http.Error(w, "missing workers", 503)
			return
		}
		var req struct {
			Model    string
			Messages []struct{ Role, Content string }
			Tools    []any
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Model != "fixture" || len(req.Messages) != 2 || req.Tools != nil {
			t.Error("invalid model request")
			http.Error(w, "bad request", 400)
			return
		}
		system := req.Messages[0].Content
		data := req.Messages[1].Content
		if strings.Contains(data, secret) || strings.Contains(data, "worktree-only") {
			t.Error("unexpected workspace or credential disclosure")
		}
		output := `{"findings":[]}`
		switch {
		case strings.Contains(system, "authorization"):
			if !strings.Contains(data, "staged-only marker") || strings.Contains(data, "review.yml") {
				t.Error("wrong authorization scope")
			}
			output = `{"findings":[{"file":1,"line":2,"code":"authorization-review"}]}`
		case strings.Contains(system, "data-handling"):
			if !strings.Contains(data, "staged-only marker") {
				t.Error("data worker did not receive pinned source")
			}
			output = `{"findings":[{"file":999,"line":2,"code":"sensitive-data-review"}]}`
		case strings.Contains(system, "workflow-permissions"):
			if !strings.Contains(data, "review.yml") || strings.Contains(data, "handler.go") {
				t.Error("wrong workflow scope")
			}
		default:
			t.Error("missing specialist role")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": output}}}})
	}))
	defer server.CloseClientConnections()
	defer server.Close()
	raw, code := runGate(t, dir, "ai-review", "--staged", "--endpoint", server.URL+"/v1/chat/completions", "--model", "fixture")
	var got struct {
		Status     string
		SnapshotID string `json:"snapshot_id"`
		Workers    []struct {
			Role, Status string
			Findings     []struct {
				Code, Path string
				Line       int
			}
		}
	}
	if code != 2 || json.Unmarshal(raw, &got) != nil || len(got.SnapshotID) != 64 || got.Status != "partial" || len(got.Workers) != 3 || calls.Load() != 3 {
		t.Fatalf("unexpected advisory outcome (exit %d): %s", code, raw)
	}
	if ws := got.Workers; ws[0].Role != "authorization" || len(ws[0].Findings) != 1 || ws[0].Findings[0].Path != "handler.go" || ws[0].Findings[0].Line != 2 || ws[1].Status != "invalid_response" || len(ws[1].Findings) != 0 || ws[2].Status != "complete" {
		t.Fatalf("bad worker attribution: %+v", ws)
	}
	if bytes.Contains(raw, []byte("staged-only marker")) {
		t.Fatal("report contains source excerpts")
	}
}

func TestAIReviewRejectsNonLoopbackEndpoint(t *testing.T) {
	dir := initRepo(t)
	if _, code := runGate(t, dir, "ai-review", "--staged", "--endpoint", "http://example.invalid/v1/chat/completions", "--model", "fixture"); code != 2 {
		t.Fatalf("accepted external model endpoint: %d", code)
	}
}
