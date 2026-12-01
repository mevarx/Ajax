package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mevarx/ajax/internal/aireview"
	"github.com/mevarx/ajax/internal/checks"
)

func TestGenerateAdvisories(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		resp := osvBatchResponse{Results: make([]osvBatchResult, len(req.Queries))}
		for i, q := range req.Queries {
			if q.Package.Name == "example.org/vuln" {
				resp.Results[i].Vulns = []struct {
					ID string `json:"id"`
				}{{ID: "GO-2026-0001"}}
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	dir := t.TempDir()
	goMod := filepath.Join(dir, "go.mod")
	outFile := filepath.Join(dir, "advisories.json")
	if err := os.WriteFile(goMod, []byte("module example.org/app\n\ngo 1.26\n\nrequire (\n\texample.org/vuln v1.2.3\n\texample.org/safe v0.1.0\n)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	count, err := generateAdvisories(context.Background(), goMod, outFile, 24*time.Hour, srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("generateAdvisories: %v", err)
	}
	if count != 1 {
		t.Fatalf("count = %d, want 1", count)
	}
	f, err := os.Open(outFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := checks.ParseAdvisories(f, time.Now().UTC()); err != nil {
		t.Fatalf("ParseAdvisories: %v", err)
	}
}

func TestSwarmFocusWorkflowInjection(t *testing.T) {
	focus, ok := swarmFocus([]string{"--staged", "--focus=" + aireview.WorkflowInjection})
	if !ok || focus != aireview.WorkflowInjection {
		t.Fatalf("swarmFocus = (%q, %v)", focus, ok)
	}
}
