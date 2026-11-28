package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"
)

func TestDoctorReadiness(t *testing.T) {
	repo := initRepo(t)
	nonrepo := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(nonrepo))
	for _, tc := range []struct {
		dir  string
		want int
	}{{repo, 0}, {nonrepo, 2}} {
		var out bytes.Buffer
		got := run(context.Background(), tc.dir, []string{"doctor"}, &out, io.Discard)
		var r struct {
			Ready   bool   `json:"snapshot_ready"`
			Version string `json:"version"`
		}
		if got != tc.want || json.Unmarshal(out.Bytes(), &r) != nil || r.Ready != (got == 0) || r.Version == "" {
			t.Fatalf("exit=%d report=%q", got, out.String())
		}
	}
}
