package main

import (
	"bytes"
	"context"
	"github.com/mevarx/ajax/internal/mcp"
	"io"
	"testing"
)

func TestBinaryMatchesMCPVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run(context.Background(), t.TempDir(), []string{"version"}, &out, io.Discard); code != 0 || out.String() != "ajax "+mcp.Version+"\n" {
		t.Fatalf("version mismatch: exit=%d output=%q", code, out.String())
	}
}
