package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func TestMCPLaunchUsesBoundWorkspace(t *testing.T) {
	target, other := initRepo(t), initRepo(t)
	writeFixture(t, target, "target.go", "package target\n")
	gitFixture(t, target, "add", "target.go")
	writeFixture(t, other, "other.go", "package other\n")
	gitFixture(t, other, "add", "other.go")
	t.Setenv("AJAX_WORKSPACE", target)
	old, _ := os.Getwd()
	if err := os.Chdir(other); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}` + "\n" + `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"review_staged","arguments":{}}}` + "\n")
	var out bytes.Buffer
	if err := serveMCP(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "target.go") || strings.Contains(text, "other.go") {
		t.Fatalf("MCP followed process cwd: %s", text)
	}
}
