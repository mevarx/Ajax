package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestToolsListExposesBothReviews(t *testing.T) {
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n")
	var out strings.Builder
	if err := Serve(context.Background(), in, &out, func(context.Context, string, string) (json.RawMessage, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"name":"review_staged"`) || !strings.Contains(out.String(), `"name":"review_range"`) {
		t.Fatalf("missing tools: %s", out.String())
	}
}
