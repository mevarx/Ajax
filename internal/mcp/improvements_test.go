package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPResourcesAndPrompts(t *testing.T) {
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"ajax://schemas/policy"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"prompts/list","params":{}}`,
		`{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"triage-ajax-report"}}`,
	}, "\n") + "\n"

	var out strings.Builder
	if err := Serve(context.Background(), strings.NewReader(requests), &out, func(context.Context, string, string) (json.RawMessage, error) {
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}

	got := out.String()
	for _, want := range []string{
		`"resources"`,
		`"prompts"`,
		policySchemaURI,
		advisoriesSchemaURI,
		`"name":"triage-ajax-report"`,
		`Ajax Trusted Policy`,
		`verdict is 'incomplete'`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("response missing %q:\n%s", want, got)
		}
	}
}
