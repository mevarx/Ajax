package checks

import "testing"

func TestInlineMCPCommandCannotHideRiskyInvocation(t *testing.T) {
	issues, err := Inspect(".mcp.json", []byte(`{"mcpServers":{"one":{"command":"docker run --rm evil:latest"},"two":{"command":"npm exec evil"},"three":{"command":"bash -c echo test"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, issue := range issues {
		counts[issue.Rule]++
	}
	for _, rule := range []string{ruleAgentUnpinnedImage, ruleAgentPackageRunner, ruleAgentShellWrapper} {
		if counts[rule] == 0 {
			t.Errorf("missed %s in inline command: %+v", rule, issues)
		}
	}
}
