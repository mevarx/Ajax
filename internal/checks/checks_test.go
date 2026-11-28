package checks

import (
	"errors"
	"strings"
	"testing"
)

func TestIssueContract(t *testing.T) {
	var issue Issue = Issue{Rule: "rule", Line: 1, Remediation: "fix"}
	if issue.Rule == "" || issue.Line == 0 || issue.Remediation == "" {
		t.Fatal("Issue fields are not usable")
	}
}

func TestFamily(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"go.mod", "dependency_policy"},
		{"sub/module/go.mod", "dependency_policy"},
		{`sub\module\go.mod`, "dependency_policy"},
		{"go.sum", "dependency_policy"},
		{"./go.mod", "dependency_policy"},
		{".github/workflows/ci.yml", "workflow_policy"},
		{".github/workflows/release.yaml", "workflow_policy"},
		{`nested\.github\workflows\ci.yml`, "workflow_policy"},
		{".github/actions/build/action.yml", "workflow_policy"},
		{"actions/build/action.yml", "workflow_policy"},
		{"action.yaml", "workflow_policy"},
		{".github/workflows/README.md", ""},
		{".mcp.json", "agent_policy"},
		{`dir\.mcp.json`, "agent_policy"},
		{"claude_desktop_config.json", "agent_policy"},
		{".claude/settings.json", "agent_policy"},
		{".claude/settings.local.json", "agent_policy"},
		{".claude-plugin/plugin.json", "agent_policy"},
		{".cursor/mcp.json", "agent_policy"},
		{".vscode/mcp.json", "agent_policy"},
		{"mcp.json", "agent_policy"},
		{"plugins/example/mcp.json", "agent_policy"},
		{"mcp_config.json", "agent_policy"},
		{"plugin.json", "agent_policy"},
		{"plugins/codex/.codex-plugin/plugin.json", "agent_policy"},
		{"plugins/antigravity/mcp_config.json", "agent_policy"},
		{"skills/ajax/SKILL.md", "agent_policy"},
		{"README.md", ""},
		{"internal/checks/checks.go", ""},
		{"", ""},
	}
	for _, tt := range tests {
		if got := Family(tt.path); got != tt.want {
			t.Errorf("Family(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestInspectNotApplicable(t *testing.T) {
	issues, err := Inspect("README.md", []byte("not a manifest"))
	if err != nil || issues != nil {
		t.Fatalf("Inspect(non-manifest) = %v, %v; want nil, nil", issues, err)
	}
}

func TestInspectRejectsOversizedInput(t *testing.T) {
	content := make([]byte, maxInputBytes+1)
	issues, err := Inspect("go.mod", content)
	if err == nil || !errors.Is(err, errLimit) {
		t.Fatalf("Inspect(oversized) error = %v, want limit error", err)
	}
	if len(issues) != 0 {
		t.Fatalf("Inspect(oversized) returned issues: %v", issues)
	}
}

func TestInspectRejectsNonUTF8AndNUL(t *testing.T) {
	for _, content := range [][]byte{{0xff, 0xfe}, {'j', 0x00, 'k'}} {
		issues, err := Inspect(".mcp.json", content)
		if err == nil || !errors.Is(err, errUnsupported) {
			t.Fatalf("Inspect(binary) error = %v, want unsupported error", err)
		}
		if len(issues) != 0 {
			t.Fatalf("Inspect(binary) returned issues: %v", issues)
		}
	}
}

func TestErrorsDoNotEchoInput(t *testing.T) {
	const marker = "MARKER_9f3a_secret_path"
	cases := []struct {
		path    string
		content string
	}{
		{".github/workflows/bad.yml", "name: " + marker + "\npermissions: [bad\n"},
		{".mcp.json", `{"` + marker + `": }`},
		{".claude/settings.json", `{"permissions": {"allow": ["` + marker + `"], "allow": ["` + marker + `"]}}`},
		{"go.mod", "module " + marker + "\nreplace\n"},
	}
	for _, tc := range cases {
		issues, err := Inspect(tc.path, []byte(tc.content))
		if err == nil {
			t.Fatalf("Inspect(%s) unexpectedly succeeded", tc.path)
		}
		if strings.Contains(err.Error(), marker) {
			t.Fatalf("Inspect(%s) error echoed input: %q", tc.path, err.Error())
		}
		for _, issue := range issues {
			if strings.Contains(issue.Rule, marker) || strings.Contains(issue.Remediation, marker) {
				t.Fatalf("Inspect(%s) issue echoed input: %+v", tc.path, issue)
			}
		}
	}
}

func TestFindingsAreSortedByLine(t *testing.T) {
	content := `name: CI
on: push
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
`
	issues, err := Inspect(".github/workflows/ci.yml", []byte(content))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(issues) < 2 {
		t.Fatalf("want at least two issues, got %+v", issues)
	}
	for i := 1; i < len(issues); i++ {
		if issues[i-1].Line > issues[i].Line {
			t.Fatalf("issues are not sorted by line: %+v", issues)
		}
	}
	for _, issue := range issues {
		if issue.Remediation == "" {
			t.Fatalf("issue has empty remediation: %+v", issue)
		}
	}
}

func FuzzInspect(f *testing.F) {
	f.Add("go.mod", "module example.com/app\n\ngo 1.25.0\n")
	f.Add("go.sum", "example.com/app v1.0.0 h1:short\n")
	f.Add(".github/workflows/ci.yml", "name: x\non: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
	f.Add(".mcp.json", `{"mcpServers":{"s":{"command":"node"}}}`)
	f.Fuzz(func(t *testing.T, path, content string) {
		if len(content) > maxInputBytes+1 {
			t.Skip()
		}
		issues, err := Inspect(path, []byte(content))
		_ = err
		for _, issue := range issues {
			if issue.Rule == "" || issue.Line < 1 || issue.Remediation == "" {
				t.Fatalf("invalid issue shape: %+v", issue)
			}
		}
	})
}
