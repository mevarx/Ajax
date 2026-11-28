package checks

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func requireAdvisoryCoverageError(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrAdvisoryCoverage) {
		t.Fatalf("error = %v, want ErrAdvisoryCoverage", err)
	}
}

func TestGoModCleanHygieneIsIncompleteForAdvisories(t *testing.T) {
	content := `module example.com/app

go 1.25.0

require example.com/lib v1.2.3
`
	issues, err := Inspect("go.mod", []byte(content))
	requireAdvisoryCoverageError(t, err)
	if len(issues) != 0 {
		t.Fatalf("clean go.mod produced issues: %+v", issues)
	}
}

func TestGoModDotlessLocalModuleIsSupported(t *testing.T) {
	content := "module localapp\n\ngo 1.25.0\n"
	issues, err := Inspect("go.mod", []byte(content))
	requireAdvisoryCoverageError(t, err)
	if len(issues) != 0 {
		t.Fatalf("dotless local module produced issues: %+v", issues)
	}
}

func TestGoModReplaceAndExcludeRules(t *testing.T) {
	content := `module example.com/app

go 1.25.0

replace example.com/local => ../local

replace example.com/lib v1.0.0 => example.com/fork v1.2.3

exclude example.com/bad v1.1.0
`
	issues, err := Inspect("go.mod", []byte(content))
	requireAdvisoryCoverageError(t, err)
	want := []struct {
		rule string
		line int
	}{
		{"dependency_policy.local-replace", 5},
		{"dependency_policy.remote-replace", 7},
		{"dependency_policy.exclude", 9},
	}
	if len(issues) != len(want) {
		t.Fatalf("got %d issues, want %d: %+v", len(issues), len(want), issues)
	}
	for i, w := range want {
		if issues[i].Rule != w.rule || issues[i].Line != w.line || issues[i].Remediation == "" {
			t.Fatalf("issue %d = %+v, want rule %q line %d", i, issues[i], w.rule, w.line)
		}
	}
}

func TestGoModBlockDirectivesAreReported(t *testing.T) {
	content := `module example.com/app

go 1.25.0

replace (
	example.com/a => ./a
	example.com/b => example.com/c v2.0.0
)

exclude (
	example.com/d v1.0.0
)
`
	issues, err := Inspect("go.mod", []byte(content))
	requireAdvisoryCoverageError(t, err)
	if len(issues) != 3 {
		t.Fatalf("got %d issues, want 3: %+v", len(issues), issues)
	}
}

func TestGoModMalformedIsRedacted(t *testing.T) {
	const marker = "MARKER_bad_module_path"
	cases := []string{
		"module example.com/app\n\nweird " + marker + " v1.0.0\n",
		"module example.com/app\nmodule " + marker + "\n",
		"module " + marker + "\nreplace\n",
		"module example.com/app\n\ngo not-a-version\n",
		"module ../outside\n\ngo 1.25.0\n",
	}
	for _, content := range cases {
		issues, err := Inspect("go.mod", []byte(content))
		if err == nil || errors.Is(err, ErrAdvisoryCoverage) {
			t.Fatalf("malformed go.mod %q error = %v, want parse error", content, err)
		}
		if strings.Contains(err.Error(), marker) {
			t.Fatalf("parse error echoed input: %q", err.Error())
		}
		if len(issues) != 0 {
			t.Fatalf("malformed go.mod returned issues: %+v", issues)
		}
	}
}

func TestGoModWithoutModuleDeclarationIsIncomplete(t *testing.T) {
	issues, err := Inspect("go.mod", []byte("go 1.25.0\n"))
	if err == nil || errors.Is(err, ErrAdvisoryCoverage) {
		t.Fatalf("go.mod without module error = %v, want malformed error", err)
	}
	if len(issues) != 0 {
		t.Fatalf("go.mod without module returned issues: %v", issues)
	}
}

func TestGoSumValidIsIncompleteForAdvisories(t *testing.T) {
	hash := base64.StdEncoding.EncodeToString(make([]byte, 32))
	content := "example.com/lib v1.2.3 h1:" + hash + "\n" +
		"example.com/lib v1.2.3/go.mod h1:" + hash + "\n"
	issues, err := Inspect("go.sum", []byte(content))
	requireAdvisoryCoverageError(t, err)
	if len(issues) != 0 {
		t.Fatalf("valid go.sum produced issues: %+v", issues)
	}
}

func TestGoSumMalformed(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cases := []struct {
		name    string
		content string
	}{
		{"fields", "example.com/lib v1.2.3\n"},
		{"version", "example.com/lib 1.2.3 h1:" + good + "\n"},
		{"hash", "example.com/lib v1.2.3 h1:short\n"},
		{"prefix", "example.com/lib v1.2.3 h2:" + good + "\n"},
		{"path", "example.com/../lib v1.2.3 h1:" + good + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issues, err := Inspect("go.sum", []byte(tc.content))
			if err == nil || errors.Is(err, ErrAdvisoryCoverage) {
				t.Fatalf("malformed go.sum error = %v, want structural error", err)
			}
			if len(issues) != 0 {
				t.Fatalf("malformed go.sum returned issues: %+v", issues)
			}
		})
	}
}

func TestInspectAcceptsUTF8BOM(t *testing.T) {
	content := append([]byte{0xef, 0xbb, 0xbf}, []byte("module example.com/app\n\ngo 1.25.0\n")...)
	issues, err := Inspect("go.mod", content)
	requireAdvisoryCoverageError(t, err)
	if len(issues) != 0 {
		t.Fatalf("BOM-prefixed go.mod produced issues: %+v", issues)
	}
}

func TestGoModLineLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("module example.com/app\n\ngo 1.25.0\n")
	for i := 0; i < maxLines; i++ {
		b.WriteString("// padding\n")
	}
	issues, err := Inspect("go.mod", []byte(b.String()))
	if !errors.Is(err, errLimit) {
		t.Fatalf("go.mod line limit error = %v, want limit error", err)
	}
	if len(issues) != 0 {
		t.Fatalf("oversized go.mod returned issues: %+v", issues)
	}
}

func TestDependencyIssuesSurviveAdvisoryCoverageError(t *testing.T) {
	content := "module example.com/app\n\ngo 1.25.0\n\nexclude example.com/lib v1.0.0\n"
	issues, err := Inspect("go.mod", []byte(content))
	requireAdvisoryCoverageError(t, err)
	if len(issues) != 1 || issues[0].Rule != "dependency_policy.exclude" {
		t.Fatalf("hygiene issue was lost with advisory error: %+v", issues)
	}
}
