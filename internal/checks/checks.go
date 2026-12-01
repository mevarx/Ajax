// Package checks implements deterministic, offline static checks for
// dependency policy, GitHub Actions metadata, and agent configuration
// manifests.
//
// The package never executes repository code, invokes Git, or accesses the
// network. Callers provide the exact file bytes and a repository-relative path;
// the checks only interpret supported manifest syntax.
//
// Supported inputs are Go module metadata (go.mod and go.sum), GitHub Actions
// workflows under .github/workflows and action.yml manifests, and portable
// agent manifests (mcp.json, .mcp.json, mcp_config.json,
// claude_desktop_config.json, .claude/settings*.json, plugin.json at the
// repository root or under a *-plugin directory, and SKILL.md frontmatter).
// Inputs are bounded to 512 KiB, 20,000 lines, 256 KiB per scalar, a nesting
// depth of 100, 20,000 parsed nodes, and 256 issues. Duplicate keys,
// anchors/aliases, multiple YAML documents, unsupported tags, and other
// unrepresentable constructs return an error rather than silently narrowing
// coverage.
//
// Dependency hygiene is deliberately separated from vulnerability advisory
// coverage. After a successful dependency inspection, Inspect returns
// ErrAdvisoryCoverage together with any hygiene findings because no trusted
// offline advisory feed is configured. Callers must treat that error as
// incomplete advisory coverage, not as evidence that dependencies are safe.
package checks

import (
	"bytes"
	"errors"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

// Issue is one deterministic finding in a reviewed file.
//
// Rule is a stable identifier shared with reporting and policy. Line is
// one-based; line 1 is used for file-level findings. Remediation is static
// guidance and never contains a value read from the reviewed file.
type Issue struct {
	Rule        string `json:"rule"`
	Line        int    `json:"line"`
	Remediation string `json:"remediation"`
}

// ErrAdvisoryCoverage reports that dependency hygiene completed but no
// trusted offline advisory feed was available. It is deliberately distinct
// from syntax or limit failures: callers may still use the returned hygiene
// findings, but must not report the dependency check as fully clean.
var ErrAdvisoryCoverage = errors.New("known-advisory coverage requires a trusted offline feed")

// Constant, redacted failure classes. They never include file paths or file
// content because those values are untrusted.
var (
	errMalformed    = errors.New("static check input is malformed")
	errUnsupported  = errors.New("static check input uses unsupported syntax")
	errLimit        = errors.New("static check input exceeds configured limits")
	errDuplicateKey = errors.New("static check input contains a duplicate key")
	errInternal     = errors.New("static check could not complete")
)

const (
	maxInputBytes  = 512 << 10
	maxIssues      = 256
	maxLines       = 20000
	maxYAMLDepth   = 100
	maxYAMLNodes   = 20000
	maxScalarBytes = 256 << 10
	maxJSONDepth   = 100
	maxJSONNodes   = 20000
)

const (
	familyDependency = "dependency_policy"
	familyWorkflow   = "workflow_policy"
	familyAgent      = "agent_policy"
	familyContainer  = "container_policy"
)

// Family reports which supported static-check family applies to path. An
// empty result means the path is not applicable to this package.
func Family(filePath string) string {
	p := normalizePath(filePath)
	if p == "" || p == "." {
		return ""
	}
	base := strings.ToLower(path.Base(p))
	switch base {
	case "go.mod", "go.sum":
		return familyDependency
	}
	if isDockerfilePath(base) {
		return familyContainer
	}
	if isWorkflowPath(p) || isActionManifestPath(p) {
		return familyWorkflow
	}
	if isAgentConfigPath(p) {
		return familyAgent
	}
	return ""
}

// Inspect runs the applicable static checks against content. path must be the
// repository-relative path used to select the family. A non-nil error means
// coverage is incomplete; any issues already known are still returned. Errors
// are constant values and never echo untrusted paths or content.
func Inspect(filePath string, content []byte) (issues []Issue, err error) {
	family := Family(filePath)
	if family == "" {
		return nil, nil
	}
	if len(content) > maxInputBytes {
		return nil, errLimit
	}
	if !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
		return nil, errUnsupported
	}
	content = bytes.TrimPrefix(content, []byte{0xef, 0xbb, 0xbf})
	collected := &collector{}
	defer func() {
		// Parsers are fed untrusted bytes. Fail incomplete instead of
		// terminating the reviewing process if a parser panics.
		if recover() != nil {
			err = errInternal
		}
		issues = collected.sorted()
	}()
	switch family {
	case familyDependency:
		err = inspectDependency(filePath, content, collected)
	case familyWorkflow:
		err = inspectWorkflow(filePath, content, collected)
	case familyAgent:
		err = inspectAgent(filePath, content, collected)
	case familyContainer:
		err = inspectDockerfile(content, collected)
	default:
		err = errUnsupported
	}
	return collected.sorted(), err
}

type collector struct {
	list   []Issue
	capped bool
}

func (c *collector) add(rule string, line int) error {
	if c.capped {
		return errLimit
	}
	if len(c.list) >= maxIssues {
		c.capped = true
		return errLimit
	}
	if line < 1 {
		line = 1
	}
	c.list = append(c.list, Issue{Rule: rule, Line: line, Remediation: remediation(rule)})
	return nil
}

func (c *collector) sorted() []Issue {
	if len(c.list) == 0 {
		return nil
	}
	out := append([]Issue(nil), c.list...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Rule != out[j].Rule {
			return out[i].Rule < out[j].Rule
		}
		return out[i].Remediation < out[j].Remediation
	})
	return out
}

func normalizePath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = strings.TrimPrefix(p, "./")
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

func isWorkflowPath(p string) bool {
	lower := strings.ToLower(p)
	ext := path.Ext(lower)
	if ext != ".yml" && ext != ".yaml" {
		return false
	}
	segments := strings.Split(lower, "/")
	for i := 0; i+2 < len(segments); i++ {
		if segments[i] == ".github" && segments[i+1] == "workflows" {
			return true
		}
	}
	return false
}

func isActionManifestPath(p string) bool {
	lower := strings.ToLower(p)
	base := path.Base(lower)
	return base == "action.yml" || base == "action.yaml"
}

func isAgentConfigPath(p string) bool {
	segments := strings.Split(strings.ToLower(p), "/")
	base := segments[len(segments)-1]
	parent := ""
	if len(segments) > 1 {
		parent = segments[len(segments)-2]
	}
	switch base {
	case ".mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp.json":
		return true
	case "settings.json", "settings.local.json":
		return parent == ".claude"
	case "plugin.json":
		return len(segments) == 1 || strings.HasSuffix(parent, "-plugin")
	case "skill.md":
		return true
	default:
		return false
	}
}

func baseName(filePath string) string {
	return strings.ToLower(path.Base(normalizePath(filePath)))
}

func lineCount(content []byte) int {
	if len(content) == 0 {
		return 1
	}
	return bytes.Count(content, []byte{'\n'}) + 1
}
