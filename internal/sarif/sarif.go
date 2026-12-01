// Package sarif exports Ajax review findings as SARIF 2.1.0.
//
// The exporter is offline and self-contained: it performs no network access,
// executes no target code, and reads no repository content. Callers must pass
// findings whose paths and messages are already redacted. Write echoes only
// the rule identifier, a guarded relative path, a line number, and the
// caller-provided remediation; it never adds file contents, snippets, fixes,
// or exploit data.
//
// Output is deterministic. Findings are ordered by path, line, rule, then
// remediation, and rules are ordered by identifier. Fingerprints hash the
// rule, the normalised relative URI, and the line, so the same finding keeps
// its identity across snapshots. A fingerprint is emitted only when both the
// path and line are trustworthy.
//
// A finding whose path is absolute, drive-qualified, UNC-style, scheme-like,
// or contains a traversal, empty, dot, or control segment is still exported,
// but without a physical location. Incomplete reviews set executionSuccessful
// to false, and coverage gaps are reported as an invocation notification
// rather than fabricated code findings.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Finding is one redacted review finding. Path is repository-relative.
type Finding struct {
	Rule, Path, Remediation string
	Line                    int
}

// Input is the canonical review evidence needed for a SARIF run.
type Input struct {
	Verdict      string
	SnapshotID   string
	Findings     []Finding
	CoverageGaps int
}

const (
	schemaURI    = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"

	fingerprintKey = "ajaxFinding/v1"

	// maxFindings matches the canonical staged report cap (512).
	maxFindings         = 512
	maxRuleIDBytes      = 128
	maxPathBytes        = 4096
	maxRemediationBytes = 2048
	maxSnapshotBytes    = 256
	maxLine             = 1<<31 - 1
	maxOutputBytes      = 16 << 20

	verdictPass       = "pass"
	verdictBlocked    = "blocked"
	verdictIncomplete = "incomplete"
)

// ErrInvalidInput identifies an input that cannot be represented faithfully
// and safely in SARIF. Write returns it before writing any output.
var ErrInvalidInput = errors.New("sarif: invalid input")

type ruleInfo struct {
	name, short, full, help string
	level                   string
	tags                    []string
}

var knownRules = map[string]ruleInfo{
	"secrets.private-key-block": {
		name: "PrivateKeyBlock", short: "PEM private key block", full: "A staged or committed text file introduces a PEM-encoded private key block. The report contains a location, not the key.", help: "Remove the key and replace it if it was real. Revoke any trust or access tied to the old key.", level: "error", tags: []string{"security", "secrets"},
	},
	"secrets.commit-message": {name: "CommitMessageSecret", short: "Credential in commit message", full: "A committed range contains credential-shaped text in its commit message. The report contains a location, not the credential.", help: "Remove the credential from the commit message. If real, revoke it and rotate access.", level: "error", tags: []string{"security", "secrets"}},
	"secrets.github-token-format": {
		name:  "GitHubTokenFormat",
		short: "GitHub token format",
		full: "A reviewed file contains a string matching a GitHub token format. " +
			"Ajax reports the credential type and relative location only; the value is never included. " +
			"Format matching is not live verification.",
		help:  "Remove the credential from the staged change. If the credential is real, revoke it and rotate any affected credentials.",
		level: "error",
		tags:  []string{"security", "secrets"},
	},
	"secrets.aws-access-key": {
		name:  "AWSAccessKeyID",
		short: "AWS access key ID format",
		full:  "A reviewed file contains a string matching an AWS access key ID format. Ajax reports only the rule and relative location.",
		help:  "Remove the AWS access key ID from the staged change. If real, deactivate and rotate the IAM credentials.",
		level: "error",
		tags:  []string{"security", "secrets"},
	},
	"secrets.provider-token-format": {
		name:  "ProviderTokenFormat",
		short: "Provider API token format",
		full:  "A reviewed file contains a string matching a third-party provider API token format. Ajax reports only the rule and relative location.",
		help:  "Remove the provider API token from the staged change. If real, revoke it and rotate any affected credentials.",
		level: "error",
		tags:  []string{"security", "secrets"},
	},
	"workflow_policy.script-injection": {
		name:  "WorkflowScriptInjection",
		short: "GitHub Actions script injection",
		full:  "A workflow run step interpolates an untrusted GitHub event expression directly into a shell script.",
		help:  "Pass untrusted event values through an environment variable instead of inline ${{ ... }} interpolation.",
		level: "error",
		tags:  []string{"security", "workflows"},
	},
	"container_policy.unpinned-base-image": {
		name:  "ContainerUnpinnedBaseImage",
		short: "Unpinned container base image",
		full:  "A Dockerfile FROM instruction references a base image without an immutable sha256 digest.",
		help:  "Pin the base image by sha256 digest.",
		level: "error",
		tags:  []string{"security", "containers"},
	},
	"container_policy.remote-download-exec": {
		name:  "ContainerRemoteDownloadExec",
		short: "Remote download piped to shell",
		full:  "A Dockerfile RUN instruction downloads remote content and pipes it directly to a shell interpreter.",
		help:  "Download verified artifacts with checksum validation instead of piping remote content directly to a shell.",
		level: "error",
		tags:  []string{"security", "containers"},
	},
}

func ruleFor(id string) ruleInfo {
	if info, ok := knownRules[id]; ok {
		return info
	}
	return ruleInfo{
		short: "Security finding",
		full:  "A security finding reported by the Ajax rule " + id + ".",
		help:  "Review the finding and apply the remediation in the result message.",
		level: "error",
		tags:  []string{"security"},
	}
}

// Write renders in as a single SARIF 2.1.0 run. Nothing is written when the
// input is invalid or the rendered report would exceed the output bound.
func Write(w io.Writer, in Input) error {
	if w == nil {
		return errors.New("sarif: nil writer")
	}
	payload, err := render(in)
	if err != nil {
		return err
	}
	n, err := w.Write(payload)
	if err != nil {
		return fmt.Errorf("sarif: write report: %w", err)
	}
	if n != len(payload) {
		return fmt.Errorf("sarif: write report: %w", io.ErrShortWrite)
	}
	return nil
}

// The following types mirror only the SARIF 2.1.0 surface Ajax emits. Keeping
// the shape closed avoids leaking unexpected evidence fields into the report.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  runProperties     `json:"properties"`
}

type runProperties struct {
	Verdict      string `json:"verdict"`
	SnapshotID   string `json:"snapshotId,omitempty"`
	CoverageGaps int    `json:"coverageGaps"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name,omitempty"`
	ShortDescription     sarifText          `json:"shortDescription"`
	FullDescription      sarifText          `json:"fullDescription"`
	Help                 sarifText          `json:"help"`
	DefaultConfiguration sarifConfiguration `json:"defaultConfiguration"`
	Properties           ruleProperties     `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type ruleProperties struct {
	Tags []string `json:"tags"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Descriptor sarifDescriptor `json:"descriptor"`
	Message    sarifText       `json:"message"`
	Level      string          `json:"level"`
}

type sarifDescriptor struct {
	ID string `json:"id"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          *resultProperties `json:"properties,omitempty"`
}

type resultProperties struct {
	LocationUnavailable bool `json:"locationUnavailable,omitempty"`
	LineUnavailable     bool `json:"lineUnavailable,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine"`
}

type preparedFinding struct {
	rule        string
	path        string
	line        int
	remediation string
	uri         string
	hasLocation bool
	lineOK      bool
	info        ruleInfo
}

func prepare(in Input) ([]preparedFinding, []sarifRule, map[string]int, error) {
	if in.Verdict != verdictPass && in.Verdict != verdictBlocked && in.Verdict != verdictIncomplete {
		return nil, nil, nil, fmt.Errorf("%w: verdict %q is not pass, blocked, or incomplete", ErrInvalidInput, in.Verdict)
	}
	if in.CoverageGaps < 0 {
		return nil, nil, nil, fmt.Errorf("%w: coverage gap count %d is negative", ErrInvalidInput, in.CoverageGaps)
	}
	if err := checkString("snapshot ID", in.SnapshotID, maxSnapshotBytes); err != nil {
		return nil, nil, nil, err
	}
	if len(in.Findings) > maxFindings {
		return nil, nil, nil, fmt.Errorf("%w: %d findings exceed the %d result limit", ErrInvalidInput, len(in.Findings), maxFindings)
	}

	findings := make([]preparedFinding, 0, len(in.Findings))
	ruleIDs := make(map[string]struct{}, len(in.Findings))
	for i, f := range in.Findings {
		rule := strings.TrimSpace(f.Rule)
		if rule == "" {
			return nil, nil, nil, fmt.Errorf("%w: finding %d has an empty rule ID", ErrInvalidInput, i)
		}
		if err := checkString("rule ID", rule, maxRuleIDBytes); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: finding %d: %v", ErrInvalidInput, i, err)
		}
		remediation := normalizeProse(f.Remediation)
		if len(remediation) > maxRemediationBytes {
			return nil, nil, nil, fmt.Errorf("%w: finding %d remediation exceeds %d bytes", ErrInvalidInput, i, maxRemediationBytes)
		}
		uri, hasLocation := relativeURI(f.Path)
		lineOK := f.Line >= 1 && f.Line <= maxLine
		findings = append(findings, preparedFinding{
			rule:        rule,
			path:        f.Path,
			line:        f.Line,
			remediation: remediation,
			uri:         uri,
			hasLocation: hasLocation,
			lineOK:      lineOK,
			info:        ruleFor(rule),
		})
		ruleIDs[rule] = struct{}{}
	}

	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.path != b.path {
			return a.path < b.path
		}
		if a.line != b.line {
			return a.line < b.line
		}
		if a.rule != b.rule {
			return a.rule < b.rule
		}
		return a.remediation < b.remediation
	})

	ids := make([]string, 0, len(ruleIDs))
	for id := range ruleIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]sarifRule, 0, len(ids))
	index := make(map[string]int, len(ids))
	for _, id := range ids {
		info := ruleFor(id)
		index[id] = len(rules)
		rules = append(rules, sarifRule{
			ID:                   id,
			Name:                 info.name,
			ShortDescription:     sarifText{Text: info.short},
			FullDescription:      sarifText{Text: info.full},
			Help:                 sarifText{Text: info.help},
			DefaultConfiguration: sarifConfiguration{Level: info.level},
			Properties:           ruleProperties{Tags: append([]string(nil), info.tags...)},
		})
	}
	return findings, rules, index, nil
}

func render(in Input) ([]byte, error) {
	findings, rules, index, err := prepare(in)
	if err != nil {
		return nil, err
	}

	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		result := sarifResult{
			RuleID:    f.rule,
			RuleIndex: index[f.rule],
			Level:     f.info.level,
			Message:   sarifText{Text: resultMessage(f)},
		}
		var props resultProperties
		if f.hasLocation {
			location := sarifLocation{PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: f.uri, URIBaseID: "%SRCROOT%"},
			}}
			if f.lineOK {
				location.PhysicalLocation.Region = &sarifRegion{StartLine: f.line, EndLine: f.line}
				result.PartialFingerprints = map[string]string{
					fingerprintKey: findingFingerprint(f.rule, f.uri, f.line),
				}
			} else {
				props.LineUnavailable = true
			}
			result.Locations = []sarifLocation{location}
		} else {
			props.LocationUnavailable = true
		}
		if props != (resultProperties{}) {
			result.Properties = &props
		}
		results = append(results, result)
	}

	invocation := sarifInvocation{
		// Coverage gaps make the execution incomplete even if a caller marked
		// the verdict blocked or passing; a partial run must not look complete.
		ExecutionSuccessful: in.Verdict != verdictIncomplete && in.CoverageGaps == 0,
	}
	if in.CoverageGaps > 0 {
		invocation.ToolExecutionNotifications = []sarifNotification{{
			Descriptor: sarifDescriptor{ID: "ajax/coverage-gap"},
			Message:    sarifText{Text: coverageMessage(in.CoverageGaps)},
			Level:      "error",
		}}
	}

	doc := sarifLog{
		Schema:  schemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "Ajax",
				InformationURI: "https://github.com/mevarx/ajax",
				Rules:          rules,
			}},
			Invocations: []sarifInvocation{invocation},
			Results:     results,
			Properties: runProperties{
				Verdict:      in.Verdict,
				SnapshotID:   in.SnapshotID,
				CoverageGaps: in.CoverageGaps,
			},
		}},
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("sarif: encode report: %w", err)
	}
	out = append(out, '\n')
	if len(out) > maxOutputBytes {
		return nil, fmt.Errorf("%w: report exceeds %d bytes", ErrInvalidInput, maxOutputBytes)
	}
	return out, nil
}

func resultMessage(f preparedFinding) string {
	if f.remediation == "" {
		return f.info.short + "."
	}
	return f.info.short + ". " + f.remediation
}

func coverageMessage(gaps int) string {
	unit := "gaps"
	if gaps == 1 {
		unit = "gap"
	}
	return fmt.Sprintf("%d required coverage %s; the review is incomplete and must not be treated as a pass. Coverage gaps are reported here, not as code findings.", gaps, unit)
}

// findingFingerprint hashes the stable semantic anchor: rule, relative URI,
// and line. Snapshot identity is deliberately excluded so an unchanged
// finding keeps its identity across snapshots.
func findingFingerprint(rule, uri string, line int) string {
	h := sha256.New()
	io.WriteString(h, "ajax-sarif-fingerprint-v1\x00")
	io.WriteString(h, rule)
	h.Write([]byte{0})
	io.WriteString(h, uri)
	h.Write([]byte{0})
	io.WriteString(h, strconv.Itoa(line))
	return hex.EncodeToString(h.Sum(nil))
}

// relativeURI converts a repository-relative path into a URI path while
// rejecting anything that could be interpreted as an absolute, drive, UNC, or
// traversal location. Backslashes are normalised to separators and one or
// more leading "./" components are removed before validation. Path identity is
// otherwise preserved; each segment is escaped independently.
func relativeURI(p string) (string, bool) {
	if p == "" || len(p) > maxPathBytes || !utf8.ValidString(p) {
		return "", false
	}
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	if p == "" || strings.HasPrefix(p, "/") {
		return "", false
	}
	if len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':' {
		return "", false
	}
	segments := strings.Split(p, "/")
	// A colon in the first path segment would make the URI a scheme-qualified
	// absolute reference (for example "http:evil.go"), not a relative path.
	if strings.IndexByte(segments[0], ':') >= 0 {
		return "", false
	}
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", false
		}
		for _, r := range segment {
			if r < 0x20 || r == 0x7f {
				return "", false
			}
		}
	}
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return strings.Join(segments, "/"), true
}

func isASCIIAlpha(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func checkString(label, s string, limit int) error {
	if len(s) > limit {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidInput, label, limit)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalidInput, label)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains control characters", ErrInvalidInput, label)
		}
	}
	return nil
}

// normalizeProse makes caller-provided remediation safe for a single-line
// SARIF message: invalid UTF-8 and control characters are replaced or dropped,
// whitespace runs collapse to one space, and surrounding space is trimmed.
func normalizeProse(s string) string {
	s = strings.ToValidUTF8(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !space && b.Len() > 0 {
				b.WriteByte(' ')
				space = true
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
		space = false
	}
	return strings.TrimSpace(b.String())
}
