package sarif

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"
)

type decodedLog struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name           string `json:"name"`
				InformationURI string `json:"informationUri"`
				Rules          []struct {
					ID                   string                `json:"id"`
					Name                 string                `json:"name"`
					ShortDescription     struct{ Text string } `json:"shortDescription"`
					FullDescription      struct{ Text string } `json:"fullDescription"`
					Help                 struct{ Text string } `json:"help"`
					DefaultConfiguration struct {
						Level string `json:"level"`
					} `json:"defaultConfiguration"`
					Properties struct {
						Tags []string `json:"tags"`
					} `json:"properties"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Invocations []struct {
			ExecutionSuccessful bool `json:"executionSuccessful"`
			Notifications       []struct {
				Descriptor struct {
					ID string `json:"id"`
				} `json:"descriptor"`
				Message struct{ Text string } `json:"message"`
				Level   string                `json:"level"`
			} `json:"toolExecutionNotifications"`
		} `json:"invocations"`
		Results []struct {
			RuleID    string                `json:"ruleId"`
			RuleIndex int                   `json:"ruleIndex"`
			Level     string                `json:"level"`
			Message   struct{ Text string } `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI       string `json:"uri"`
						URIBaseID string `json:"uriBaseId"`
					} `json:"artifactLocation"`
					Region *struct {
						StartLine int `json:"startLine"`
						EndLine   int `json:"endLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
			Properties          struct {
				LocationUnavailable bool `json:"locationUnavailable"`
				LineUnavailable     bool `json:"lineUnavailable"`
			} `json:"properties"`
		} `json:"results"`
		Properties struct {
			Verdict      string `json:"verdict"`
			SnapshotID   string `json:"snapshotId"`
			CoverageGaps int    `json:"coverageGaps"`
		} `json:"properties"`
	} `json:"runs"`
}

func renderOK(t *testing.T, in Input) ([]byte, decodedLog) {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, in); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var doc decodedLog
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("want exactly one run, got %d", len(doc.Runs))
	}
	if len(doc.Runs[0].Invocations) != 1 {
		t.Fatalf("want exactly one invocation, got %d", len(doc.Runs[0].Invocations))
	}
	return buf.Bytes(), doc
}

func checkFingerprint(t *testing.T, fp string) {
	t.Helper()
	if len(fp) != sha256.Size*2 {
		t.Fatalf("fingerprint %q is not a full SHA-256 hex digest", fp)
	}
	for _, c := range fp {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			t.Fatalf("fingerprint %q is not lowercase hex", fp)
		}
	}
}

func TestWriteBuildsSARIFDocument(t *testing.T) {
	out, doc := renderOK(t, Input{
		Verdict:    "blocked",
		SnapshotID: "snapshot-1",
		Findings: []Finding{{
			Rule:        "secrets.github-token-format",
			Path:        `internal\app\main.go`,
			Line:        7,
			Remediation: "Remove the token.\nRotate it if real.",
		}},
	})

	if doc.Schema != schemaURI || doc.Version != sarifVersion {
		t.Fatalf("unexpected schema/version: %q %q", doc.Schema, doc.Version)
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "Ajax" || run.Tool.Driver.InformationURI == "" {
		t.Fatalf("unexpected driver: %+v", run.Tool.Driver)
	}
	if !run.Invocations[0].ExecutionSuccessful {
		t.Fatal("blocked review with full coverage must have executionSuccessful true")
	}
	if run.Properties.Verdict != "blocked" || run.Properties.SnapshotID != "snapshot-1" || run.Properties.CoverageGaps != 0 {
		t.Fatalf("run identity not preserved: %+v", run.Properties)
	}
	if len(run.Tool.Driver.Rules) != 1 || len(run.Results) != 1 {
		t.Fatalf("want one rule and one result, got %d and %d", len(run.Tool.Driver.Rules), len(run.Results))
	}
	rule := run.Tool.Driver.Rules[0]
	if rule.ID != "secrets.github-token-format" || rule.Name == "" || rule.ShortDescription.Text == "" ||
		rule.FullDescription.Text == "" || rule.Help.Text == "" || rule.DefaultConfiguration.Level != "error" {
		t.Fatalf("rule is not fully defined: %+v", rule)
	}
	result := run.Results[0]
	if result.RuleID != rule.ID || result.RuleIndex != 0 || result.Level != "error" {
		t.Fatalf("result does not reference its rule: %+v", result)
	}
	if !strings.Contains(result.Message.Text, "Remove the token. Rotate it if real.") {
		t.Fatalf("remediation missing from message: %q", result.Message.Text)
	}
	if strings.Contains(result.Message.Text, "\n") {
		t.Fatalf("message was not normalised to one line: %q", result.Message.Text)
	}
	if len(result.Locations) != 1 {
		t.Fatalf("want one location, got %d", len(result.Locations))
	}
	location := result.Locations[0].PhysicalLocation
	if location.ArtifactLocation.URI != "internal/app/main.go" {
		t.Fatalf("path was not normalised and escaped: %q", location.ArtifactLocation.URI)
	}
	if location.ArtifactLocation.URIBaseID != "%SRCROOT%" {
		t.Fatalf("missing repo-relative base: %q", location.ArtifactLocation.URIBaseID)
	}
	if location.Region == nil || location.Region.StartLine != 7 || location.Region.EndLine != 7 {
		t.Fatalf("bad region: %+v", location.Region)
	}
	fp, ok := result.PartialFingerprints[fingerprintKey]
	if !ok {
		t.Fatalf("missing fingerprint key %q: %+v", fingerprintKey, result.PartialFingerprints)
	}
	checkFingerprint(t, fp)
	if !bytes.HasSuffix(out, []byte("\n")) {
		t.Fatal("report must end with a newline")
	}
	for _, forbidden := range []string{`"snippet"`, `"artifactContent"`, `"fixes"`, `"contents"`} {
		if bytes.Contains(out, []byte(forbidden)) {
			t.Fatalf("report contains evidence field %s", forbidden)
		}
	}
}

func TestWriteEmptyReportUsesArrays(t *testing.T) {
	out, doc := renderOK(t, Input{Verdict: "pass"})
	run := doc.Runs[0]
	if len(run.Results) != 0 || len(run.Tool.Driver.Rules) != 0 {
		t.Fatalf("empty report has results/rules: %d/%d", len(run.Results), len(run.Tool.Driver.Rules))
	}
	if !bytes.Contains(out, []byte(`"results": []`)) || !bytes.Contains(out, []byte(`"rules": []`)) {
		t.Fatalf("empty collections must encode as arrays, not null:\n%s", out)
	}
	if bytes.Contains(out, []byte("null")) {
		t.Fatalf("empty report contains null:\n%s", out)
	}
	if !run.Invocations[0].ExecutionSuccessful || len(run.Invocations[0].Notifications) != 0 {
		t.Fatalf("unexpected invocation: %+v", run.Invocations[0])
	}
	if run.Properties.Verdict != "pass" || run.Properties.SnapshotID != "" || run.Properties.CoverageGaps != 0 {
		t.Fatalf("unexpected run properties: %+v", run.Properties)
	}
}

func TestWriteIsDeterministicAndFingerprintsAreStable(t *testing.T) {
	a := []Finding{
		{Rule: "b.rule", Path: "b.go", Line: 2, Remediation: "fix b"},
		{Rule: "secrets.github-token-format", Path: "a.go", Line: 3, Remediation: "rotate"},
		{Rule: "a.rule", Path: "a.go", Line: 1, Remediation: "fix a"},
	}
	reversed := []Finding{a[2], a[1], a[0]}
	first, firstDoc := renderOK(t, Input{Verdict: "blocked", SnapshotID: "one", Findings: a})
	second, _ := renderOK(t, Input{Verdict: "blocked", SnapshotID: "one", Findings: reversed})
	if !bytes.Equal(first, second) {
		t.Fatal("input ordering changed the output bytes")
	}

	results := firstDoc.Runs[0].Results
	if len(results) != 3 ||
		results[0].RuleID != "a.rule" || results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "a.go" ||
		results[1].RuleID != "secrets.github-token-format" || results[1].Locations[0].PhysicalLocation.ArtifactLocation.URI != "a.go" ||
		results[2].RuleID != "b.rule" {
		t.Fatalf("results are not in deterministic path/line order: %+v", results)
	}
	rules := firstDoc.Runs[0].Tool.Driver.Rules
	if len(rules) != 3 || rules[0].ID != "a.rule" || rules[1].ID != "b.rule" || rules[2].ID != "secrets.github-token-format" {
		t.Fatalf("rules are not ordered by ID: %+v", rules)
	}

	third, thirdDoc := renderOK(t, Input{Verdict: "blocked", SnapshotID: "two", Findings: a})
	if bytes.Equal(first, third) {
		t.Fatal("changing the snapshot should change the report identity")
	}
	for i := range results {
		if results[i].PartialFingerprints[fingerprintKey] != thirdDoc.Runs[0].Results[i].PartialFingerprints[fingerprintKey] {
			t.Fatalf("fingerprint changed across snapshots for result %d", i)
		}
	}

	_, changedDoc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{Rule: "a.rule", Path: "a.go", Line: 4, Remediation: "fix a"}}})
	baseFP := firstDoc.Runs[0].Results[0].PartialFingerprints[fingerprintKey]
	if changedDoc.Runs[0].Results[0].PartialFingerprints[fingerprintKey] == baseFP {
		t.Fatal("fingerprint did not change with the line")
	}
	_, otherDoc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{Rule: "a.rule", Path: "other.go", Line: 1}}})
	if otherDoc.Runs[0].Results[0].PartialFingerprints[fingerprintKey] == baseFP {
		t.Fatal("fingerprint did not change with the path")
	}
	_, ruleDoc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{Rule: "b.rule", Path: "a.go", Line: 1}}})
	if ruleDoc.Runs[0].Results[0].PartialFingerprints[fingerprintKey] == baseFP {
		t.Fatal("fingerprint did not change with the rule")
	}

	_, slashDoc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{Rule: "a.rule", Path: "dir/file.go", Line: 1}}})
	_, backslashDoc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{Rule: "a.rule", Path: `dir\file.go`, Line: 1}}})
	if slashDoc.Runs[0].Results[0].PartialFingerprints[fingerprintKey] !=
		backslashDoc.Runs[0].Results[0].PartialFingerprints[fingerprintKey] {
		t.Fatal("equivalent path spellings produced different fingerprints")
	}
}

func TestWritePreservesRepeatedFindings(t *testing.T) {
	finding := Finding{Rule: "secrets.github-token-format", Path: "a.go", Line: 1, Remediation: "rotate"}
	_, doc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{finding, finding}})
	run := doc.Runs[0]
	if len(run.Results) != 2 {
		t.Fatalf("repeated findings must not be silently dropped: got %d results", len(run.Results))
	}
	if len(run.Tool.Driver.Rules) != 1 {
		t.Fatalf("repeated rule must be defined once: got %d", len(run.Tool.Driver.Rules))
	}
	if run.Results[0].PartialFingerprints[fingerprintKey] != run.Results[1].PartialFingerprints[fingerprintKey] {
		t.Fatal("same anchor must produce the same fingerprint")
	}
}

func TestWriteEscapesRelativePaths(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"dir/a file#1?.go", "dir/a%20file%231%3F.go"},
		{"café/文件.go", "caf%C3%A9/%E6%96%87%E4%BB%B6.go"},
		{"100%/x.go", "100%25/x.go"},
		{`dir\sub\file.go`, "dir/sub/file.go"},
		{"./internal/x.go", "internal/x.go"},
		{"a+b@c,d;e.go", "a+b@c%2Cd%3Be.go"},
		{"a[b].go", "a%5Bb%5D.go"},
		{" leading.go", "%20leading.go"},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			_, doc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{Rule: "test.rule", Path: tc.path, Line: 1}}})
			result := doc.Runs[0].Results[0]
			if len(result.Locations) != 1 {
				t.Fatalf("safe path %q was not located", tc.path)
			}
			got := result.Locations[0].PhysicalLocation.ArtifactLocation.URI
			if got != tc.want {
				t.Fatalf("uri = %q, want %q", got, tc.want)
			}
			unescaped, err := url.PathUnescape(got)
			if err != nil {
				t.Fatalf("emitted URI is not decodable: %v", err)
			}
			if strings.Contains(unescaped, `\`) {
				t.Fatalf("emitted URI kept a backslash: %q", unescaped)
			}
		})
	}
}

func TestWriteRejectsUnsafeLocations(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"parent traversal", "../outside.go"},
		{"nested traversal", "a/../../b.go"},
		{"absolute", "/etc/passwd"},
		{"windows drive", `C:\Users\me\x.go`},
		{"drive relative", `c:relative.go`},
		{"unc", `\\server\share\x.go`},
		{"absolute uri", "https://example.invalid/x.go"},
		{"scheme-like", "http:evil.go"},
		{"colon first segment", "a:b.go"},
		{"empty", ""},
		{"dot only", "."},
		{"empty segment", "a//b.go"},
		{"dot segment", "a/./b.go"},
		{"trailing traversal", "a/.."},
		{"leading traversal", "./../x.go"},
		{"newline", "a\nb.go"},
		{"nul", "a\x00b.go"},
		{"invalid utf8", string([]byte{0xff, 0x2f, 0xfe})},
		{"overlong", strings.Repeat("a", maxPathBytes+1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, doc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{
				Rule: "test.rule", Path: tc.path, Line: 3, Remediation: "Apply the fix.",
			}}})
			result := doc.Runs[0].Results[0]
			if len(result.Locations) != 0 {
				t.Fatalf("unsafe path %q produced a location: %+v", tc.path, result.Locations)
			}
			if !result.Properties.LocationUnavailable || result.Properties.LineUnavailable {
				t.Fatalf("missing location-unavailable marker: %+v", result.Properties)
			}
			if result.PartialFingerprints != nil {
				t.Fatalf("unsafe location must not get a fingerprint: %+v", result.PartialFingerprints)
			}
			if bytes.Contains(out, []byte(`"physicalLocation"`)) {
				t.Fatal("report contains a physical location for an unsafe path")
			}
			switch tc.name {
			case "parent traversal":
				if bytes.Contains(out, []byte("outside.go")) {
					t.Fatal("traversal path leaked into the report")
				}
			case "absolute":
				if bytes.Contains(out, []byte("etc/passwd")) {
					t.Fatal("absolute path leaked into the report")
				}
			case "windows drive":
				if bytes.Contains(out, []byte("Users")) {
					t.Fatal("absolute Windows path leaked into the report")
				}
			}
		})
	}
}

func TestWriteHandlesInvalidLines(t *testing.T) {
	lines := []int{0, -5}
	over := int64(maxLine) + 1
	lines = append(lines, int(over))
	for _, line := range lines {
		_, doc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{
			Rule: "test.rule", Path: "a.go", Line: line, Remediation: "fix",
		}}})
		result := doc.Runs[0].Results[0]
		if len(result.Locations) != 1 {
			t.Fatalf("line %d: path should still be located", line)
		}
		location := result.Locations[0].PhysicalLocation
		if location.ArtifactLocation.URI != "a.go" {
			t.Fatalf("line %d: bad uri %q", line, location.ArtifactLocation.URI)
		}
		if location.Region != nil {
			t.Fatalf("line %d: emitted non-positive/out-of-range region: %+v", line, location.Region)
		}
		if !result.Properties.LineUnavailable || result.Properties.LocationUnavailable {
			t.Fatalf("line %d: missing line-unavailable marker: %+v", line, result.Properties)
		}
		if result.PartialFingerprints != nil {
			t.Fatalf("line %d: invalid line must not get a fingerprint", line)
		}
	}

	_, doc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{Rule: "test.rule", Path: "a.go", Line: 1}}})
	result := doc.Runs[0].Results[0]
	if result.Locations[0].PhysicalLocation.Region == nil ||
		result.Locations[0].PhysicalLocation.Region.StartLine != 1 ||
		result.Locations[0].PhysicalLocation.Region.EndLine != 1 {
		t.Fatalf("positive line was not represented as a one-line region: %+v", result.Locations[0].PhysicalLocation.Region)
	}
	if result.Properties.LineUnavailable {
		t.Fatal("positive line marked unavailable")
	}
}

func TestWriteSanitisesRemediationText(t *testing.T) {
	_, doc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{
		Rule:        "test.rule",
		Path:        "a.go",
		Line:        1,
		Remediation: "Remove\x00 the\x07 token\nnow\u0085ok",
	}}})
	message := doc.Runs[0].Results[0].Message.Text
	if message != "Security finding. Remove the token now ok" {
		t.Fatalf("message was not sanitised deterministically: %q", message)
	}

	_, invalid := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{{
		Rule: "test.rule", Path: "a.go", Line: 1, Remediation: string([]byte{0xff}),
	}}})
	if got := invalid.Runs[0].Results[0].Message.Text; got != "Security finding." {
		t.Fatalf("invalid remediation was not dropped safely: %q", got)
	}
}

func TestWriteDefinesEveryReferencedRule(t *testing.T) {
	_, doc := renderOK(t, Input{Verdict: "blocked", Findings: []Finding{
		{Rule: "zzz.custom", Path: "b.go", Line: 1, Remediation: "fix b"},
		{Rule: "secrets.github-token-format", Path: "a.go", Line: 2, Remediation: "rotate"},
		{Rule: "zzz.custom", Path: "a.go", Line: 3, Remediation: "fix a"},
	}})
	run := doc.Runs[0]
	if len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("want two distinct rules, got %d", len(run.Tool.Driver.Rules))
	}
	if run.Tool.Driver.Rules[0].ID != "secrets.github-token-format" || run.Tool.Driver.Rules[1].ID != "zzz.custom" {
		t.Fatalf("rules not sorted by ID: %+v", run.Tool.Driver.Rules)
	}
	for i, result := range run.Results {
		if result.RuleIndex < 0 || result.RuleIndex >= len(run.Tool.Driver.Rules) {
			t.Fatalf("result %d has invalid ruleIndex %d", i, result.RuleIndex)
		}
		if run.Tool.Driver.Rules[result.RuleIndex].ID != result.RuleID {
			t.Fatalf("result %d index points at the wrong rule", i)
		}
	}
	custom := run.Tool.Driver.Rules[1]
	if custom.ShortDescription.Text == "" || custom.FullDescription.Text == "" || custom.Help.Text == "" ||
		custom.DefaultConfiguration.Level != "error" || len(custom.Properties.Tags) == 0 {
		t.Fatalf("unknown rule was not given a usable definition: %+v", custom)
	}
	if custom.Name != "" {
		t.Fatalf("unknown rule should not invent a display name: %q", custom.Name)
	}
	if run.Tool.Driver.Rules[0].Name == "" {
		t.Fatal("known rule should have a display name")
	}
}

func TestWriteReportsCoverageGapsAsNotification(t *testing.T) {
	_, doc := renderOK(t, Input{
		Verdict:      "incomplete",
		SnapshotID:   "snap",
		CoverageGaps: 3,
		Findings: []Finding{{
			Rule: "secrets.github-token-format", Path: "blocked.env", Line: 1, Remediation: "Rotate.",
		}},
	})
	run := doc.Runs[0]
	invocation := run.Invocations[0]
	if invocation.ExecutionSuccessful {
		t.Fatal("incomplete review must have executionSuccessful false")
	}
	if len(invocation.Notifications) != 1 {
		t.Fatalf("want one coverage notification, got %d", len(invocation.Notifications))
	}
	notification := invocation.Notifications[0]
	if notification.Descriptor.ID != "ajax/coverage-gap" || notification.Level != "error" {
		t.Fatalf("unexpected notification: %+v", notification)
	}
	if !strings.Contains(notification.Message.Text, "3 required coverage gaps") {
		t.Fatalf("notification does not carry the gap count: %q", notification.Message.Text)
	}
	if len(run.Results) != 1 || run.Results[0].RuleID != "secrets.github-token-format" {
		t.Fatalf("known blocker was not preserved as a normal result: %+v", run.Results)
	}
	for _, result := range run.Results {
		if strings.Contains(result.RuleID, "coverage") {
			t.Fatalf("coverage gap was fabricated as a finding: %+v", result)
		}
	}
	if run.Properties.CoverageGaps != 3 || run.Properties.Verdict != "incomplete" {
		t.Fatalf("run properties lost coverage identity: %+v", run.Properties)
	}

	_, single := renderOK(t, Input{Verdict: "incomplete", CoverageGaps: 1})
	if got := single.Runs[0].Invocations[0].Notifications[0].Message.Text; !strings.Contains(got, "1 required coverage gap;") {
		t.Fatalf("singular coverage message is wrong: %q", got)
	}

	for _, tc := range []struct {
		verdict string
		gaps    int
		want    bool
	}{
		{"pass", 0, true},
		{"blocked", 0, true},
		{"incomplete", 0, false},
		{"pass", 2, false},
		{"blocked", 2, false},
	} {
		_, got := renderOK(t, Input{Verdict: tc.verdict, CoverageGaps: tc.gaps})
		if success := got.Runs[0].Invocations[0].ExecutionSuccessful; success != tc.want {
			t.Fatalf("verdict %q with %d gaps: executionSuccessful = %v, want %v", tc.verdict, tc.gaps, success, tc.want)
		}
		notifications := got.Runs[0].Invocations[0].Notifications
		if tc.gaps == 0 && len(notifications) != 0 {
			t.Fatalf("verdict %q with no gaps must not notify", tc.verdict)
		}
		if tc.gaps > 0 && len(notifications) != 1 {
			t.Fatalf("verdict %q with %d gaps must notify once", tc.verdict, tc.gaps)
		}
	}
}

func TestWriteRejectsInvalidInputWithoutOutput(t *testing.T) {
	many := make([]Finding, maxFindings+1)
	for i := range many {
		many[i] = Finding{Rule: "test.rule", Path: "a.go", Line: 1}
	}
	tests := []struct {
		name string
		in   Input
	}{
		{"empty verdict", Input{}},
		{"unknown verdict", Input{Verdict: "clean"}},
		{"negative coverage", Input{Verdict: "pass", CoverageGaps: -1}},
		{"empty rule", Input{Verdict: "blocked", Findings: []Finding{{Rule: "", Path: "a.go", Line: 1}}}},
		{"blank rule", Input{Verdict: "blocked", Findings: []Finding{{Rule: "   ", Path: "a.go", Line: 1}}}},
		{"control rule", Input{Verdict: "blocked", Findings: []Finding{{Rule: "bad\nrule", Path: "a.go", Line: 1}}}},
		{"overlong rule", Input{Verdict: "blocked", Findings: []Finding{{Rule: strings.Repeat("r", maxRuleIDBytes+1), Path: "a.go", Line: 1}}}},
		{"invalid utf8 rule", Input{Verdict: "blocked", Findings: []Finding{{Rule: string([]byte{0xff}), Path: "a.go", Line: 1}}}},
		{"overlong snapshot", Input{Verdict: "pass", SnapshotID: strings.Repeat("s", maxSnapshotBytes+1)}},
		{"control snapshot", Input{Verdict: "pass", SnapshotID: "snap\nshot"}},
		{"invalid utf8 snapshot", Input{Verdict: "pass", SnapshotID: string([]byte{0xff})}},
		{"too many findings", Input{Verdict: "blocked", Findings: many}},
		{"overlong remediation", Input{Verdict: "blocked", Findings: []Finding{{
			Rule: "test.rule", Path: "a.go", Line: 1, Remediation: strings.Repeat("a", maxRemediationBytes+1),
		}}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := Write(&buf, tc.in)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("error = %v, want ErrInvalidInput", err)
			}
			if buf.Len() != 0 {
				t.Fatalf("invalid input produced %d bytes of output", buf.Len())
			}
		})
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

type recordingWriter struct {
	calls int
	data  []byte
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	w.calls++
	w.data = append(w.data, p...)
	return len(p), nil
}

func TestWriteFailureBehavior(t *testing.T) {
	boom := errors.New("boom")
	if err := Write(failingWriter{boom}, Input{Verdict: "pass"}); !errors.Is(err, boom) {
		t.Fatalf("writer error was not preserved: %v", err)
	}
	if err := Write(shortWriter{}, Input{Verdict: "pass"}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write error = %v, want io.ErrShortWrite", err)
	}
	var nilWriter io.Writer
	if err := Write(nilWriter, Input{Verdict: "pass"}); err == nil {
		t.Fatal("nil writer must be rejected")
	}

	var recorder recordingWriter
	in := Input{Verdict: "blocked", Findings: []Finding{{Rule: "test.rule", Path: "a.go", Line: 1}}}
	if err := Write(&recorder, in); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if recorder.calls != 1 {
		t.Fatalf("want one complete write, got %d calls", recorder.calls)
	}
	direct, _ := renderOK(t, in)
	if !bytes.Equal(recorder.data, direct) {
		t.Fatal("recording writer did not receive the deterministic document")
	}
}

func TestWriteDocumentShapeIsClosed(t *testing.T) {
	out, _ := renderOK(t, Input{
		Verdict:      "incomplete",
		SnapshotID:   "snap",
		CoverageGaps: 1,
		Findings: []Finding{
			{Rule: "secrets.github-token-format", Path: "a.go", Line: 1, Remediation: "rotate"},
			{Rule: "test.rule", Path: "../escape.go", Line: 2, Remediation: "fix"},
		},
	})
	top := object(t, out)
	checkKeys(t, top, "$schema", "runs", "version")
	runs := objectArray(t, top["runs"])
	if len(runs) != 1 {
		t.Fatalf("want one run, got %d", len(runs))
	}
	run := runs[0]
	checkKeys(t, run, "invocations", "properties", "results", "tool")

	driver := object(t, object(t, run["tool"])["driver"])
	checkKeys(t, driver, "informationUri", "name", "rules")
	rules := objectArray(t, driver["rules"])
	if len(rules) != 2 {
		t.Fatalf("want two rules, got %d", len(rules))
	}
	rule := rules[0]
	checkKeys(t, rule, "defaultConfiguration", "fullDescription", "help", "id", "name", "properties", "shortDescription")

	invocations := objectArray(t, run["invocations"])
	if len(invocations) != 1 {
		t.Fatalf("want one invocation, got %d", len(invocations))
	}
	invocation := invocations[0]
	checkKeys(t, invocation, "executionSuccessful", "toolExecutionNotifications")
	notifications := objectArray(t, invocation["toolExecutionNotifications"])
	if len(notifications) != 1 {
		t.Fatalf("want one notification, got %d", len(notifications))
	}
	checkKeys(t, notifications[0], "descriptor", "level", "message")

	allowedResult := []string{"ruleId", "ruleIndex", "level", "message", "locations", "partialFingerprints", "properties"}
	for _, result := range objectArray(t, run["results"]) {
		checkKeysSubset(t, result, allowedResult...)
	}
}

func object(t *testing.T, raw []byte) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode object: %v\n%s", err, raw)
	}
	return m
}

func objectArray(t *testing.T, raw json.RawMessage) []map[string]json.RawMessage {
	t.Helper()
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("decode object array: %v\n%s", err, raw)
	}
	result := make([]map[string]json.RawMessage, 0, len(items))
	for _, item := range items {
		result = append(result, object(t, item))
	}
	return result
}

func checkKeys(t *testing.T, m map[string]json.RawMessage, want ...string) {
	t.Helper()
	if len(m) != len(want) {
		t.Fatalf("keys = %v, want %v", sortedKeys(m), want)
	}
	checkKeysSubset(t, m, want...)
}

func checkKeysSubset(t *testing.T, m map[string]json.RawMessage, allowed ...string) {
	t.Helper()
	set := make(map[string]bool, len(allowed))
	for _, key := range allowed {
		set[key] = true
	}
	for key := range m {
		if !set[key] {
			t.Fatalf("unexpected key %q; allowed %v", key, allowed)
		}
	}
}

func sortedKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func FuzzWrite(f *testing.F) {
	f.Add("internal/x.go", "test.rule", "fix it", "snap", int64(3), int64(0), int64(1))
	f.Add("../escape.go", "test.rule", "fix", "snap", int64(0), int64(1), int64(2))
	f.Add("a.go", "", "", "", int64(-1), int64(-1), int64(0))
	f.Fuzz(func(t *testing.T, path, rule, remediation, snapshot string, line, gaps, verdict int64) {
		verdicts := []string{"pass", "blocked", "incomplete", ""}
		in := Input{
			Verdict:      verdicts[uint64(verdict)%uint64(len(verdicts))],
			SnapshotID:   snapshot,
			CoverageGaps: int(gaps),
			Findings:     []Finding{{Rule: rule, Path: path, Line: int(line), Remediation: remediation}},
		}
		var buffer bytes.Buffer
		err := Write(&buffer, in)
		if err != nil {
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("unexpected error kind: %v", err)
			}
			if buffer.Len() != 0 {
				t.Fatalf("error produced %d bytes", buffer.Len())
			}
			return
		}
		var decoded any
		if err := json.Unmarshal(buffer.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
	})
}
