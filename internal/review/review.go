// Package review evaluates the built-in offline staged policy.
package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mevarx/ajax/internal/checks"
	"github.com/mevarx/ajax/internal/policy"
	"github.com/mevarx/ajax/internal/staged"
)

const check = "ajax.static-v1"
const secretRule = "secrets.github-token-format"
const maxFindings = 512

type Report struct {
	SchemaVersion int        `json:"schema_version"`
	Verdict       string     `json:"verdict"`
	Scope         string     `json:"scope"`
	SnapshotID    string     `json:"snapshot_id,omitempty"`
	PolicyDigest  string     `json:"policy_digest,omitempty"`
	BaseCommit    string     `json:"base_commit,omitempty"`
	HeadCommit    string     `json:"head_commit,omitempty"`
	MessageDigest string     `json:"message_digest,omitempty"`
	Check         string     `json:"check"`
	Findings      []Finding  `json:"findings"`
	Coverage      []Coverage `json:"coverage"`
	Error         string     `json:"error,omitempty"`
}

type Finding struct {
	Rule        string `json:"rule"`
	Path        string `json:"path"`
	Line        int    `json:"line"`
	Remediation string `json:"remediation"`
	Disposition string `json:"disposition"`
	Origin      string `json:"origin,omitempty"`
}

type Coverage struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

func (r Report) ExitCode() int {
	switch r.Verdict {
	case "pass":
		return 0
	case "blocked":
		return 1
	default:
		return 2
	}
}

func (r Report) WriteText(w io.Writer) error {
	var out strings.Builder
	fmt.Fprintf(&out, "Ajax %s gate: %s (%s)\n", r.Scope, r.Verdict, r.Check)
	if r.SnapshotID != "" {
		fmt.Fprintf(&out, "Snapshot: %s\n", r.SnapshotID)
	}
	if r.Error != "" {
		fmt.Fprintf(&out, "Review incomplete: %s\n", r.Error)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&out, "%q:%d: %s (%s). %s\n", f.Path, f.Line, f.Rule, f.Disposition, f.Remediation)
	}
	for _, c := range r.Coverage {
		if c.Reason != "" {
			fmt.Fprintf(&out, "%q: %s (%s)\n", c.Path, c.Status, c.Reason)
		}
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// Staged checks the current index against its baseline tree using default policy.
func Staged(ctx context.Context, dir string) Report {
	return Evaluate(ctx, dir, "", "", policy.Default())
}

// Range checks the supplied local commits, not moving refs or index content.
func Range(ctx context.Context, dir, base, head string) Report {
	return Evaluate(ctx, dir, base, head, policy.Default())
}

func Failure(scope, message string) Report {
	return Report{SchemaVersion: 1, Verdict: "incomplete", Scope: scope, Check: check, Findings: []Finding{}, Coverage: []Coverage{}, Error: message}
}

// Evaluate applies only the explicit caller-supplied policy, never candidate files.
func Evaluate(ctx context.Context, dir, base, head string, policy policy.Policy, feeds ...*checks.AdvisoryFeed) Report {
	var feed *checks.AdvisoryFeed
	if len(feeds) > 0 {
		feed = feeds[0]
	}
	scope := "staged"
	if base != "" || head != "" {
		scope = "range"
	}
	report := Failure(scope, "")
	report.PolicyDigest = policy.Digest
	if feed != nil {
		h := sha256.Sum256([]byte(policy.Digest + ":" + feed.Digest))
		report.PolicyDigest = hex.EncodeToString(h[:])
	}
	now := time.Now().UTC()

	reader, err := staged.Open(dir)
	if err != nil {
		report.Error = err.Error()
		return report
	}
	capture := reader.Capture
	if report.Scope == "range" {
		capture = func(ctx context.Context) (staged.Snapshot, error) { return reader.CaptureRange(ctx, base, head) }
	}
	snap, err := capture(ctx)
	if err != nil {
		report.Error = err.Error()
		return report
	}
	report.SnapshotID = snap.ID
	if report.Scope == "range" {
		report.BaseCommit, report.HeadCommit = base, head
		report.MessageDigest = snap.MessageDigest
	}
	incomplete := false
	type checked struct {
		report  Report
		covered bool
	}
	seen := inBatches(ctx, snap.Changes, func(ctx context.Context, c staged.Change) checked {
		var part Report
		covered := reviewChange(ctx, reader, c, &part, feed, now)
		for i := range part.Findings {
			f := &part.Findings[i]
			f.Disposition = "blocking"
			if policy.Allows(f.Rule, c.Path, now) {
				f.Disposition = "excepted"
			}
		}
		return checked{report: part, covered: covered}
	}, func(part checked) {
		findings := part.report.Findings
		if left := maxFindings - len(report.Findings); len(findings) > left {
			findings = findings[:left]
			part.covered = false
			for i := range part.report.Coverage {
				if part.report.Coverage[i].Status == "complete" {
					part.report.Coverage[i].Status = "failed"
					part.report.Coverage[i].Reason = "finding limit reached"
				}
			}
		}
		report.Findings = append(report.Findings, findings...)
		report.Coverage = append(report.Coverage, part.report.Coverage...)
		incomplete = incomplete || !part.covered
	})
	for _, c := range snap.Changes[seen:] {
		report.Coverage = append(report.Coverage, Coverage{Path: reportPath(c.Path), Status: "cancelled", Reason: "not reached before review ended"})
	}

	if report.Scope == "staged" {
		if last, err := capture(ctx); err != nil || last.ID != snap.ID {
			report.Error = "staged snapshot could not be rechecked or changed during review; run again"
			return report
		}
	}
	if report.Scope == "range" {
		path := "(commit message)"
		for _, message := range snap.Messages {
			for _, match := range secretMatches(message) {
				if len(report.Findings) >= maxFindings {
					report.Error = "finding limit reached"
					return report
				}
				disposition := "blocking"
				if policy.Allows("secrets.commit-message", path, now) {
					disposition = "excepted"
				}
				report.Findings = append(report.Findings, Finding{Rule: "secrets.commit-message", Path: path, Line: match.line, Disposition: disposition, Origin: "introduced", Remediation: "Remove the credential from the commit message. If real, revoke it and rotate access."})
			}
		}
	}

	if ctx.Err() != nil {
		report.Error = "review timed out or was cancelled"
		return report
	}
	if !incomplete {
		report.Verdict = "pass"
		for _, finding := range report.Findings {
			if finding.Disposition == "blocking" {
				report.Verdict = "blocked"
				break
			}
		}
	}
	return report
}

func reviewChange(ctx context.Context, r staged.Reader, c staged.Change, out *Report, feed *checks.AdvisoryFeed, now time.Time) bool {
	path := reportPath(c.Path)
	add := func(status, reason string) {
		out.Coverage = append(out.Coverage, Coverage{Path: path, Status: status, Reason: reason})
	}
	pathMatches := secretMatches([]byte(c.Path))
	for _, match := range pathMatches {
		out.Findings = append(out.Findings, Finding{Rule: match.identity.rule, Path: path, Line: 0, Origin: "introduced", Remediation: "Remove the credential-shaped value from the file name. If real, revoke it and rotate any affected credentials."})
	}
	if c.Status == "U" {
		add("unsupported", "unmerged index entry")
		return false
	}
	if c.Status == "D" {
		add("not_applicable", "")
		return true
	}
	if c.NewMode != "100644" && c.NewMode != "100755" {
		add("unsupported", "staged entry is not a regular file")
		return false
	}
	if c.OldOID == c.NewOID {
		add("not_applicable", "")
		return true
	}
	content, err := r.Blob(ctx, c.NewOID)
	if err != nil {
		add("failed", blobReason(err, false))
		return false
	}
	if !text(content) {
		add("unsupported", "staged blob is not UTF-8 text")
		return false
	}
	// Run config checks on the staged/target blob, not the checkout. Config policy
	// applies to the entire changed file, including inherited settings.
	hygieneOK := true
	if family := checks.Family(c.Path); family != "" {
		issues, inspectErr := checks.Inspect(c.Path, content)
		if errors.Is(inspectErr, checks.ErrAdvisoryCoverage) && feed != nil {
			advisory, err := feed.MatchManifest(c.Path, content, now)
			issues = append(issues, advisory...)
			inspectErr = err
		}
		var changed map[int]bool
		if len(issues) > 0 && c.Status != "A" {
			changed, _ = r.ChangedLines(ctx, c)
		}
		for _, i := range issues {
			origin := ""
			if c.Status == "A" || (changed != nil && changed[i.Line]) {
				origin = "introduced"
			} else if changed != nil {
				origin = "inherited"
			}
			out.Findings = append(out.Findings, Finding{Rule: i.Rule, Path: path, Line: i.Line, Origin: origin, Remediation: i.Remediation})
		}
		if inspectErr != nil {
			hygieneOK = false
			add("unsupported", family+": "+inspectErr.Error())
		}
	}
	// Skip reading the baseline when the candidate contains no supported credential.
	matches := secretMatches(content)
	if len(matches) == 0 {
		if hygieneOK {
			add("complete", "")
		}
		return hygieneOK
	}
	inherited := map[secretIdentity]int{}
	if c.OldMode == "100644" || c.OldMode == "100755" {
		before, err := r.Blob(ctx, c.OldOID)
		if err != nil {
			add("failed", blobReason(err, true))
			return false
		}
		if !text(before) {
			add("unsupported", "baseline blob is not UTF-8 text")
			return false
		}
		for _, m := range secretMatches(before) {
			inherited[m.identity]++
		}
	}
	for _, m := range matches {
		if inherited[m.identity] > 0 {
			inherited[m.identity]--
			continue
		}
		if len(out.Findings) >= maxFindings {
			add("failed", "finding limit reached")
			return false
		}
		out.Findings = append(out.Findings, Finding{Rule: m.identity.rule, Path: path, Line: m.line, Origin: "introduced", Remediation: m.remediation})
	}

	if hygieneOK {
		add("complete", "")
	}
	return hygieneOK
}

func reportPath(path string) string { return redactTokens(path) }

func text(b []byte) bool { return utf8.Valid(b) && bytes.IndexByte(b, 0) < 0 }

func blobReason(err error, baseline bool) string {
	side := "staged"
	if baseline {
		side = "baseline"
	}
	if errors.Is(err, staged.ErrLimit) {
		return side + " blob exceeds 1 MiB review limit"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return side + " blob review timed out or was cancelled"
	}
	return "cannot read " + side + " Git blob"
}
