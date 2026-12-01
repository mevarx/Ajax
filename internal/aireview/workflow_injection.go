package aireview

import (
	"bytes"
	"context"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/mevarx/ajax/internal/staged"
)

const WorkflowInjection = "workflow-injection"

func workflowInjectionPackets(ctx context.Context, r staged.Reader, snap staged.Snapshot) []Packet {
	p := Packet{
		ID:    "v1:" + snap.ID + ":workflow-script-injection",
		Role:  "workflow-script-injection",
		Focus: "Flag run steps interpolating untrusted GitHub event expressions (${{ github.event.* }}); recommend passing values via env.",
		Files: []evidence{},
	}
	for _, change := range snap.Changes {
		ext := path.Ext(change.Path)
		if path.Dir(change.Path) != ".github/workflows" || (ext != ".yml" && ext != ".yaml") || change.Status == "D" || (change.OldOID == change.NewOID && change.OldMode == change.NewMode && change.Status != "R" && change.Status != "C") {
			continue
		}
		if ctx.Err() != nil || !safePath(change.Path) || change.Status == "U" || (change.NewMode != "100644" && change.NewMode != "100755") {
			p.Omitted++
			continue
		}
		if len(p.Files) >= maxFiles {
			p.Omitted++
			continue
		}
		blob, err := r.Blob(ctx, change.NewOID)
		n := bytes.Count(blob, []byte{'\n'}) + 1
		if err != nil || len(blob) > maxSource || n > 180 || !utf8.Valid(blob) || bytes.IndexByte(blob, 0) >= 0 {
			p.Omitted++
			continue
		}
		lines := make([]string, n)
		hasEvidence := false
		for idx, raw := range strings.Split(strings.TrimSuffix(string(blob), "\n"), "\n") {
			if idx >= n {
				break
			}
			trimmed := strings.TrimSpace(raw)
			if strings.Contains(trimmed, "${{") || strings.HasPrefix(trimmed, "on:") || strings.Contains(trimmed, "pull_request_target") || strings.Contains(trimmed, "workflow_run") || strings.HasPrefix(trimmed, "run:") || strings.HasPrefix(trimmed, "- run:") {
				lines[idx] = trimmed
				hasEvidence = true
			}
		}
		if hasEvidence {
			p.Files = append(p.Files, evidence{File: len(p.Files) + 1, Path: change.Path, Lines: lines})
		}
	}
	switch {
	case p.Omitted > 0:
		p.Status = "partial"
	case len(p.Files) == 0:
		p.Status = "not_applicable"
	default:
		p.Status = "ready"
	}
	return []Packet{p}
}
