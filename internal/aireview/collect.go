package aireview

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
)

const replyBudget = 32 << 10

var invalidReply = errors.New("invalid swarm result or citation for current snapshot")

// CollectSwarm takes untrusted worker replies, never a caller-supplied evidence bundle.
func CollectSwarm(ctx context.Context, dir, focus string, in io.Reader) (Report, error) {
	raw, err := io.ReadAll(io.LimitReader(in, replyBudget+1))
	if err != nil || len(raw) > replyBudget {
		return Report{}, invalidReply
	}
	b, err := PrepareSwarm(ctx, dir, focus)
	if err != nil {
		return Report{}, err
	}
	return collect(b, raw)
}

func collect(b Bundle, raw []byte) (Report, error) {
	type location struct {
		File int `json:"file"`
		Line int `json:"line"`
	}
	type reply struct {
		Packet   string     `json:"packet_id"`
		Findings []location `json:"findings"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if !uniqueJSON(d, 0) {
		return Report{}, invalidReply
	}
	if _, err := d.Token(); err != io.EOF {
		return Report{}, invalidReply
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var replies []reply
	if d.Decode(&replies) != nil || replies == nil || len(replies) > len(b.Packets) {
		return Report{}, invalidReply
	}
	byID := map[string]reply{}
	for _, r := range replies {
		if _, dup := byID[r.Packet]; dup || r.Findings == nil || len(r.Findings) > 8 {
			return Report{}, invalidReply
		}
		byID[r.Packet] = r
	}
	out := Report{SchemaVersion: 1, Scope: "staged", Status: "complete", SnapshotID: b.Snapshot, Focus: b.Focus}
	for i, p := range b.Packets {
		r, ok := byID[p.ID]
		delete(byID, p.ID)
		w := Worker{Role: p.Role, OmittedFiles: p.Omitted, Findings: []Finding{}}
		switch {
		case len(p.Files) == 0:
			if ok {
				return Report{}, invalidReply
			}
			w.Status = "not_applicable"
			if p.Omitted > 0 {
				w.Status = "partial"
			}
		case !ok:
			w.Status = "missing"
		default:
			w.Status = "received"
			if p.Omitted > 0 {
				w.Status = "partial"
			}
			seen := map[location]bool{}
			for _, c := range r.Findings {
				if seen[c] || c.File < 1 || c.File > len(p.Files) {
					return Report{}, invalidReply
				}
				seen[c] = true
				f := p.Files[c.File-1]
				if c.Line < 1 || c.Line > len(f.Lines) {
					return Report{}, invalidReply
				}
				code, recommendation, valid := swarmFinding(b, i, f.Lines[c.Line-1])
				if !valid {
					return Report{}, invalidReply
				}
				w.Findings = append(w.Findings, Finding{Code: code, Path: f.Path, Line: c.Line, Recommendation: recommendation})
			}
		}
		if w.Status == "missing" || w.Status == "partial" {
			out.Status = "partial"
		}
		out.Workers = append(out.Workers, w)
	}
	if len(byID) != 0 {
		return Report{}, invalidReply
	}
	return out, nil
}
