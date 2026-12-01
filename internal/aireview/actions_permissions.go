package aireview

import (
	"bytes"
	"context"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/mevarx/ajax/internal/checks"
	"github.com/mevarx/ajax/internal/staged"
)

const ActionsWriteAll = "actions-write-all"

var actionsRoles = [...]string{"actions-workflow-scope", "actions-job-scope"}

func actionsPermissions(ctx context.Context, r staged.Reader, snap staged.Snapshot) []Packet {
	packets := make([]Packet, len(actionsRoles))
	for i, role := range actionsRoles {
		packets[i] = Packet{ID: "v1:" + snap.ID + ":" + role, Role: role, Files: []evidence{}}
	}
	packets[0].Focus = "Flag explicit permissions: write-all at workflow scope; recommend minimum workflow defaults."
	packets[1].Focus = "Flag explicit permissions: write-all at job scope; recommend only the individual permissions that job needs."
	for _, change := range snap.Changes {
		ext := path.Ext(change.Path)
		if path.Dir(change.Path) != ".github/workflows" || (ext != ".yml" && ext != ".yaml") || change.Status == "D" || (change.OldOID == change.NewOID && change.OldMode == change.NewMode && change.Status != "R" && change.Status != "C") {
			continue
		}
		var lines [len(actionsRoles)][]string
		usable := ctx.Err() == nil && safePath(change.Path) && change.Status != "U" && (change.NewMode == "100644" || change.NewMode == "100755")
		if usable && (len(packets[0].Files) < maxFiles || len(packets[1].Files) < maxFiles) {
			blob, err := r.Blob(ctx, change.NewOID)
			n := bytes.Count(blob, []byte{'\n'}) + 1
			usable = err == nil && len(blob) <= maxSource && n <= 180 && utf8.Valid(blob) && bytes.IndexByte(blob, 0) < 0
			if usable {
				declarations, err := checks.WorkflowPermissions(bytes.TrimPrefix(blob, []byte{0xef, 0xbb, 0xbf}))
				usable = err == nil
				for _, decl := range declarations {
					i := 0
					if decl.Job {
						i = 1
					}
					if decl.Line < 1 || decl.Line > n {
						usable = false
						continue
					}
					if lines[i] == nil {
						lines[i] = make([]string, n)
					}
					lines[i][decl.Line-1] = decl.Class
				}
			}
		} else {
			usable = false
		}
		for i := range packets {
			p := &packets[i]
			if !usable {
				p.Omitted++
			}
			if len(lines[i]) == 0 {
				continue
			}
			if len(p.Files) >= maxFiles {
				if usable {
					p.Omitted++
				}
				continue
			}
			p.Files = append(p.Files, evidence{File: len(p.Files) + 1, Path: change.Path, Lines: lines[i]})
		}
	}
	for i := range packets {
		p := &packets[i]
		switch {
		case p.Omitted > 0:
			p.Status = "partial"
		case len(p.Files) == 0:
			p.Status = "not_applicable"
		default:
			p.Status = "ready"
		}
	}
	return packets
}

func swarmFinding(b Bundle, packet int, text string) (code, recommendation string, ok bool) {
	if b.Focus == ActionsWriteAll {
		if text != "permissions: write-all" {
			return "", "", false
		}
		recommendation = "Replace write-all with minimum workflow permissions; grant individual write scopes only in jobs that need them."
		if packet == 1 {
			recommendation = "Replace write-all with only the individual permissions this job needs."
		}
		return "workflow_policy.write-all-permissions", recommendation, true
	}
	if b.Focus == WorkflowInjection {
		if !strings.Contains(text, "${{") {
			return "", "", false
		}
		return "workflow_policy.script-injection", "Pass untrusted GitHub event expressions through an environment variable instead of inline ${{ ... }} interpolation in run steps.", true
	}
	if strings.TrimSpace(text) == "" || text == "[redacted]" {
		return "", "", false
	}
	return roles[packet].code, roles[packet].action, true
}
