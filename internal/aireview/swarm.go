package aireview

import (
	"context"
	"errors"
	"time"

	"github.com/mevarx/ajax/internal/staged"
)

// Bundle contains advisory input for a native harness, not worker results.
type Bundle struct {
	Version  int      `json:"schema_version"`
	Snapshot string   `json:"snapshot_id"`
	Focus    string   `json:"focus,omitempty"`
	Packets  []Packet `json:"packets"`
}

type Packet struct {
	ID      string     `json:"packet_id"`
	Role    string     `json:"role"`
	Focus   string     `json:"focus"`
	Status  string     `json:"status"`
	Omitted int        `json:"omitted_files"`
	Files   []evidence `json:"files"`
}

func PrepareSwarm(ctx context.Context, dir, focus string) (Bundle, error) {
	if focus != "" && focus != ActionsWriteAll && focus != WorkflowInjection {
		return Bundle{}, errors.New("unknown swarm focus")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := staged.Open(dir)
	if err != nil {
		return Bundle{}, err
	}
	snap, err := r.Capture(ctx)
	if err != nil {
		return Bundle{}, err
	}
	out := Bundle{Version: 1, Snapshot: snap.ID, Focus: focus}
	switch focus {
	case ActionsWriteAll:
		out.Packets = actionsPermissions(ctx, r, snap)
	case WorkflowInjection:
		out.Packets = workflowInjectionPackets(ctx, r, snap)
	default:
		out.Packets = generalPackets(ctx, r, snap)
	}
	current, err := r.Capture(ctx)
	if err != nil || current.ID != snap.ID {
		return Bundle{}, errors.New("snapshot changed")
	}
	return out, nil
}

func generalPackets(ctx context.Context, r staged.Reader, snap staged.Snapshot) []Packet {
	files, omitted := collectEvidence(ctx, r, snap)
	var out []Packet
	for i, role := range roles {
		status := "ready"
		if omitted[i] > 0 {
			status = "partial"
		} else if len(files[i]) == 0 {
			status = "not_applicable"
		}
		if files[i] == nil {
			files[i] = []evidence{}
		}
		out = append(out, Packet{ID: "v1:" + snap.ID + ":" + role.name, Role: role.name, Focus: role.focus, Status: status, Omitted: omitted[i], Files: files[i]})
	}
	return out
}
