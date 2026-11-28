package aireview

import (
	"context"
	"errors"
	"github.com/mevarx/ajax/internal/staged"
	"time"
)

// Bundle contains advisory input for a native harness, not worker results.
type Bundle struct {
	Version  int      `json:"schema_version"`
	Snapshot string   `json:"snapshot_id"`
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

func PrepareSwarm(ctx context.Context, dir string) (Bundle, error) {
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
	files, omitted := collectEvidence(ctx, r, snap)
	current, err := r.Capture(ctx)
	if err != nil || current.ID != snap.ID {
		return Bundle{}, errors.New("snapshot changed")
	}
	out := Bundle{Version: 1, Snapshot: snap.ID}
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
		out.Packets = append(out.Packets, Packet{ID: "v1:" + snap.ID + ":" + role.name, Role: role.name, Focus: role.focus, Status: status, Omitted: omitted[i], Files: files[i]})
	}
	return out, nil
}
