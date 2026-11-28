package aireview

import (
	"strings"
	"testing"
)

func TestCollectChecksPacketCitations(t *testing.T) {
	b := Bundle{Version: 1, Snapshot: "snap", Packets: []Packet{{ID: "p", Role: roles[0].name, Status: "ready", Files: []evidence{{File: 1, Path: "x.go", Lines: []string{"package x", "[redacted]"}}}}, {ID: "q", Role: roles[1].name, Status: "ready", Files: []evidence{{File: 1, Path: "x.go", Lines: []string{"package x"}}}}}}
	good := `[{"packet_id":"p","findings":[{"file":1,"line":1}]}]`
	r, err := collect(b, []byte(good))
	if err != nil || r.Status != "partial" || r.Workers[1].Status != "missing" || r.Workers[0].Findings[0].Path != "x.go" {
		t.Fatalf("bad collection: %+v %v", r, err)
	}
	for _, bad := range []string{strings.Replace(good, `"line":1`, `"line":2`, 1), strings.Replace(good, `"p"`, `"stale"`, 1), strings.Replace(good, `"line":1`, `"line":1,"line":1`, 1), good + `[]`, `null`, `[{"packet_id":"p"}]`, `[{"packet_id":"p","findings":[]},{"packet_id":"p","findings":[]}]`} {
		if _, err := collect(b, []byte(bad)); err == nil {
			t.Error("accepted invalid reply")
		}
	}
}
