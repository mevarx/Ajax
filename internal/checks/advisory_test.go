package checks

import (
	"strings"
	"testing"
	"time"
)

func TestAdvisorySnapshotExactMatchAndExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	raw := `{"schema_version":1,"expires":"2027-01-01T00:00:00Z","entries":[{"module":"example.com/lib","version":"v1.2.3"}]}`
	feed, err := ParseAdvisories(strings.NewReader(raw), now)
	if err != nil || len(feed.Digest) != 64 {
		t.Fatalf("bad feed: %v", err)
	}
	manifest := []byte("module example.com/app\n\ngo 1.25.0\n\nrequire example.com/lib v1.2.3\n")
	issues, err := feed.MatchManifest("go.mod", manifest, now)
	if err != nil || len(issues) != 1 || issues[0].Line != 5 || issues[0].Rule != "dependency.known-affected-version" {
		t.Fatalf("bad exact match: %+v %v", issues, err)
	}
	issues, err = feed.MatchManifest("go.mod", []byte(strings.ReplaceAll(string(manifest), "v1.2.3", "v1.2.4")), now)
	if err != nil || len(issues) != 0 {
		t.Fatalf("unlisted version matched: %+v %v", issues, err)
	}
	if _, err = feed.MatchManifest("go.mod", manifest, feed.Expires); err == nil {
		t.Fatal("expired feed was accepted")
	}
	for _, bad := range []string{strings.Replace(raw, `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1), strings.Replace(raw, `"entries"`, `"ENTRIES"`, 1), raw + " {}"} {
		if _, err := ParseAdvisories(strings.NewReader(bad), now); err == nil {
			t.Fatal("invalid feed accepted")
		}
	}
}
