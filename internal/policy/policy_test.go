package policy

import (
	"strings"
	"testing"
	"time"
)

func TestExceptionRequiresExactRulePathAndExpiry(t *testing.T) {
	src := `{"schema_version":1,"exceptions":[{"rule":"test.rule","path":"folder/config.yml","owner":"security","reason":"approved example","expires":"2027-01-01T00:00:00Z"}]}`
	p, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	before := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	after := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if !p.Allows("test.rule", "folder/config.yml", before) || p.Allows("test.rule", "folder/other.yml", before) || p.Allows("other.rule", "folder/config.yml", before) || p.Allows("test.rule", "folder/config.yml", after) {
		t.Fatal("exception scope or expiry not enforced")
	}
	if p.Digest == Default().Digest || len(p.Digest) != 64 {
		t.Fatal("policy not bound to distinct content digest")
	}
}

func TestRejectsAmbiguousOrUnscopedPolicy(t *testing.T) {
	for _, raw := range []string{
		`{"schema_version":1,"schema_version":1,"exceptions":[]}`,
		`{"schema_version":1,"exceptions":[],"ignored":true}`,
		`{"schema_version":1,"exceptions":[]} {}`,
		`{"schema_version":2,"exceptions":[]}`,
		`{"schema_version":1,"exceptions":[{"rule":"*","path":"../other","owner":"human","reason":"why","expires":"2027-01-01T00:00:00Z"}]}`,
		`{"schema_version":1,"exceptions":[{"rule":"known.rule","path":"x/y","reason":"why","expires":"2027-01-01T00:00:00Z"}]}`,
	} {
		if _, err := Parse(strings.NewReader(raw)); err == nil {
			t.Fatalf("accepted invalid policy: %s", raw)
		}
	}
}
