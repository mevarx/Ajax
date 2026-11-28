package aireview

import "testing"

func TestScrubRedactsBareAndColonCredentialAssignments(t *testing.T) {
	blob := []byte("DB_PASSWORD: hunter2\nAPI_KEY example-secret-value\ntoken: abcdef\nusername: visible\n")
	lines := scrub(blob)
	for i, line := range lines[:3] {
		if line != "[redacted]" {
			t.Errorf("line %d was not redacted: %q", i, line)
		}
	}
	if lines[3] != "username: visible" {
		t.Fatal("non-sensitive line was unnecessarily removed")
	}
}
