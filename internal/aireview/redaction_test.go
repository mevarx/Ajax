package aireview

import "testing"

func TestScrubCredentialAliasesPreservesCitationLines(t *testing.T) {
	for _, key := range []string{"private_key", "privateKey", "private-key", "DB_PWD", "dbPass", "db_password", "clientSecret", "signing_key"} {
		t.Run(key, func(t *testing.T) {
			lines := scrub([]byte("first\n" + key + " = fixture_value\nlast\n"))
			if len(lines) != 3 || lines[0] != "first" || lines[1] != "[redacted]" || lines[2] != "last" {
				t.Fatal("sensitive assignment was visible or line mapping changed")
			}
		})
	}
}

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
