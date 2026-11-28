package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

func TestGateBlocksAddedAndReplacedPrivateKeysWithoutPrintingMaterial(t *testing.T) {
	dir := initRepo(t)
	old, newKey := privateKeyFixture(t), privateKeyFixture(t)
	file := "deploy.pem"
	writeFixture(t, dir, file, "# deployment\n"+old)
	gitFixture(t, dir, "add", "--", file)
	for _, step := range []struct {
		name       string
		code, line int
	}{{"new", 1, 2}, {"inherited", 0, 0}, {"replaced", 1, 2}} {
		t.Run(step.name, func(t *testing.T) {
			if step.name == "inherited" {
				gitFixture(t, dir, "commit", "-qm", "fixture baseline")
				writeFixture(t, dir, file, "# another comment\n"+old)
				gitFixture(t, dir, "add", "--", file)
			}
			if step.name == "replaced" {
				writeFixture(t, dir, file, "# deployment\n"+newKey)
				gitFixture(t, dir, "add", "--", file)
			}
			for _, format := range []string{"json", "text", "sarif"} {
				out, code := runGate(t, dir, "gate", "--staged", "--format", format)
				if code != step.code {
					t.Fatalf("%s: got exit %d, want %d", format, code, step.code)
				}
				for _, key := range []string{old, newKey} {
					for _, line := range strings.Split(key, "\n") {
						if len(line) > 40 && bytes.Contains(out, []byte(line)) {
							t.Fatal("private key material leaked")
						}
					}
				}
				if format == "json" && step.code == 1 {
					var report struct {
						Findings []struct {
							Rule, Path string
							Line       int
						}
					}
					if json.Unmarshal(out, &report) != nil || len(report.Findings) != 1 || report.Findings[0].Rule != "secrets.private-key-block" || report.Findings[0].Line != step.line || report.Findings[0].Path != file {
						t.Fatal("missing expected private key finding")
					}
				}
			}
		})
	}
}

func TestGateDoesNotBlockPublicPEMOrIncompletePrivateMarker(t *testing.T) {
	dir := initRepo(t)
	content := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("test public material")})) + "notes: -----BEGIN " + "PRIVATE KEY-----\n"
	writeFixture(t, dir, "public.pem", content)
	gitFixture(t, dir, "add", "--", "public.pem")
	r, code := runJSON(t, dir)
	if code != 0 || len(r.Findings) != 0 {
		t.Fatalf("public material blocked: %d", code)
	}
}

func privateKeyFixture(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
