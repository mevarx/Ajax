package review

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBroaderSecretPatternsAndEscapedPEM(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	escaped := strings.ReplaceAll(strings.TrimSpace(string(pemBytes)), "\n", `\n`)

	content := strings.Join([]string{
		"aws_key=" + "AKIA" + "IOSFODNN7EXAMPLE",
		"stripe=" + "sk_live_" + "51H7FakeStripeKeyValue123456",
		`{"key":"` + escaped + `"}`,
	}, "\n")

	matches := secretMatches([]byte(content))
	if len(matches) != 3 {
		t.Fatalf("got %d matches, want 3: %+v", len(matches), matches)
	}
	if matches[0].identity.rule != awsAccessKeyRule || matches[0].line != 1 {
		t.Fatalf("match[0] = %+v", matches[0])
	}
	if matches[1].identity.rule != providerTokenRule || matches[1].line != 2 {
		t.Fatalf("match[1] = %+v", matches[1])
	}
	if matches[2].identity.rule != privateKeyRule || matches[2].line != 3 {
		t.Fatalf("match[2] = %+v", matches[2])
	}

	if got := reportPath("AKIA" + "IOSFODNN7EXAMPLE/file.txt"); got != "[redacted]/file.txt" {
		t.Fatalf("reportPath = %q", got)
	}
}

func TestDiffAwareOriginAttribution(t *testing.T) {
	dir := t.TempDir()
	runGit(t, dir, "init")
	runGit(t, dir, "config", "user.name", "Test")
	runGit(t, dir, "config", "user.email", "test@example.com")

	df := filepath.Join(dir, "Dockerfile")
	// Line 1 is unpinned (inherited after second edit).
	if err := os.WriteFile(df, []byte("FROM alpine:3.20\nRUN echo ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", "Dockerfile")
	runGit(t, dir, "commit", "-m", "initial")

	// Add a curl|sh on line 3 while keeping line 1 unchanged.
	if err := os.WriteFile(df, []byte("FROM alpine:3.20\nRUN echo ok\nRUN curl -sSL https://example.com/install.sh | sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", "Dockerfile")

	rep := Staged(context.Background(), dir)
	if rep.Verdict != "blocked" {
		t.Fatalf("verdict = %s, want blocked (error=%q)", rep.Verdict, rep.Error)
	}
	origins := map[string]string{}
	for _, f := range rep.Findings {
		origins[f.Rule] = f.Origin
	}
	if origins["container_policy.unpinned-base-image"] != "inherited" {
		t.Fatalf("unpinned-base-image origin = %q, want inherited", origins["container_policy.unpinned-base-image"])
	}
	if origins["container_policy.remote-download-exec"] != "introduced" {
		t.Fatalf("remote-download-exec origin = %q, want introduced", origins["container_policy.remote-download-exec"])
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}
