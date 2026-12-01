package review

import (
	"bytes"
	"crypto/sha256"
	"encoding/pem"
	"regexp"
	"sort"
	"strings"
)

const (
	privateKeyRule    = "secrets.private-key-block"
	awsAccessKeyRule  = "secrets.aws-access-key"
	providerTokenRule = "secrets.provider-token-format"
)

type tokenPattern struct {
	rule        string
	re          *regexp.Regexp
	remediation string
}

var tokenPatterns = []tokenPattern{
	{
		rule:        secretRule,
		re:          regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b`),
		remediation: "Remove the token from the staged change. If real, revoke it and rotate any affected credentials.",
	},
	{
		rule:        awsAccessKeyRule,
		re:          regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		remediation: "Remove the AWS access key ID from the staged change. If real, deactivate and rotate the IAM credentials.",
	},
	{
		rule:        providerTokenRule,
		re:          regexp.MustCompile(`\b(?:[rs]k_live_[0-9a-zA-Z]{24,}|sk-ant-api03-[A-Za-z0-9_-]{80,}|sk-proj-[A-Za-z0-9_-]{40,}|xox[baprs]-[0-9A-Za-z-]{10,})\b`),
		remediation: "Remove the provider API token from the staged change. If real, revoke it and rotate any affected credentials.",
	},
}

func redactTokens(s string) string {
	for _, tp := range tokenPatterns {
		s = tp.re.ReplaceAllString(s, "[redacted]")
	}
	return s
}

type secretIdentity struct {
	rule   string
	digest [32]byte
}
type secretMatch struct {
	identity    secretIdentity
	line        int
	remediation string
}

func secretMatches(content []byte) []secretMatch {
	var out []secretMatch
	for _, tp := range tokenPatterns {
		line, last := 1, 0
		for _, span := range tp.re.FindAllIndex(content, -1) {
			line += bytes.Count(content[last:span[0]], []byte{'\n'})
			last = span[0]
			value := sha256.Sum256(content[span[0]:span[1]])
			out = append(out, secretMatch{secretIdentity{tp.rule, value}, line, tp.remediation})
		}
	}
	out = append(out, privateKeyMatches(content)...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].line < out[j].line })
	return out
}

func privateKeyMatches(content []byte) []secretMatch {
	if !bytes.Contains(content, []byte("PRIVATE KEY-----")) {
		return nil
	}
	var out []secretMatch
	var block bytes.Buffer
	var label string
	start := 0
	line := 0
	for raw := range bytes.Lines(content) {
		line++
		body := bytes.TrimSpace(raw)
		if label == "" && bytes.Contains(body, []byte(`\n`)) && bytes.Contains(body, []byte("-----BEGIN ")) && bytes.Contains(body, []byte("-----END ")) {
			if m, ok := escapedPrivateKeyMatch(body, line); ok {
				out = append(out, m)
				continue
			}
		}
		if !bytes.HasPrefix(body, []byte("-----")) && label == "" {
			continue
		}
		if kind := privateKeyLabel(body); kind != "" {
			label, start = kind, line
			block.Reset()
		}
		if label == "" {
			continue
		}
		block.Write(body)
		block.WriteByte('\n')
		if !bytes.Equal(body, []byte("-----END "+label+"-----")) {
			continue
		}
		value, rest := pem.Decode(block.Bytes())
		if value != nil && len(rest) == 0 && value.Type == label && len(value.Bytes) > 0 {
			// Compare canonical PEM (including encryption headers) only within this run. No key value or digest reaches a report.
			digest := sha256.Sum256(pem.EncodeToMemory(value))
			out = append(out, secretMatch{secretIdentity{privateKeyRule, digest}, start, "Remove the private key from Git. If real, replace it and revoke any trust or access tied to the old key."})
		}
		label = ""
	}
	return out
}

func escapedPrivateKeyMatch(line []byte, lineNum int) (secretMatch, bool) {
	s := string(line)
	idx := strings.Index(s, "-----BEGIN ")
	if idx < 0 {
		return secretMatch{}, false
	}
	sub := strings.ReplaceAll(s[idx:], `\r\n`, "\n")
	sub = strings.ReplaceAll(sub, `\n`, "\n")
	// Trim any trailing quote or JSON delimiter after the END marker.
	if endIdx := strings.Index(sub, "-----END "); endIdx >= 0 {
		if closeIdx := strings.Index(sub[endIdx+len("-----END "):], "-----"); closeIdx >= 0 {
			sub = sub[:endIdx+len("-----END ")+closeIdx+len("-----")]
		}
	}
	value, rest := pem.Decode([]byte(sub))
	if value == nil || len(rest) != 0 || len(value.Bytes) == 0 || privateKeyLabel([]byte("-----BEGIN "+value.Type+"-----")) == "" {
		return secretMatch{}, false
	}
	digest := sha256.Sum256(pem.EncodeToMemory(value))
	return secretMatch{
		identity:    secretIdentity{privateKeyRule, digest},
		line:        lineNum,
		remediation: "Remove the private key from Git. If real, replace it and revoke any trust or access tied to the old key.",
	}, true
}

func privateKeyLabel(line []byte) string {
	const prefix = "-----BEGIN "
	const suffix = "-----"
	if !bytes.HasPrefix(line, []byte(prefix)) || !bytes.HasSuffix(line, []byte(suffix)) || len(line) <= len(prefix)+len(suffix) {
		return ""
	}
	label := string(line[len(prefix) : len(line)-len(suffix)])
	switch label {
	case "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY":
		return label
	default:
		return ""
	}
}
