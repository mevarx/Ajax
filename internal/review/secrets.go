package review

import (
	"bytes"
	"crypto/sha256"
	"encoding/pem"
	"sort"
)

const privateKeyRule = "secrets.private-key-block"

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
	line, last := 1, 0
	for _, span := range token.FindAllIndex(content, -1) {
		line += bytes.Count(content[last:span[0]], []byte{'\n'})
		last = span[0]
		value := sha256.Sum256(content[span[0]:span[1]])
		out = append(out, secretMatch{secretIdentity{secretRule, value}, line, "Remove the token from the staged change. If real, revoke it and rotate any affected credentials."})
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
