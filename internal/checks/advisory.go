package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

const maxFeed = 1 << 20

var invalidFeed = errors.New("invalid, expired or oversized Ajax advisory snapshot")

type AdvisoryFeed struct {
	Digest   string
	Expires  time.Time
	versions map[module.Version]bool
}

type feedRecord struct {
	Module  string `json:"module"`
	Version string `json:"version"`
}

// ParseAdvisories reads an operator-trusted list of exact affected versions. The
// publisher, not Ajax, is responsible for expanding ranges and feed completeness.
func ParseAdvisories(r io.Reader, now time.Time) (*AdvisoryFeed, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFeed+1))
	if err != nil || len(data) > maxFeed {
		return nil, invalidFeed
	}
	// encoding/json alone silently accepts duplicate fields. Reuse our strict parser.
	if !json.Valid(data) {
		return nil, invalidFeed
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var f struct {
		Schema  int          `json:"schema_version"`
		Expires time.Time    `json:"expires"`
		Entries []feedRecord `json:"entries"`
	}
	if err := d.Decode(&f); err != nil || f.Schema != 1 || f.Entries == nil || len(f.Entries) > 8192 || !now.Before(f.Expires) {
		return nil, invalidFeed
	}
	// Require a canonical field layout by scanning decoder object keys, including
	// list records, before consuming any trust decision from the parsed result.
	if !uniqueFeedJSON(json.NewDecoder(bytes.NewReader(data)), 0) {
		return nil, invalidFeed
	}
	h := sha256.Sum256(data)
	out := &AdvisoryFeed{Digest: hex.EncodeToString(h[:]), Expires: f.Expires, versions: make(map[module.Version]bool, len(f.Entries))}
	for _, rec := range f.Entries {
		key := module.Version{Path: rec.Module, Version: rec.Version}
		if module.Check(key.Path, key.Version) != nil || out.versions[key] {
			return nil, invalidFeed
		}
		out.versions[key] = true
	}
	return out, nil
}

func uniqueFeedJSON(d *json.Decoder, depth int) bool {
	if depth > 5 {
		return false
	}
	t, err := d.Token()
	if err != nil {
		return false
	}
	switch t {
	case json.Delim('{'):
		keys := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			s, ok := k.(string)
			if err != nil || !ok || s != strings.ToLower(s) || keys[s] || !uniqueFeedJSON(d, depth+1) {
				return false
			}
			keys[s] = true
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		for d.More() {
			if !uniqueFeedJSON(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim(']')
	default:
		return true
	}
}

// MatchManifest checks dependency records in a changed, already-validated file.
// This is not reachability, a full dependency graph, or a toolchain scan.
func (f *AdvisoryFeed) MatchManifest(name string, content []byte, now time.Time) ([]Issue, error) {
	if f == nil || !now.Before(f.Expires) {
		return nil, ErrAdvisoryCoverage
	}
	var out []Issue
	emit := func(v module.Version, line int) {
		if f.versions[v] && (len(out) == 0 || out[len(out)-1].Line != line) {
			out = append(out, Issue{Rule: "dependency.known-affected-version", Line: line, Remediation: "Review the trusted advisory snapshot and upgrade or remove the affected module version."})
		}
	}
	switch path.Base(strings.ToLower(name)) {
	case "go.mod":
		m, err := modfile.Parse("go.mod", content, nil)
		if err != nil {
			return nil, invalidFeed
		}
		for _, req := range m.Require {
			emit(req.Mod, req.Syntax.Start.Line)
		}
		for _, rep := range m.Replace {
			if rep.New.Version != "" {
				emit(rep.New, rep.Syntax.Start.Line)
			}
		}
	case "go.sum":
		for i, line := range bytes.Split(content, []byte{'\n'}) {
			fields := strings.Fields(string(line))
			if len(fields) == 3 {
				emit(module.Version{Path: fields[0], Version: strings.TrimSuffix(fields[1], "/go.mod")}, i+1)
			}
		}
	default:
		return nil, ErrAdvisoryCoverage
	}
	if len(out) > 512 {
		return out[:512], errLimit
	}
	return out, nil
}
