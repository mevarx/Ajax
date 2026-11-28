// Package policy parses operator-supplied exceptions. It never discovers policy in a reviewed snapshot.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const maxBytes = 64 << 10
const defaultPolicy = `{"schema_version":1,"exceptions":[]}`

var ruleID = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,79}$`)
var errInvalid = errors.New("invalid Ajax policy; expected version 1 and narrowly scoped, expiring exceptions")

type entry struct {
	Rule    string    `json:"rule"`
	Path    string    `json:"path"`
	Owner   string    `json:"owner"`
	Reason  string    `json:"reason"`
	Expires time.Time `json:"expires"`
}

type key struct{ rule, path string }

type Policy struct {
	Digest     string
	exceptions map[key]time.Time
}

func Default() Policy { return Policy{Digest: digest([]byte(defaultPolicy))} }

func Parse(input io.Reader) (Policy, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return Policy{}, errors.New("cannot read bounded Ajax policy")
	}
	syntax := json.NewDecoder(bytes.NewReader(data))
	if err := uniqueKeys(syntax, 0); err != nil {
		return Policy{}, errInvalid
	}
	if _, err := syntax.Token(); err != io.EOF {
		return Policy{}, errInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var doc struct {
		Version    int     `json:"schema_version"`
		Exceptions []entry `json:"exceptions"`
	}
	if err := decoder.Decode(&doc); err != nil || doc.Version != 1 || doc.Exceptions == nil || len(doc.Exceptions) > 128 {
		return Policy{}, errInvalid
	}
	result := Policy{Digest: digest(data), exceptions: make(map[key]time.Time, len(doc.Exceptions))}
	for _, e := range doc.Exceptions {
		k := key{e.Rule, e.Path}
		if !ruleID.MatchString(e.Rule) || !fs.ValidPath(e.Path) || e.Path == "." || len(e.Path) > 512 || strings.ContainsAny(e.Path, "\\:*?[]") || strings.ContainsFunc(e.Path, unicode.IsControl) || strings.TrimSpace(e.Owner) == "" || len(e.Owner) > 128 || strings.TrimSpace(e.Reason) == "" || len(e.Reason) > 512 || e.Expires.IsZero() || !result.exceptions[k].IsZero() {
			return Policy{}, errInvalid
		}
		result.exceptions[k] = e.Expires
	}
	return result, nil
}

func (p Policy) Allows(rule, path string, now time.Time) bool {
	expires, ok := p.exceptions[key{rule, path}]
	return ok && now.Before(expires)
}

func digest(data []byte) string {
	h := sha256.New()
	h.Write([]byte("ajax-policy-v1\x00"))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func uniqueKeys(d *json.Decoder, level int) error {
	if level > 8 {
		return errInvalid
	}
	item, err := d.Token()
	if err != nil {
		return errInvalid
	}
	switch item {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			item, err := d.Token()
			k, ok := item.(string)
			if err != nil || !ok || strings.ToLower(k) != k || seen[k] {
				return errInvalid
			}
			seen[k] = true
			if err := uniqueKeys(d, level+1); err != nil {
				return err
			}
		}
		if item, err = d.Token(); err != nil || item != json.Delim('}') {
			return errInvalid
		}
	case json.Delim('['):
		for d.More() {
			if err := uniqueKeys(d, level+1); err != nil {
				return err
			}
		}
		if item, err = d.Token(); err != nil || item != json.Delim(']') {
			return errInvalid
		}
	}
	return nil
}
