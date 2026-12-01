// Package staged reads Git's staged snapshot without checking out files.
package staged

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	maxManifest = 1 << 20
	MaxBlob     = 1 << 20
)

var ErrLimit = errors.New("Git output exceeded review limit")

type Change struct {
	Path, Status, OldMode, NewMode, OldOID, NewOID string
}

type Snapshot struct {
	ID            string
	Changes       []Change
	Messages      [][]byte
	MessageDigest string
}

type Reader struct{ dir, git string }

func Open(dir string) (Reader, error) {
	git, err := exec.LookPath("git")
	if err != nil {
		return Reader{}, errors.New("Git executable not available")
	}
	return Reader{dir: dir, git: git}, nil
}

func (r Reader) Capture(ctx context.Context) (Snapshot, error) {
	base, err := r.base(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	return r.captureDiff(ctx, "staged", base, "", "--cached", "--ita-invisible-in-index", base, "--")
}

// CaptureRange compares two exact local commit objects, without consulting the index or worktree.
func (r Reader) CaptureRange(ctx context.Context, base, head string) (Snapshot, error) {
	if !ValidCommitID(base) || !ValidCommitID(head) || len(base) != len(head) {
		return Snapshot{}, errors.New("range requires two full lowercase Git commit IDs of the same length")
	}
	for _, id := range []string{base, head} {
		resolved, err := r.run(ctx, 256, nil, "rev-parse", "--verify", "--quiet", id+"^{commit}")
		if err != nil || string(bytes.TrimSpace(resolved)) != id {
			return Snapshot{}, errors.New("range commit is unavailable or is not a commit object")
		}
	}
	snap, err := r.captureDiff(ctx, "range", base, head, base, head, "--")
	if err != nil {
		return snap, err
	}
	shallow, err := r.run(ctx, 32, nil, "rev-parse", "--is-shallow-repository")
	if err != nil || string(bytes.TrimSpace(shallow)) != "false" {
		return Snapshot{}, errors.New("range review requires complete Git history; fetch the full history and retry")
	}
	// Git's NUL record separator keeps messages from forming a single synthetic
	// credential across two commits. The output cap fails closed on large ranges.
	raw, err := r.run(ctx, MaxBlob, nil, "log", "-z", "--no-notes", "--no-show-signature", "--format=%B", base+".."+head, "--")
	if err != nil {
		return Snapshot{}, errors.New("cannot read bounded range commit messages")
	}
	if len(raw) > 0 {
		if raw[len(raw)-1] != 0 {
			return Snapshot{}, errors.New("truncated range commit messages")
		}
		snap.Messages = bytes.Split(raw[:len(raw)-1], []byte{0})
	}
	digest := sha256.New()
	io.WriteString(digest, "ajax-snapshot-v4\x00range\x00"+snap.ID+"\x00")
	io.WriteString(digest, "ajax-range-messages-v1\x00")
	digest.Write(raw)
	snap.ID = hex.EncodeToString(digest.Sum(nil))
	snap.MessageDigest = snap.ID
	return snap, nil
}

// ValidCommitID accepts only the full lowercase hexadecimal object format.
func ValidCommitID(s string) bool {
	return validOID(s) && s == strings.ToLower(s)
}

func (r Reader) captureDiff(ctx context.Context, scope, base, head string, refs ...string) (Snapshot, error) {
	args := []string{"diff", "--raw", "-z", "--no-abbrev", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", "--no-relative", "--ignore-submodules=none", "-O/dev/null"}
	raw, err := r.run(ctx, maxManifest, nil, append(args, refs...)...)
	if err != nil {
		if errors.Is(err, ErrLimit) {
			return Snapshot{}, errors.New("Git diff manifest exceeds 1 MiB")
		}
		return Snapshot{}, errors.New("cannot read Git diff manifest")
	}
	changes, err := parse(raw)
	if err != nil {
		return Snapshot{}, err
	}
	digest := sha256.New()
	io.WriteString(digest, "ajax-snapshot-v3\x00"+scope+"\x00"+base+"\x00"+head+"\x00")
	digest.Write(raw)
	return Snapshot{ID: hex.EncodeToString(digest.Sum(nil)), Changes: changes}, nil
}

func (r Reader) base(ctx context.Context) (string, error) {
	out, err := r.run(ctx, 256, nil, "rev-parse", "--verify", "--quiet", "HEAD^{tree}")
	if err == nil && validOID(string(bytes.TrimSpace(out))) {
		return string(bytes.TrimSpace(out)), nil
	}
	// Only use an empty baseline if HEAD is a symbolic ref that does not exist.
	ref, err := r.run(ctx, 4096, nil, "symbolic-ref", "-q", "HEAD")
	if err != nil || !bytes.HasPrefix(ref, []byte("refs/heads/")) {
		return "", errors.New("cannot resolve Git HEAD")
	}
	_, err = r.run(ctx, 256, nil, "show-ref", "--exists", string(bytes.TrimSpace(ref)))
	var status *exec.ExitError
	if !errors.As(err, &status) || status.ExitCode() != 2 {
		return "", errors.New("cannot resolve Git HEAD")
	}
	empty, err := r.run(ctx, 256, strings.NewReader(""), "hash-object", "-t", "tree", "--stdin")
	if err != nil || !validOID(string(bytes.TrimSpace(empty))) {
		return "", errors.New("cannot resolve empty Git tree")
	}
	return string(bytes.TrimSpace(empty)), nil
}

func (r Reader) Blob(ctx context.Context, oid string) ([]byte, error) {
	if !validOID(oid) {
		return nil, errors.New("invalid Git blob identity")
	}
	return r.run(ctx, MaxBlob, nil, "cat-file", "blob", oid)
}

// ChangedLines returns the 1-based line numbers added or modified in c.NewOID
// relative to c.OldOID. For newly added files (Status == "A"), it returns nil, nil.
func (r Reader) ChangedLines(ctx context.Context, c Change) (map[int]bool, error) {
	if c.Status == "A" || isZeroOID(c.OldOID) {
		return nil, nil
	}
	if !validOID(c.OldOID) || !validOID(c.NewOID) {
		return nil, errors.New("invalid Git blob identity")
	}
	raw, err := r.run(ctx, MaxBlob, nil, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", c.OldOID, c.NewOID)
	if err != nil {
		return nil, err
	}
	lines := make(map[int]bool)
	for line := range bytes.Lines(raw) {
		if !bytes.HasPrefix(line, []byte("@@ ")) {
			continue
		}
		rest, ok := bytes.CutPrefix(line, []byte("@@ "))
		if !ok {
			continue
		}
		end := bytes.Index(rest, []byte(" @@"))
		if end < 0 {
			continue
		}
		header := string(rest[:end])
		_, newPart, ok := strings.Cut(header, " +")
		if !ok {
			continue
		}
		startStr, countStr, hasCount := strings.Cut(newPart, ",")
		start, err := strconv.Atoi(startStr)
		if err != nil || start < 1 {
			continue
		}
		count := 1
		if hasCount {
			count, err = strconv.Atoi(countStr)
			if err != nil || count < 0 {
				continue
			}
		}
		for ln := start; ln < start+count; ln++ {
			lines[ln] = true
		}
	}
	return lines, nil
}

func isZeroOID(s string) bool {
	if len(s) == 0 {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func validOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func parse(raw []byte) ([]Change, error) {
	changes := make([]Change, 0)
	for len(raw) > 0 {
		header, tail, ok := bytes.Cut(raw, []byte{0})
		if !ok {
			return nil, errors.New("truncated Git diff manifest")
		}
		path, rest, ok := bytes.Cut(tail, []byte{0})
		f := strings.Fields(string(header))
		if !ok || len(path) == 0 || len(f) != 5 || len(f[0]) != 7 || f[0][0] != ':' || len(f[1]) != 6 || !validOID(f[2]) || !validOID(f[3]) || len(f[4]) != 1 || !strings.Contains("ADMTU", f[4]) {
			return nil, errors.New("unsupported Git diff manifest entry")
		}
		changes = append(changes, Change{Path: string(path), Status: f[4], OldMode: f[0][1:], NewMode: f[1], OldOID: f[2], NewOID: f[3]})
		if len(changes) > 512 {
			return nil, errors.New("Git diff manifest exceeds 512 changed paths")
		}
		raw = rest
	}
	return changes, nil
}

func (r Reader) run(ctx context.Context, n int, input io.Reader, args ...string) ([]byte, error) {
	configPath, cleanup, err := privateConfig()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	cmd := exec.CommandContext(ctx, r.git, append([]string{"--no-pager", "--no-replace-objects", "-c", "core.fsmonitor=false"}, args...)...)
	cmd.Dir = r.dir
	cmd.Stdin = input
	cmd.WaitDelay = time.Second
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		key = strings.ToUpper(key)
		if !strings.HasPrefix(key, "GIT_") || key == "GIT_INDEX_FILE" || key == "GIT_CEILING_DIRECTORIES" {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+configPath, "GIT_TERMINAL_PROMPT=0")
	w := &boundedBuffer{limit: n}
	cmd.Stdout = w
	// Git stderr may contain untrusted paths or content. Do not print it.
	if err := cmd.Run(); err != nil {
		if w.hitLimit {
			return nil, ErrLimit
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return w.Bytes(), nil
}

type boundedBuffer struct {
	bytes.Buffer
	limit    int
	hitLimit bool
}

func (w *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.Len() {
		w.hitLimit = true
		return 0, ErrLimit
	}
	return w.Buffer.Write(p)
}

func privateConfig() (string, func(), error) {
	dir, err := os.MkdirTemp("", "ajax-git-config-")
	if err != nil {
		return "", nil, errors.New("cannot initialize isolated Git configuration")
	}
	path := filepath.Join(dir, "config")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		os.RemoveAll(dir)
		return "", nil, errors.New("cannot initialize isolated Git configuration")
	}
	if err = f.Close(); err != nil {
		os.RemoveAll(dir)
		return "", nil, errors.New("cannot initialize isolated Git configuration")
	}
	return path, func() { os.RemoveAll(dir) }, nil
}
