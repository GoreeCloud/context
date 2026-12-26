// Package source validates bounded read-only snapshots against an independently
// approved acquisition manifest. The backend and manifest are operator-owned.
// It does not authenticate an AI agent or discover source ACLs.
package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/strictjson"
)

var ErrUnavailable = errors.New("authorized source snapshot unavailable")

const MaxBatch = 32
const MaxBatchBytes = 2 * 1024 * 1024

// Metadata is the existing gc-services snapshot response contract.
type Metadata struct {
	ETag   string `json:"etag"`
	FileID string `json:"file_id"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}
type Binding struct {
	Ref          compiler.Ref `json:"ref"`
	RelativePath string       `json:"relative_path"`
	Expected     Metadata     `json:"expected"`
}
type Manifest struct {
	Source    string    `json:"source"`
	Workspace string    `json:"workspace"`
	Project   string    `json:"project"`
	IssuedAt  int64     `json:"issued_at"`
	ExpiresAt int64     `json:"expires_at"`
	Bindings  []Binding `json:"bindings"`
}

// Backend may only implement a scoped snapshot read. The caller must provide
// a qualified backend with its own enforced credential and path restrictions.
// It must respect cancellation and the requested byte limit.
type Backend interface {
	Snapshot(ctx context.Context, relativePath string, maxBytes int) (Metadata, []byte, error)
}
type Adapter struct {
	backend         Backend
	clock           func() time.Time
	source          string
	workspace       string
	project         string
	issued, expires int64
	pins            map[compiler.Ref]Binding
}
type Result struct {
	Workspace string
	Project   string
	Snapshots []resolver.Snapshot
}

func id(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}

// ValidPath accepts only plain relative paths: no traversal, encoding, query or
// control characters.
func ValidPath(path string) bool {
	if len(path) == 0 || len(path) > 1024 {
		return false
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.TrimSpace(seg) != seg || len(seg) > 255 {
			return false
		}
		for _, r := range seg {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" ._-()", r)) {
				return false
			}
		}
	}
	return true
}

// ValidMetadata requires a strong ETag, a file identity, a SHA-256 digest and a
// size within the record limit.
func ValidMetadata(m Metadata) bool {
	if len(m.FileID) == 0 || len(m.FileID) > 512 || len(m.ETag) < 3 || len(m.ETag) > 256 || m.ETag[0] != '"' || m.ETag[len(m.ETag)-1] != '"' || m.Size < 1 || m.Size > compiler.MaxContentBytes {
		return false
	}
	for _, r := range m.FileID {
		if r <= 32 || r > 126 {
			return false
		}
	}
	for _, r := range m.ETag[1 : len(m.ETag)-1] {
		if r < 33 || r > 126 || r == '"' {
			return false
		}
	}
	h, e := hex.DecodeString(m.SHA256)
	return e == nil && len(h) == sha256.Size && hex.EncodeToString(h) == m.SHA256
}
func DecodeMetadata(raw []byte) (Metadata, error) {
	var m Metadata
	if len(raw) > 4096 || strictjson.Decode(raw, &m) != nil || !ValidMetadata(m) {
		return Metadata{}, ErrUnavailable
	}
	return m, nil
}
func New(m Manifest, b Backend, clock func() time.Time) (*Adapter, error) {
	if b == nil || clock == nil || !id(m.Source) || !id(m.Workspace) || !id(m.Project) || m.IssuedAt <= 0 || m.ExpiresAt <= m.IssuedAt || m.ExpiresAt-m.IssuedAt > 300 || len(m.Bindings) < 1 || len(m.Bindings) > compiler.MaxRecords {
		return nil, ErrUnavailable
	}
	a := &Adapter{backend: b, clock: clock, source: m.Source, workspace: m.Workspace, project: m.Project, issued: m.IssuedAt, expires: m.ExpiresAt, pins: map[compiler.Ref]Binding{}}
	seenPath := map[string]bool{}
	seenID := map[string]bool{}
	for _, p := range m.Bindings {
		if p.Ref.Source != m.Source || !id(p.Ref.ID) || !id(p.Ref.Revision) || !ValidPath(p.RelativePath) || !ValidMetadata(p.Expected) || seenPath[p.RelativePath] || seenID[p.Ref.ID] {
			return nil, ErrUnavailable
		}
		seenPath[p.RelativePath] = true
		seenID[p.Ref.ID] = true
		a.pins[p.Ref] = p
	}
	return a, nil
}
func (a *Adapter) fresh() bool { n := a.clock().Unix(); return n >= a.issued && n < a.expires }

// Fetch is an operator-side acquisition primitive, not an AI-callable tool.
// Validate the complete selection before I/O. No partial result on failure.
func (a *Adapter) Fetch(ctx context.Context, workspace, project string, refs []compiler.Ref) (Result, error) {
	var empty Result
	if a == nil || ctx == nil || a.backend == nil || a.clock == nil || workspace != a.workspace || project != a.project || len(refs) < 1 || len(refs) > MaxBatch || !a.fresh() || ctx.Err() != nil {
		return empty, ErrUnavailable
	}
	pins := make([]Binding, 0, len(refs))
	seen := map[compiler.Ref]bool{}
	total := 0
	for _, ref := range refs {
		p, ok := a.pins[ref]
		if !ok || seen[ref] || p.Expected.Size > MaxBatchBytes-total {
			return empty, ErrUnavailable
		}
		seen[ref] = true
		total += p.Expected.Size
		pins = append(pins, p)
	}
	// Caller cancellation and per-batch timeout bound cooperative backends.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out := Result{Workspace: workspace, Project: project, Snapshots: make([]resolver.Snapshot, 0, len(pins))}
	for _, p := range pins {
		if !a.fresh() || ctx.Err() != nil {
			return empty, ErrUnavailable
		}
		m, b, e := a.backend.Snapshot(ctx, p.RelativePath, p.Expected.Size)
		if e != nil || ctx.Err() != nil || !a.fresh() || m != p.Expected || len(b) != m.Size || !utf8.Valid(b) || resolver.Hash(string(b)) != m.SHA256 {
			return empty, ErrUnavailable
		}
		out.Snapshots = append(out.Snapshots, resolver.Snapshot{Ref: p.Ref, Content: string(b)})
	}
	if !a.fresh() || ctx.Err() != nil {
		return empty, ErrUnavailable
	}
	return out, nil
}
