//go:build linux

package trust

import (
	"context"
	"crypto/rand"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/recordstore"
	"github.com/GoreeCloud/context/internal/replay"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
	"os"
	"testing"
	"time"
)

type fixtureBackend map[string]struct {
	meta    source.Metadata
	content string
}

func (f fixtureBackend) Snapshot(ctx context.Context, path string, max int) (source.Metadata, []byte, error) {
	r, ok := f[path]
	if !ok || ctx.Err() != nil || len(r.content) > max {
		return source.Metadata{}, nil, source.ErrUnavailable
	}
	return r.meta, []byte(r.content), nil
}
func TestAcquisitionToSignedCompilation(t *testing.T) {
	s := fixture(t)
	_, cat, req := s.envelopes(t)
	m := source.Manifest{Source: "docs", Workspace: "w", Project: "p", IssuedAt: 900, ExpiresAt: 1100}
	backend := fixtureBackend{}
	refs := []compiler.Ref{}
	for i, snap := range s.snapshots {
		path := "Projects/Example/" + snap.Ref.ID + ".md"
		meta := source.Metadata{ETag: "\"" + snap.Ref.Revision + "\"", FileID: snap.Ref.ID, SHA256: resolver.Hash(snap.Content), Size: len(snap.Content)}
		m.Bindings = append(m.Bindings, source.Binding{Ref: snap.Ref, RelativePath: path, Expected: meta})
		refs = append(refs, snap.Ref)
		backend[path] = struct {
			meta    source.Metadata
			content string
		}{meta, s.snapshots[i].Content}
	}
	a, e := source.New(m, backend, func() time.Time { return time.Unix(1000, 0) })
	if e != nil {
		t.Fatal(e)
	}
	acquired, e := a.Fetch(context.Background(), "w", "p", refs)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	key := make([]byte, 32)
	if _, e = rand.Read(key); e != nil {
		t.Fatal(e)
	}
	store, e := recordstore.New(dir, key)
	if e != nil {
		t.Fatal(e)
	}
	for _, snap := range acquired.Snapshots {
		if e = store.Put(recordstore.Scope{Workspace: acquired.Workspace, Project: acquired.Project, Ref: snap.Ref}, snap.Content, resolver.Hash(snap.Content)); e != nil {
			t.Fatal(e)
		}
	}
	reopened, e := recordstore.New(dir, key)
	if e != nil {
		t.Fatal(e)
	}
	loaded := []resolver.Snapshot{}
	for _, pin := range s.c.Catalog.Sources[0].Pins {
		snap, e := reopened.Get(recordstore.Scope{Workspace: "w", Project: "p", Ref: pin.Ref}, pin.SHA256)
		if e != nil {
			t.Fatal(e)
		}
		loaded = append(loaded, snap)
	}
	ledgerDir := t.TempDir()
	if e = os.Chmod(ledgerDir, 0700); e != nil {
		t.Fatal(e)
	}
	ledger, e := replay.Init(ledgerDir, 1000)
	if e != nil {
		t.Fatal(e)
	}
	verifier, e := NewWithReplay(s.cfg, ledger)
	if e != nil {
		t.Fatal(e)
	}
	out, e := verifier.Compile(cat, req, loaded, time.Unix(1000, 0))
	if e != nil || len(out.Entries) != 2 || out.ContentBytes != 14 {
		t.Fatalf("unexpected result %+v %v", out, e)
	}
	// Change the fixture source revision; the pinned acquisition must fail.
	path := m.Bindings[0].RelativePath
	r := backend[path]
	r.meta.ETag = "\"changed\""
	backend[path] = r
	if out, e := a.Fetch(context.Background(), "w", "p", refs); e == nil || len(out.Snapshots) != 0 {
		t.Fatal("changed source accepted")
	}
}
