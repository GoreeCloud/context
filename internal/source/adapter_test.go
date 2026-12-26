package source

import (
	"context"
	"errors"
	"fmt"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"strings"
	"testing"
	"time"
)

type fake struct {
	m     map[string]Metadata
	b     map[string][]byte
	calls int
	hook  func()
}

func (f *fake) Snapshot(ctx context.Context, p string, max int) (Metadata, []byte, error) {
	f.calls++
	if f.hook != nil {
		f.hook()
	}
	m, ok := f.m[p]
	if !ok || len(f.b[p]) > max || ctx.Err() != nil {
		return Metadata{}, nil, errors.New("source failure")
	}
	return m, f.b[p], nil
}
func fixture() (Manifest, *fake, *int64, []compiler.Ref) {
	a := compiler.Ref{Source: "opencloud", ID: "a", Revision: "r1"}
	b := compiler.Ref{Source: "opencloud", ID: "b", Revision: "r2"}
	first, second := "required", "checkpoint"
	ma := Metadata{ETag: `"one"`, FileID: "file-a", SHA256: resolver.Hash(first), Size: len(first)}
	mb := Metadata{ETag: `"two"`, FileID: "file-b", SHA256: resolver.Hash(second), Size: len(second)}
	m := Manifest{Source: "opencloud", Workspace: "w", Project: "p", IssuedAt: 900, ExpiresAt: 1100, Bindings: []Binding{{Ref: a, RelativePath: "Projects/Example/Directive.md", Expected: ma}, {Ref: b, RelativePath: "Projects/Example/Work State.md", Expected: mb}}}
	f := &fake{m: map[string]Metadata{m.Bindings[0].RelativePath: ma, m.Bindings[1].RelativePath: mb}, b: map[string][]byte{m.Bindings[0].RelativePath: []byte(first), m.Bindings[1].RelativePath: []byte(second)}}
	n := int64(1000)
	return m, f, &n, []compiler.Ref{a, b}
}
func build(t *testing.T, m Manifest, f *fake, n *int64) *Adapter {
	t.Helper()
	a, e := New(m, f, func() time.Time { return time.Unix(*n, 0) })
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func TestFetch(t *testing.T) {
	m, f, n, refs := fixture()
	a := build(t, m, f, n)
	// A subsequent mutation of the original manifest cannot broaden this adapter.
	m.Bindings[0].RelativePath = "outside.md"
	out, e := a.Fetch(context.Background(), "w", "p", refs)
	if e != nil || len(out.Snapshots) != 2 || out.Snapshots[0].Content != "required" || f.calls != 2 {
		t.Fatalf("unexpected result %+v %v", out, e)
	}
}
func TestSelectionFailsBeforeIO(t *testing.T) {
	m, f, n, refs := fixture()
	a := build(t, m, f, n)
	bad := compiler.Ref{Source: "opencloud", ID: "unknown", Revision: "r1"}
	stale := refs[0]
	stale.Revision = "r0"
	for _, rs := range [][]compiler.Ref{nil, {refs[0], bad}, {refs[0], refs[0]}, {stale}} {
		if out, e := a.Fetch(context.Background(), "w", "p", rs); e == nil || len(out.Snapshots) != 0 {
			t.Fatal("invalid selection accepted")
		}
	}
	if _, e := a.Fetch(context.Background(), "other", "p", refs); e == nil {
		t.Fatal("scope")
	}
	if _, e := a.Fetch(context.Background(), "w", "other", refs); e == nil {
		t.Fatal("project")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := a.Fetch(ctx, "w", "p", refs); e == nil {
		t.Fatal("cancelled")
	}
	*n = 1100
	if _, e := a.Fetch(context.Background(), "w", "p", refs); e == nil {
		t.Fatal("expired")
	}
	if f.calls != 0 {
		t.Fatal("unauthorized backend read")
	}
}
func TestChangedBatch(t *testing.T) {
	for _, name := range []string{"etag", "identity", "digest", "size", "content", "missing", "lease"} {
		t.Run(name, func(t *testing.T) {
			m, f, n, refs := fixture()
			a := build(t, m, f, n)
			p := m.Bindings[1].RelativePath
			meta := f.m[p]
			switch name {
			case "etag":
				meta.ETag = `"changed"`
			case "identity":
				meta.FileID = "other"
			case "digest":
				meta.SHA256 = resolver.Hash("changed")
			case "size":
				meta.Size--
			case "content":
				f.b[p] = []byte("CHECKPOINT")
			case "missing":
				delete(f.b, p)
			case "lease":
				f.hook = func() {
					if f.calls == 2 {
						*n = 1100
					}
				}
			}
			f.m[p] = meta
			if out, e := a.Fetch(context.Background(), "w", "p", refs); e == nil || len(out.Snapshots) != 0 {
				t.Fatal("partial or changed result accepted")
			}
		})
	}
}
func TestManifest(t *testing.T) {
	for _, path := range []string{"../x", "/root/x", "a//b", "a/%2e%2e/b", "a/./b", "a\\b", " a", "a?b", "a#b", "a/..", "a/"} {
		m, f, n, _ := fixture()
		m.Bindings[0].RelativePath = path
		if _, e := New(m, f, func() time.Time { return time.Unix(*n, 0) }); e == nil {
			t.Fatalf("accepted %q", path)
		}
	}
	m, f, n, _ := fixture()
	m.Bindings[1].Ref.ID = m.Bindings[0].Ref.ID
	if _, e := New(m, f, func() time.Time { return time.Unix(*n, 0) }); e == nil {
		t.Fatal("duplicate ID")
	}
	m, f, n, _ = fixture()
	m.ExpiresAt = m.IssuedAt + 301
	if _, e := New(m, f, func() time.Time { return time.Unix(*n, 0) }); e == nil {
		t.Fatal("lease")
	}
}
func TestMetadata(t *testing.T) {
	hash := resolver.Hash("x")
	raw := `{"etag":"\"r1\"","file_id":"id","sha256":"` + hash + `","size":1}`
	if m, e := DecodeMetadata([]byte(raw)); e != nil || m.Size != 1 {
		t.Fatalf("metadata %v", e)
	}
	for _, v := range []string{strings.Replace(raw, `"size":1`, `"size":1,"SIZE":2`, 1), strings.Replace(raw, `"size":1`, `"size":0`, 1), strings.Replace(raw, `"size":1`, `"size":1048577`, 1), strings.Replace(raw, `"size":1`, `"size":1,"extra":true`, 1), strings.Replace(raw, `\"r1\"`, `W/\"r1\"`, 1), raw + "{}"} {
		if _, e := DecodeMetadata([]byte(v)); e == nil {
			t.Fatalf("accepted %q", v)
		}
	}
}

func TestBatchLimit(t *testing.T) {
	m, f, n, _ := fixture()
	refs := []compiler.Ref{}
	m.Bindings = nil
	for i := 0; i < 17; i++ {
		ref := compiler.Ref{Source: "opencloud", ID: fmt.Sprintf("doc%d", i), Revision: "r1"}
		meta := Metadata{ETag: `"r1"`, FileID: ref.ID, SHA256: resolver.Hash(strings.Repeat("x", compiler.MaxContentBytes)), Size: compiler.MaxContentBytes}
		m.Bindings = append(m.Bindings, Binding{Ref: ref, RelativePath: ref.ID + ".md", Expected: meta})
		refs = append(refs, ref)
	}
	a := build(t, m, f, n)
	if _, e := a.Fetch(context.Background(), "w", "p", refs); e == nil || f.calls != 0 {
		t.Fatal("batch byte limit")
	}
}
