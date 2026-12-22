//go:build linux

package trust

import (
	"crypto/rand"
	"os"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/recordstore"
	"github.com/GoreeCloud/context/internal/replay"
	"github.com/GoreeCloud/context/internal/resolver"
)

func TestDurableCompilation(t *testing.T) {
	s := fixture(t)
	_, c, r := s.envelopes(t)
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	ledger, e := replay.Init(dir, 1000)
	if e != nil {
		t.Fatal(e)
	}
	records := t.TempDir()
	if e = os.Chmod(records, 0700); e != nil {
		t.Fatal(e)
	}
	key := make([]byte, 32)
	if _, e = rand.Read(key); e != nil {
		t.Fatal(e)
	}
	store, e := recordstore.New(records, key)
	if e != nil {
		t.Fatal(e)
	}
	for _, snap := range s.snapshots {
		scope := recordstore.Scope{Workspace: "w", Project: "p", Ref: snap.Ref}
		if e = store.Put(scope, snap.Content, resolver.Hash(snap.Content)); e != nil {
			t.Fatal(e)
		}
	}
	reopened, e := recordstore.New(records, key)
	if e != nil {
		t.Fatal(e)
	}
	var loaded []resolver.Snapshot
	for _, pin := range s.c.Catalog.Sources[0].Pins {
		snap, e := reopened.Get(recordstore.Scope{Workspace: "w", Project: "p", Ref: pin.Ref}, pin.SHA256)
		if e != nil {
			t.Fatal(e)
		}
		loaded = append(loaded, snap)
	}
	v, e := NewWithReplay(s.cfg, ledger)
	if e != nil {
		t.Fatal(e)
	}
	if p, e := v.Compile(c, r, loaded[:1], time.Unix(1000, 0)); e == nil || len(p.Entries) != 0 {
		t.Fatal("incomplete package")
	}
	p, e := v.Compile(c, r, loaded, time.Unix(1000, 0))
	if e != nil || len(p.Entries) != 2 || p.ContentBytes != 14 {
		t.Fatalf("compile: %+v %v", p, e)
	}
	reopenedLedger, e := replay.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	second, e := NewWithReplay(s.cfg, reopenedLedger)
	if e != nil {
		t.Fatal(e)
	}
	if p, e := second.Compile(c, r, loaded, time.Unix(1001, 0)); e == nil || len(p.Entries) != 0 {
		t.Fatal("restart replay accepted")
	}
	if _, e = NewWithReplay(s.cfg, nil); e == nil {
		t.Fatal("nil guard accepted")
	}
}
