package recordstore

import (
	"bytes"
	"crypto/rand"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"os"
	"testing"
)

func TestEncryptedRecord(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	key := make([]byte, 32)
	if _, e := rand.Read(key); e != nil {
		t.Fatal(e)
	}
	s, e := New(d, key)
	if e != nil {
		t.Fatal(e)
	}
	scope := Scope{"w", "p", compiler.Ref{Source: "docs", ID: "one", Revision: "r1"}}
	content := "synthetic test document"
	digest := resolver.Hash(content)
	if e = s.Put(scope, content, digest); e != nil {
		t.Fatal(e)
	}
	if e = s.Put(scope, content, digest); e != nil {
		t.Fatal("idempotence", e)
	}
	if s.Put(scope, "changed", resolver.Hash("changed")) == nil {
		t.Fatal("revision overwritten")
	}
	other, e := New(d, key)
	if e != nil {
		t.Fatal(e)
	}
	got, e := other.Get(scope, digest)
	if e != nil || got.Content != content {
		t.Fatal("restart readback", e)
	}
	path, _, e := s.path(scope)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil || bytes.Contains(raw, []byte(content)) {
		t.Fatal("plaintext")
	}
	if _, e = s.Get(scope, resolver.Hash("wrong")); e == nil {
		t.Fatal("wrong digest")
	}
	wrong := append([]byte(nil), key...)
	wrong[0] ^= 1
	bad, e := New(d, wrong)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = bad.Get(scope, digest); e == nil {
		t.Fatal("wrong key")
	}
	swapped := scope
	swapped.Workspace = "other"
	path2, _, e := s.path(swapped)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path2, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(swapped, digest); e == nil {
		t.Fatal("scope substitution")
	}
	raw[len(raw)-1] ^= 1
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(scope, digest); e == nil {
		t.Fatal("tampering accepted")
	}
}
func TestBounds(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	if _, e := New(d, []byte("bad")); e == nil {
		t.Fatal("bad key")
	}
	s, e := New(d, make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	scope := Scope{"w", "p", compiler.Ref{Source: "docs", ID: "../outside", Revision: "r1"}}
	if s.Put(scope, "x", resolver.Hash("x")) == nil {
		t.Fatal("invalid scope")
	}
	os.Chmod(d, 0755)
	if _, e := New(d, make([]byte, 32)); e == nil {
		t.Fatal("public dir")
	}
}

func TestDigestAndFileChecks(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	s, e := New(d, make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	scope := Scope{"w", "p", compiler.Ref{Source: "docs", ID: "one", Revision: "r1"}}
	path, _, e := s.path(scope)
	if e != nil {
		t.Fatal(e)
	}
	if s.Put(scope, "content", resolver.Hash("other")) == nil {
		t.Fatal("content stored under another digest")
	}
	if _, e = os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("refused write left a record")
	}
	if e = s.Put(scope, "content", resolver.Hash("content")); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(scope, resolver.Hash("content")); e == nil {
		t.Fatal("shared record file accepted")
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, path+".moved"); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(path+".moved", path); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(scope, resolver.Hash("content")); e == nil {
		t.Fatal("symlinked record accepted")
	}
}
