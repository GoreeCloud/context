package catalogstore

import (
	"crypto/ed25519"
	"crypto/rand"
	"github.com/GoreeCloud/context/internal/trust"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestStore(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	a, e := trust.SignCatalog(key, []byte(`{"example":1}`))
	if e != nil {
		t.Fatal(e)
	}
	b, e := trust.SignCatalog(key, []byte(`{"example":2}`))
	if e != nil {
		t.Fatal(e)
	}
	if Save(d, a) != nil {
		t.Fatal("save")
	}
	got, e := Load(d, trust.Digest(a.Payload))
	if e != nil || !reflect.DeepEqual(got, a) {
		t.Fatal("readback", e)
	}
	if Save(d, b) != nil {
		t.Fatal("replace")
	}
	if _, e = Load(d, trust.Digest(a.Payload)); e == nil {
		t.Fatal("old pin accepted")
	}
	got, e = Load(d, trust.Digest(b.Payload))
	if e != nil || !reflect.DeepEqual(got, b) {
		t.Fatal("replace readback")
	}
	if e = os.WriteFile(filepath.Join(d, "catalog.json"), []byte("invalid"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(d, trust.Digest(b.Payload)); e == nil {
		t.Fatal("corruption accepted")
	}
	if e = os.Chmod(d, 0755); e != nil {
		t.Fatal(e)
	}
	if Save(d, b) == nil {
		t.Fatal("public dir accepted")
	}
}
func TestSymlink(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	target := filepath.Join(d, "target")
	if e := os.WriteFile(target, []byte("unchanged"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(target, filepath.Join(d, "catalog.json")); e != nil {
		t.Fatal(e)
	}
	if _, e := Load(d, "bad"); e == nil {
		t.Fatal("symlink accepted")
	}
}

// The envelope is valid, so only the file checks can refuse it.
func TestFileChecks(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	a, e := trust.SignCatalog(key, []byte(`{"example":1}`))
	if e != nil {
		t.Fatal(e)
	}
	digest, path := trust.Digest(a.Payload), filepath.Join(d, "catalog.json")
	if e = Save(d, a); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(d, digest); e == nil {
		t.Fatal("shared file accepted")
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(d, digest); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, filepath.Join(d, "moved")); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(filepath.Join(d, "moved"), path); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(d, digest); e == nil {
		t.Fatal("symlink accepted")
	}
}
