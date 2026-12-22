//go:build linux

package keystore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func open(t *testing.T) (*Store, string, []byte) {
	t.Helper()
	d, w := t.TempDir(), make([]byte, 32)
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := rand.Read(w); e != nil {
		t.Fatal(e)
	}
	s, e := Open(d, w)
	if e != nil {
		t.Fatal(e)
	}
	return s, d, w
}

func TestGenerateSignReopenDestroy(t *testing.T) {
	s, d, w := open(t)
	pub, e := s.Generate(Catalog)
	if e != nil {
		t.Fatal(e)
	}
	again, e := Open(d, w)
	if e != nil {
		t.Fatal(e)
	}
	key, e := again.Signer(Catalog, ID(pub))
	if e != nil || !ed25519.Verify(pub, []byte("m"), ed25519.Sign(key, []byte("m"))) {
		t.Fatal("reopened key does not sign", e)
	}
	raw, e := os.ReadFile(filepath.Join(d, ID(pub)+".key"))
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, key.Seed()) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(key.Seed()))) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(key))) {
		t.Fatal("private key stored in the clear")
	}
	if s.Destroy(Agent, ID(pub)) == nil {
		t.Fatal("destroyed under the wrong role")
	}
	if e = s.Destroy(Catalog, ID(pub)); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Signer(Catalog, ID(pub)); e != ErrKey {
		t.Fatal("destroyed key still usable")
	}
}

func TestRefusals(t *testing.T) {
	s, d, w := open(t)
	pub, e := s.Generate(Catalog)
	if e != nil {
		t.Fatal(e)
	}
	other, e := s.Generate(Agent)
	if e != nil {
		t.Fatal(e)
	}
	id := ID(pub)
	path := filepath.Join(d, id+".key")
	good, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if k, e := s.Signer(Agent, id); e != ErrKey || k != nil {
		t.Fatal("role ignored")
	}
	for _, bad := range []string{"", "../" + id, id[:63], "A" + id[1:]} {
		if _, e := s.Signer(Catalog, bad); e != ErrKey {
			t.Fatalf("accepted id %q", bad)
		}
	}
	wrong := append([]byte(nil), w...)
	wrong[0] ^= 1
	x, e := Open(d, wrong)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = x.Signer(Catalog, id); e != ErrKey {
		t.Fatal("wrong wrapping key accepted")
	}
	for name, edit := range map[string]func(f *file){
		"role":       func(f *file) { f.Role = Agent },
		"public":     func(f *file) { f.Public = other },
		"version":    func(f *file) { f.Version = 2 },
		"ciphertext": func(f *file) { f.Sealed[len(f.Sealed)-1] ^= 1 },
		"nonce":      func(f *file) { f.Sealed[0] ^= 1 },
		"short":      func(f *file) { f.Sealed = f.Sealed[1:] },
	} {
		var f file
		if e := json.Unmarshal(good, &f); e != nil {
			t.Fatal(e)
		}
		edit(&f)
		b, _ := json.Marshal(f)
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		// A relabelled file must not work under either role.
		for _, r := range []Role{Catalog, Agent} {
			if _, e := s.Signer(r, id); e != ErrKey {
				t.Errorf("%s edit accepted as %s", name, r)
			}
		}
	}
	if e = os.WriteFile(path, good, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0640); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Signer(Catalog, id); e != ErrKey {
		t.Fatal("shared key file accepted")
	}
	if _, e = s.Generate("admin"); e != ErrKey {
		t.Fatal("unknown role")
	}
	if _, e = Open(d, w[:16]); e != ErrKey {
		t.Fatal("short wrapping key")
	}
	if e = os.Chmod(d, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(d, w); e != ErrKey {
		t.Fatal("shared directory")
	}
	var zero *Store
	if _, e = zero.Generate(Agent); e != ErrKey {
		t.Fatal("zero store")
	}
}
