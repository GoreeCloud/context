// Package recordstore is an encrypted, immutable local snapshot prototype.
// The caller supplies a 256-bit key and expected digest from trusted policy.
// Authorization, key management, retention and durable database are external.
package recordstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

var ErrStore = errors.New("record snapshot unavailable")

type Scope struct {
	Workspace string       `json:"workspace"`
	Project   string       `json:"project"`
	Ref       compiler.Ref `json:"ref"`
}
type Store struct {
	dir  string
	aead cipher.AEAD
}

func id(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}
func privateDir(dir string) bool {
	st, e := os.Lstat(dir)
	return e == nil && st.IsDir() && st.Mode().Perm()&0077 == 0
}
func New(dir string, key []byte) (*Store, error) {
	if len(key) != 32 || !privateDir(dir) {
		return nil, ErrStore
	}
	c, e := aes.NewCipher(key)
	if e != nil {
		return nil, ErrStore
	}
	a, e := cipher.NewGCM(c)
	if e != nil {
		return nil, ErrStore
	}
	return &Store{dir: dir, aead: a}, nil
}
func (s *Store) path(scope Scope) (string, []byte, error) {
	if s == nil || s.aead == nil || !privateDir(s.dir) || !id(scope.Workspace) || !id(scope.Project) || !id(scope.Ref.Source) || !id(scope.Ref.ID) || !id(scope.Ref.Revision) {
		return "", nil, ErrStore
	}
	b, e := json.Marshal(scope)
	if e != nil {
		return "", nil, ErrStore
	}
	aad := append([]byte("goreecloud-context/record/v1\x00"), b...)
	h := sha256.Sum256(aad)
	return filepath.Join(s.dir, hex.EncodeToString(h[:])+".snapshot"), aad, nil
}

// Put creates immutable content for an exact scoped revision. Repeated
// identical writes are idempotent; conflicting content is rejected.
func (s *Store) Put(scope Scope, content, expected string) error {
	path, aad, e := s.path(scope)
	if e != nil || len(content) == 0 || len(content) > compiler.MaxContentBytes || !utf8.ValidString(content) || resolver.Hash(content) != expected {
		return ErrStore
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return ErrStore
	}
	raw := s.aead.Seal(nonce, nonce, []byte(content), aad)
	f, e := os.CreateTemp(s.dir, ".snapshot-")
	if e != nil {
		return ErrStore
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if _, e = f.Write(raw); e != nil || f.Sync() != nil || f.Close() != nil {
		return ErrStore
	}
	if e = os.Link(name, path); e != nil {
		if os.IsExist(e) {
			if got, err := s.Get(scope, expected); err == nil && got.Content == content {
				return nil
			}
		}
		return ErrStore
	}
	d, e := os.Open(s.dir)
	if e != nil {
		return ErrStore
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrStore
	}
	return nil
}
func (s *Store) Get(scope Scope, expected string) (resolver.Snapshot, error) {
	var empty resolver.Snapshot
	path, aad, e := s.path(scope)
	if e != nil {
		return empty, e
	}
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return empty, ErrStore
	}
	f, e := os.Open(path)
	if e != nil {
		return empty, ErrStore
	}
	defer f.Close()
	fs, e := f.Stat()
	if e != nil || !os.SameFile(st, fs) || !fs.Mode().IsRegular() || fs.Mode().Perm()&0077 != 0 {
		return empty, ErrStore
	}
	max := compiler.MaxContentBytes + s.aead.NonceSize() + s.aead.Overhead()
	raw, e := io.ReadAll(io.LimitReader(f, int64(max+1)))
	if e != nil || len(raw) > max || len(raw) < s.aead.NonceSize()+s.aead.Overhead() {
		return empty, ErrStore
	}
	n := s.aead.NonceSize()
	b, e := s.aead.Open(nil, raw[:n], raw[n:], aad)
	if e != nil || !utf8.Valid(b) || resolver.Hash(string(b)) != expected {
		return empty, ErrStore
	}
	return resolver.Snapshot{Ref: scope.Ref, Content: string(b)}, nil
}
