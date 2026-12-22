//go:build linux

// Package keystore keeps Ed25519 signing keys encrypted on disk. The caller
// supplies the 256-bit wrapping key from outside this directory, for example a
// service credential. Without it the files reveal roles and public keys only.
package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/GoreeCloud/context/internal/statefile"
	"github.com/GoreeCloud/context/internal/strictjson"
)

var ErrKey = errors.New("signing key unavailable")

const maxFile = 4096

type Role string

// Each key has exactly one role. Keep the root key's store offline.
const (
	Root        Role = "root"
	Catalog     Role = "catalog"
	Acquisition Role = "acquisition"
	Authority   Role = "authority"
	Agent       Role = "agent"
)

func (r Role) Valid() bool {
	switch r {
	case Root, Catalog, Acquisition, Authority, Agent:
		return true
	}
	return false
}

// ID is the SHA-256 of the raw public key, so an ID cannot name another key.
func ID(public ed25519.PublicKey) string {
	h := sha256.Sum256(public)
	return hex.EncodeToString(h[:])
}

type file struct {
	Version int    `json:"version"`
	Role    Role   `json:"role"`
	Public  []byte `json:"public"`
	Sealed  []byte `json:"sealed"` // Nonce followed by the sealed seed.
}

type Store struct {
	dir  string
	aead cipher.AEAD
}

func Open(dir string, wrapping []byte) (*Store, error) {
	if len(wrapping) != 32 || !statefile.Dir(dir) {
		return nil, ErrKey
	}
	b, e := aes.NewCipher(wrapping)
	if e != nil {
		return nil, ErrKey
	}
	a, e := cipher.NewGCM(b)
	if e != nil {
		return nil, ErrKey
	}
	return &Store{dir: dir, aead: a}, nil
}

func idOK(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == sha256.Size && hex.EncodeToString(b) == id
}

// associated binds the sealed seed to its role and public key.
func associated(role Role, id string) []byte {
	return []byte("goreecloud-context/key/v1\x00" + string(role) + "\x00" + id)
}

// Generate creates a key and returns its public half. Existing keys are never
// replaced.
func (s *Store) Generate(role Role) (ed25519.PublicKey, error) {
	if s == nil || s.aead == nil || !role.Valid() {
		return nil, ErrKey
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return nil, ErrKey
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return nil, ErrKey
	}
	id := ID(pub)
	raw, e := json.Marshal(file{Version: 1, Role: role, Public: pub, Sealed: s.aead.Seal(nonce, nonce, key.Seed(), associated(role, id))})
	if e != nil || statefile.Write(s.dir, id+".key", raw, true) != nil {
		return nil, ErrKey
	}
	return pub, nil
}

// Signer returns a private key only for the role it was created for.
func (s *Store) Signer(role Role, id string) (ed25519.PrivateKey, error) {
	if s == nil || s.aead == nil || !role.Valid() || !idOK(id) {
		return nil, ErrKey
	}
	raw, e := statefile.Read(s.dir, id+".key", maxFile)
	if e != nil {
		return nil, ErrKey
	}
	var f file
	if strictjson.Decode(raw, &f) != nil || f.Version != 1 || f.Role != role || len(f.Public) != ed25519.PublicKeySize || ID(f.Public) != id || len(f.Sealed) != s.aead.NonceSize()+ed25519.SeedSize+s.aead.Overhead() {
		return nil, ErrKey
	}
	n := s.aead.NonceSize()
	seed, e := s.aead.Open(nil, f.Sealed[:n], f.Sealed[n:], associated(role, id))
	if e != nil {
		return nil, ErrKey
	}
	key := ed25519.NewKeyFromSeed(seed)
	if ID(key.Public().(ed25519.PublicKey)) != id {
		return nil, ErrKey
	}
	return key, nil
}

// Holds reports whether this store can unlock at least one key of a role.
func (s *Store) Holds(role Role) bool {
	if s == nil {
		return false
	}
	files, e := os.ReadDir(s.dir)
	if e != nil {
		return false
	}
	for _, f := range files {
		if id, ok := strings.CutSuffix(f.Name(), ".key"); ok {
			if _, e := s.Signer(role, id); e == nil {
				return true
			}
		}
	}
	return false
}

// Destroy removes a retired key file. Storage-level copies and backups are the
// operator's responsibility.
func (s *Store) Destroy(role Role, id string) error {
	if _, e := s.Signer(role, id); e != nil {
		return ErrKey
	}
	if statefile.Remove(s.dir, id+".key") != nil {
		return ErrKey
	}
	return nil
}
