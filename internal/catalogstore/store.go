// Package catalogstore persists signed catalog envelopes in a trusted private
// local directory. It stores no signing keys or intelligence record contents.
// Current digest must come from independent trusted configuration on every read.
package catalogstore

import (
	"encoding/json"
	"errors"
	"github.com/GoreeCloud/context/internal/strictjson"
	"github.com/GoreeCloud/context/internal/trust"
	"io"
	"os"
	"path/filepath"
)

const maxFile = 3 * 1024 * 1024

var ErrStore = errors.New("catalog store unavailable")

func directory(dir string) bool {
	st, e := os.Lstat(dir)
	return e == nil && st.IsDir() && st.Mode().Perm()&0077 == 0
}

// Save writes an opaque signed envelope atomically. Signature verification is
// performed by trust.Verifier before use, not by this storage layer.
// The caller owns the directory and serializes writes.
func Save(dir string, e trust.Envelope) error {
	if !directory(dir) || len(e.Payload) == 0 || len(e.Payload) > trust.MaxPayload || len(e.Signature) != 64 {
		return ErrStore
	}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > maxFile {
		return ErrStore
	}
	f, err := os.CreateTemp(dir, ".catalog-")
	if err != nil {
		return ErrStore
	}
	path := f.Name()
	defer os.Remove(path)
	defer f.Close()
	if _, err = f.Write(raw); err != nil {
		return ErrStore
	}
	if err = f.Sync(); err != nil {
		return ErrStore
	}
	if err = f.Close(); err != nil {
		return ErrStore
	}
	if err = os.Rename(path, filepath.Join(dir, "catalog.json")); err != nil {
		return ErrStore
	}
	d, err := os.Open(dir)
	if err != nil {
		return ErrStore
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrStore
	}
	return nil
}

// Load checks the independently supplied digest and bounded file metadata.
// This is not a substitute for signature verification or rollback-resistant
// trusted configuration. The private directory must not be attacker writable.
func Load(dir, expected string) (trust.Envelope, error) {
	var empty trust.Envelope
	if !directory(dir) {
		return empty, ErrStore
	}
	path := filepath.Join(dir, "catalog.json")
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > maxFile {
		return empty, ErrStore
	}
	f, err := os.Open(path)
	if err != nil {
		return empty, ErrStore
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(raw) > maxFile {
		return empty, ErrStore
	}
	var e trust.Envelope
	if strictjson.Decode(raw, &e) != nil || len(e.Payload) == 0 || len(e.Payload) > trust.MaxPayload || len(e.Signature) != 64 || trust.Digest(e.Payload) != expected {
		return empty, ErrStore
	}
	return e, nil
}
