//go:build linux

// Package replay implements a single-host, Linux development replay ledger.
// It assumes an operator-owned private directory and a trusted wall clock.
// It is not a distributed replay service or rollback-resistant database.
package replay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/GoreeCloud/context/internal/strictjson"
)

const limit = 4096
const maxBytes = 512 * 1024

var ErrDenied = errors.New("replay ledger unavailable")

type Ledger struct{ dir string }
type state struct {
	HighWater int64            `json:"high_water"`
	Entries   map[string]int64 `json:"entries"`
}

func privateDir(dir string) bool {
	st, e := os.Lstat(dir)
	return e == nil && st.IsDir() && st.Mode().Perm()&0077 == 0
}
func hash(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func valid(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func privateFile(f *os.File) bool {
	st, e := f.Stat()
	return e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0077 == 0
}
func (l *Ledger) lock() (*os.File, error) {
	if l == nil || !privateDir(l.dir) {
		return nil, ErrDenied
	}
	f, e := os.OpenFile(filepath.Join(l.dir, "replay.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, ErrDenied
	}
	if !privateFile(f) || syscall.Flock(int(f.Fd()), syscall.LOCK_EX) != nil {
		f.Close()
		return nil, ErrDenied
	}
	return f, nil
}
func unlock(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }
func (l *Ledger) write(s state) error {
	b, e := json.Marshal(s)
	if e != nil || len(b) > maxBytes {
		return ErrDenied
	}
	f, e := os.CreateTemp(l.dir, ".replay-")
	if e != nil {
		return ErrDenied
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return ErrDenied
	}
	if f.Sync() != nil || f.Close() != nil {
		return ErrDenied
	}
	if os.Rename(name, filepath.Join(l.dir, "replay.json")) != nil {
		return ErrDenied
	}
	d, e := os.Open(l.dir)
	if e != nil {
		return ErrDenied
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrDenied
	}
	return nil
}
func (l *Ledger) read() (state, error) {
	var s state
	f, e := os.OpenFile(filepath.Join(l.dir, "replay.json"), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return s, ErrDenied
	}
	defer f.Close()
	if !privateFile(f) {
		return s, ErrDenied
	}
	b, e := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if e != nil || len(b) > maxBytes || strictjson.Decode(b, &s) != nil || s.HighWater <= 0 || s.Entries == nil || len(s.Entries) > limit {
		return state{}, ErrDenied
	}
	for k, v := range s.Entries {
		if !valid(k) || v <= s.HighWater || v-s.HighWater > 300 {
			return state{}, ErrDenied
		}
	}
	return s, nil
}

// Init is an explicit administrative operation for a fresh directory, never
// automatic recovery. Existing ledger state is not overwritten.
func Init(dir string, now int64) (*Ledger, error) {
	l := &Ledger{dir: dir}
	f, e := l.lock()
	if e != nil {
		return nil, e
	}
	defer unlock(f)
	if now <= 0 {
		return nil, ErrDenied
	}
	if _, e = os.Lstat(filepath.Join(dir, "replay.json")); !os.IsNotExist(e) {
		return nil, ErrDenied
	}
	if e = l.write(state{HighWater: now, Entries: map[string]int64{}}); e != nil {
		return nil, e
	}
	return l, nil
}
func Open(dir string) (*Ledger, error) {
	l := &Ledger{dir: dir}
	f, e := l.lock()
	if e != nil {
		return nil, e
	}
	defer unlock(f)
	if _, e = l.read(); e != nil {
		return nil, e
	}
	return l, nil
}

// Check reports whether a nonce could still be consumed, without recording it.
// Callers use it to refuse replays before doing work. Only Consume is decisive.
func (l *Ledger) Check(scope, nonce string, expiry, now int64) error {
	if !valid(scope) || !valid(nonce) || now <= 0 || expiry <= now || expiry-now > 300 {
		return ErrDenied
	}
	f, e := l.lock()
	if e != nil {
		return e
	}
	defer unlock(f)
	s, e := l.read()
	if e != nil || now < s.HighWater {
		return ErrDenied
	}
	if _, ok := s.Entries[hash(scope+":"+nonce)]; ok {
		return ErrDenied
	}
	return nil
}

// Consume durably records a nonce before a caller can disclose a package.
// State loss or corrupt data fails closed. Backup rollback is not detectable.
func (l *Ledger) Consume(scope, nonce string, expiry, now int64) error {
	if !valid(scope) || !valid(nonce) || now <= 0 || expiry <= now || expiry-now > 300 {
		return ErrDenied
	}
	f, e := l.lock()
	if e != nil {
		return e
	}
	defer unlock(f)
	s, e := l.read()
	if e != nil || now < s.HighWater {
		return ErrDenied
	}
	for k, v := range s.Entries {
		if v <= now {
			delete(s.Entries, k)
		}
	}
	k := hash(scope + ":" + nonce)
	if _, ok := s.Entries[k]; ok || len(s.Entries) >= limit {
		return ErrDenied
	}
	s.HighWater = now
	s.Entries[k] = expiry
	return l.write(s)
}
