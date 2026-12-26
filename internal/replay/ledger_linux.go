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

	"github.com/GoreeCloud/context/internal/statefile"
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

func hash(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func valid(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func (l *Ledger) lock() (func(), error) {
	if l == nil {
		return nil, ErrDenied
	}
	unlock, e := statefile.Lock(l.dir, "replay.lock")
	if e != nil {
		return nil, ErrDenied
	}
	return unlock, nil
}
func (l *Ledger) write(s state) error {
	b, e := json.Marshal(s)
	if e != nil || len(b) > maxBytes || statefile.Write(l.dir, "replay.json", b, false) != nil {
		return ErrDenied
	}
	return nil
}
func (l *Ledger) read() (state, error) {
	var s state
	b, e := statefile.Read(l.dir, "replay.json", maxBytes)
	if e != nil || strictjson.Decode(b, &s) != nil || s.HighWater <= 0 || s.Entries == nil || len(s.Entries) > limit {
		return state{}, ErrDenied
	}
	for k, v := range s.Entries {
		if !valid(k) || v <= s.HighWater || v-s.HighWater > 300 {
			return state{}, ErrDenied
		}
	}
	return s, nil
}

// now returns the state and the time. The caller holds the lock. The clock is
// read only then: with a time from before, a request that waited or took long
// would look like a clock that was set back as soon as another one was faster.
func (l *Ledger) now(expiry int64, clock func() int64) (state, int64, error) {
	s, e := l.read()
	if e != nil {
		return state{}, 0, e
	}
	now := clock()
	if now <= 0 || now < s.HighWater || expiry <= now || expiry-now > 300 {
		return state{}, 0, ErrDenied
	}
	return s, now, nil
}

// Init is an explicit administrative operation for a fresh directory, never
// automatic recovery. Existing ledger state is not overwritten.
func Init(dir string, now int64) (*Ledger, error) {
	l := &Ledger{dir: dir}
	unlock, e := l.lock()
	if e != nil {
		return nil, e
	}
	defer unlock()
	if now <= 0 {
		return nil, ErrDenied
	}
	if statefile.Exists(dir, "replay.json") {
		return nil, ErrDenied
	}
	if e = l.write(state{HighWater: now, Entries: map[string]int64{}}); e != nil {
		return nil, e
	}
	return l, nil
}
func Open(dir string) (*Ledger, error) {
	l := &Ledger{dir: dir}
	unlock, e := l.lock()
	if e != nil {
		return nil, e
	}
	defer unlock()
	if _, e = l.read(); e != nil {
		return nil, e
	}
	return l, nil
}

// Check reports whether a nonce could still be consumed, without recording it.
// Callers use it to refuse replays before doing work. Only Consume is decisive.
func (l *Ledger) Check(scope, nonce string, expiry int64, clock func() int64) error {
	if !valid(scope) || !valid(nonce) || clock == nil {
		return ErrDenied
	}
	unlock, e := l.lock()
	if e != nil {
		return e
	}
	defer unlock()
	s, _, e := l.now(expiry, clock)
	if e != nil {
		return ErrDenied
	}
	if _, ok := s.Entries[hash(scope+":"+nonce)]; ok {
		return ErrDenied
	}
	return nil
}

// Consume durably records a nonce before a caller can disclose a package.
// State loss or corrupt data fails closed. Backup rollback is not detectable.
func (l *Ledger) Consume(scope, nonce string, expiry int64, clock func() int64) error {
	if !valid(scope) || !valid(nonce) || clock == nil {
		return ErrDenied
	}
	unlock, e := l.lock()
	if e != nil {
		return e
	}
	defer unlock()
	s, now, e := l.now(expiry, clock)
	if e != nil {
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
