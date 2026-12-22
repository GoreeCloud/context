// Package trust verifies offline, separately signed catalog and request bytes.
// The operator configures keys and the current catalog digest independently.
// It is not an Identity implementation, network protocol, or production PKI.
package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/strictjson"
)

const MaxPayload = 2 * 1024 * 1024
const MaxReplayEntries = 4096

var ErrDenied = errors.New("trusted context unavailable")

type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}
type CatalogPayload struct {
	Audience  string           `json:"audience"`
	IssuedAt  int64            `json:"issued_at"`
	ExpiresAt int64            `json:"expires_at"`
	Catalog   resolver.Catalog `json:"catalog"`
}
type RequestPayload struct {
	Audience      string           `json:"audience"`
	CatalogDigest string           `json:"catalog_digest"`
	Nonce         string           `json:"nonce"`
	IssuedAt      int64            `json:"issued_at"`
	ExpiresAt     int64            `json:"expires_at"`
	Request       resolver.Request `json:"request"`
}
type Config struct {
	Audience             string
	CatalogKey           ed25519.PublicKey
	AgentKey             ed25519.PublicKey
	Principal            string
	CurrentCatalogDigest string
}
type ReplayGuard interface {
	Consume(scope, nonce string, expiry, now int64) error
}

type Verifier struct {
	guard ReplayGuard
	cfg   Config
	mu    sync.Mutex
	used  map[string]int64
}

func Digest(raw []byte) string { v := sha256.Sum256(raw); return hex.EncodeToString(v[:]) }
func identifier(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' || r == ':') {
			return false
		}
	}
	return true
}
func hexDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func NewWithReplay(c Config, guard ReplayGuard) (*Verifier, error) {
	if guard == nil {
		return nil, ErrDenied
	}
	v, e := New(c)
	if e != nil {
		return nil, e
	}
	v.guard = guard
	return v, nil
}

func New(c Config) (*Verifier, error) {
	if !identifier(c.Audience) || !identifier(c.Principal) || !hexDigest(c.CurrentCatalogDigest) || len(c.CatalogKey) != ed25519.PublicKeySize || len(c.AgentKey) != ed25519.PublicKeySize || c.CatalogKey.Equal(c.AgentKey) {
		return nil, ErrDenied
	}
	c.CatalogKey = append(ed25519.PublicKey(nil), c.CatalogKey...)
	c.AgentKey = append(ed25519.PublicKey(nil), c.AgentKey...)
	return &Verifier{cfg: c, used: map[string]int64{}}, nil
}

// Domain separation prevents a request signature from authorizing a catalog.
func message(domain string, payload []byte) []byte {
	return append([]byte("goreecloud-context/v1/"+domain+"\x00"), payload...)
}
func verify(key ed25519.PublicKey, domain string, e Envelope, out any) bool {
	return len(e.Payload) > 0 && len(e.Payload) <= MaxPayload && len(e.Signature) == ed25519.SignatureSize && ed25519.Verify(key, message(domain, e.Payload), e.Signature) && strictjson.Decode(e.Payload, out) == nil
}

// SignCatalog and SignRequest are local issuer helpers. Never persist private keys here.
func sign(key ed25519.PrivateKey, domain string, raw []byte) (Envelope, error) {
	if len(key) != ed25519.PrivateKeySize || len(raw) == 0 || len(raw) > MaxPayload {
		return Envelope{}, ErrDenied
	}
	return Envelope{Payload: append([]byte(nil), raw...), Signature: ed25519.Sign(key, message(domain, raw))}, nil
}
func SignCatalog(key ed25519.PrivateKey, raw []byte) (Envelope, error) {
	return sign(key, "catalog", raw)
}
func SignRequest(key ed25519.PrivateKey, raw []byte) (Envelope, error) {
	return sign(key, "request", raw)
}
func window(now, issued, expiry, ttl int64) bool {
	return issued > 0 && issued <= now && expiry > now && expiry > issued && expiry-issued <= ttl
}

// Compile verifies exact signed bytes, identity binding, audience, current
// digest and validity windows. A nonce is consumed once a package is returned.
// The replay guard is process-local; restart-safe protection remains pending.
func (v *Verifier) Compile(catalog, request Envelope, snapshots []resolver.Snapshot, now time.Time) (compiler.Package, error) {
	empty := compiler.Package{}
	if v == nil || now.IsZero() || len(v.cfg.CatalogKey) != ed25519.PublicKeySize || len(v.cfg.AgentKey) != ed25519.PublicKeySize || v.used == nil {
		return empty, ErrDenied
	}
	var c CatalogPayload
	var r RequestPayload
	n := now.Unix()
	if !verify(v.cfg.CatalogKey, "catalog", catalog, &c) || Digest(catalog.Payload) != v.cfg.CurrentCatalogDigest || c.Audience != v.cfg.Audience || !window(n, c.IssuedAt, c.ExpiresAt, 3600) {
		return empty, ErrDenied
	}
	if !verify(v.cfg.AgentKey, "request", request, &r) || r.Audience != v.cfg.Audience || r.CatalogDigest != v.cfg.CurrentCatalogDigest || r.Request.Principal != v.cfg.Principal || !hexDigest(r.Nonce) || !window(n, r.IssuedAt, r.ExpiresAt, 300) || r.ExpiresAt > c.ExpiresAt {
		return empty, ErrDenied
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, exp := range v.used {
		if exp <= n {
			delete(v.used, k)
		}
	}
	if _, ok := v.used[r.Nonce]; ok || len(v.used) >= MaxReplayEntries {
		return empty, ErrDenied
	}
	out, e := resolver.CompileComplete(c.Catalog, r.Request, snapshots, now)
	if e != nil {
		return empty, ErrDenied
	}
	if v.guard != nil {
		scope := Digest([]byte(v.cfg.Audience + "\x00" + v.cfg.Principal + "\x00" + hex.EncodeToString(v.cfg.AgentKey)))
		if v.guard.Consume(scope, r.Nonce, r.ExpiresAt, n) != nil {
			return empty, ErrDenied
		}
	}
	v.used[r.Nonce] = r.ExpiresAt
	return out, nil
}
