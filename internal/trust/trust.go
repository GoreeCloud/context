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
	"github.com/GoreeCloud/context/internal/source"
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

// AnswerPayload binds a package to one request, and so to one question, one asker
// and one moment. Without the binding, an old answer could be passed off as new.
type AnswerPayload struct {
	Audience      string           `json:"audience"`
	CatalogDigest string           `json:"catalog_digest"`
	RequestDigest string           `json:"request_digest"`
	Package       compiler.Package `json:"package"`
}

// AcquisitionPayload authorizes reading exact source revisions for one catalog.
// The manifest carries its own short lease.
type AcquisitionPayload struct {
	Audience      string          `json:"audience"`
	CatalogDigest string          `json:"catalog_digest"`
	Manifest      source.Manifest `json:"manifest"`
}

// AcquisitionKey is optional. When set it must differ from the other keys, so
// neither an agent nor a manifest refresher can act as the catalog issuer.
type Config struct {
	Audience             string
	CatalogKey           ed25519.PublicKey
	AgentKey             ed25519.PublicKey
	AcquisitionKey       ed25519.PublicKey
	Principal            string
	CurrentCatalogDigest string
}

// ReplayGuard remembers used requests. It reads the clock itself, when it is the
// request's turn.
type ReplayGuard interface {
	Check(scope, nonce string, expiry int64, clock func() int64) error
	Consume(scope, nonce string, expiry int64, clock func() int64) error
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
	if len(c.AcquisitionKey) != 0 && (len(c.AcquisitionKey) != ed25519.PublicKeySize || c.AcquisitionKey.Equal(c.CatalogKey) || c.AcquisitionKey.Equal(c.AgentKey)) {
		return nil, ErrDenied
	}
	c.AcquisitionKey = append(ed25519.PublicKey(nil), c.AcquisitionKey...)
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

// SignCatalog, SignRequest and SignAcquisition are local issuer helpers. Never persist private keys here.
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
func SignAcquisition(key ed25519.PrivateKey, raw []byte) (Envelope, error) {
	return sign(key, "acquisition", raw)
}

// SignAuthority and VerifyAuthority cover instruction classifications. They are
// consumed by the catalog issuer, never by the request verifier.
func SignAuthority(key ed25519.PrivateKey, raw []byte) (Envelope, error) {
	return sign(key, "authority", raw)
}
func VerifyAuthority(key ed25519.PublicKey, e Envelope, out any) error {
	if len(key) != ed25519.PublicKeySize || !verify(key, "authority", e, out) {
		return ErrDenied
	}
	return nil
}

// SignKeySet, SignHead and their verifiers cover the documents that say which
// keys and which catalog are current. See package anchor.
func SignKeySet(key ed25519.PrivateKey, raw []byte) (Envelope, error) {
	return sign(key, "keyset", raw)
}
func VerifyKeySet(key ed25519.PublicKey, e Envelope, out any) error {
	if len(key) != ed25519.PublicKeySize || !verify(key, "keyset", e, out) {
		return ErrDenied
	}
	return nil
}
func SignHead(key ed25519.PrivateKey, raw []byte) (Envelope, error) {
	return sign(key, "head", raw)
}
func VerifyHead(key ed25519.PublicKey, e Envelope, out any) error {
	if len(key) != ed25519.PublicKeySize || !verify(key, "head", e, out) {
		return ErrDenied
	}
	return nil
}

// SignAnswer and VerifyAnswer cover what the service sends back. The caller of
// VerifyAnswer must compare the payload with its own request.
func SignAnswer(key ed25519.PrivateKey, raw []byte) (Envelope, error) {
	return sign(key, "answer", raw)
}
func VerifyAnswer(key ed25519.PublicKey, e Envelope, out any) error {
	if len(key) != ed25519.PublicKeySize || !verify(key, "answer", e, out) {
		return ErrDenied
	}
	return nil
}

// SignKeyRequest and VerifyKeyRequest let the holder of a new key ask for it to
// be trusted. The signature proves possession. It is not an approval.
func SignKeyRequest(key ed25519.PrivateKey, raw []byte) (Envelope, error) {
	return sign(key, "keyrequest", raw)
}
func VerifyKeyRequest(key ed25519.PublicKey, e Envelope, out any) error {
	if len(key) != ed25519.PublicKeySize || !verify(key, "keyrequest", e, out) {
		return ErrDenied
	}
	return nil
}

// CheckPublication verifies a catalog and its source lists against the current
// keys and digest, before a service stores them. No request is involved, so it
// authorizes nothing.
func CheckPublication(c Config, catalog Envelope, lists []Envelope, now time.Time) error {
	var p CatalogPayload
	if now.IsZero() || len(c.CatalogKey) != ed25519.PublicKeySize || !verify(c.CatalogKey, "catalog", catalog, &p) || Digest(catalog.Payload) != c.CurrentCatalogDigest || p.Audience != c.Audience || !window(now.Unix(), p.IssuedAt, p.ExpiresAt, 3600) || len(lists) != len(p.Catalog.Sources) {
		return ErrDenied
	}
	v := &Verifier{cfg: c}
	seen := map[string]bool{}
	for _, l := range lists {
		m, e := v.Acquisition(l, now)
		if e != nil || m.Workspace != p.Catalog.Workspace || m.Project != p.Catalog.Project || seen[m.Source] {
			return ErrDenied
		}
		seen[m.Source] = true
	}
	for _, s := range p.Catalog.Sources {
		if !seen[s.ID] {
			return ErrDenied
		}
	}
	return nil
}

// RequestSignedBy selects among an agent's keys during rotation. It is not
// authorization; Compile and Plan still perform every check.
func RequestSignedBy(key ed25519.PublicKey, e Envelope) bool {
	var r RequestPayload
	return len(key) == ed25519.PublicKeySize && verify(key, "request", e, &r)
}
func window(now, issued, expiry, ttl int64) bool {
	return issued > 0 && issued <= now && expiry > now && expiry > issued && expiry-issued <= ttl
}

// open verifies both envelopes and their mutual binding. No nonce is consumed.
func (v *Verifier) open(catalog, request Envelope, now time.Time) (CatalogPayload, RequestPayload, error) {
	var c CatalogPayload
	var r RequestPayload
	deny := func() (CatalogPayload, RequestPayload, error) { return CatalogPayload{}, RequestPayload{}, ErrDenied }
	if v == nil || now.IsZero() || len(v.cfg.CatalogKey) != ed25519.PublicKeySize || len(v.cfg.AgentKey) != ed25519.PublicKeySize || v.used == nil {
		return deny()
	}
	n := now.Unix()
	if !verify(v.cfg.CatalogKey, "catalog", catalog, &c) || Digest(catalog.Payload) != v.cfg.CurrentCatalogDigest || c.Audience != v.cfg.Audience || !window(n, c.IssuedAt, c.ExpiresAt, 3600) {
		return deny()
	}
	if !verify(v.cfg.AgentKey, "request", request, &r) || r.Audience != v.cfg.Audience || r.CatalogDigest != v.cfg.CurrentCatalogDigest || r.Request.Principal != v.cfg.Principal || !hexDigest(r.Nonce) || !window(n, r.IssuedAt, r.ExpiresAt, 300) || r.ExpiresAt > c.ExpiresAt {
		return deny()
	}
	return c, r, nil
}

func (v *Verifier) scope() string {
	return Digest([]byte(v.cfg.Audience + "\x00" + v.cfg.Principal + "\x00" + hex.EncodeToString(v.cfg.AgentKey)))
}

// unused reports whether a nonce is still available. The caller holds v.mu.
func (v *Verifier) unused(nonce string, n int64) bool {
	for k, exp := range v.used {
		if exp <= n {
			delete(v.used, k)
		}
	}
	_, ok := v.used[nonce]
	return !ok && len(v.used) < MaxReplayEntries
}

// onward returns a clock that shows now and then goes on. Work on a long document
// takes a moment, and a guard has to know the time after it.
func onward(now time.Time) func() int64 {
	began := time.Now()
	return func() int64 { return now.Add(time.Since(began)).Unix() }
}

// Plan is what a verified, unused request is permitted to read.
type Plan struct {
	Workspace string
	Project   string
	Pins      []resolver.Pin
}

// Plan authorizes source reads for a request before any read happens. It does
// not consume the nonce or permit disclosure; Compile must still succeed.
func (v *Verifier) Plan(catalog, request Envelope, now time.Time) (Plan, error) {
	clock := onward(now)
	c, r, e := v.open(catalog, request, now)
	if e != nil {
		return Plan{}, ErrDenied
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.unused(r.Nonce, now.Unix()) || (v.guard != nil && v.guard.Check(v.scope(), r.Nonce, r.ExpiresAt, clock) != nil) {
		return Plan{}, ErrDenied
	}
	pins, e := resolver.Permitted(c.Catalog, r.Request, now)
	if e != nil {
		return Plan{}, ErrDenied
	}
	return Plan{Workspace: c.Catalog.Workspace, Project: c.Catalog.Project, Pins: pins}, nil
}

// Acquisition verifies a signed source manifest bound to the current catalog.
// Bindings are not compared with catalog pins here; the caller must do that.
func (v *Verifier) Acquisition(e Envelope, now time.Time) (source.Manifest, error) {
	var p AcquisitionPayload
	if v == nil || now.IsZero() || len(v.cfg.AcquisitionKey) != ed25519.PublicKeySize || !verify(v.cfg.AcquisitionKey, "acquisition", e, &p) || p.Audience != v.cfg.Audience || p.CatalogDigest != v.cfg.CurrentCatalogDigest || !window(now.Unix(), p.Manifest.IssuedAt, p.Manifest.ExpiresAt, 300) {
		return source.Manifest{}, ErrDenied
	}
	return p.Manifest, nil
}

// Compile verifies exact signed bytes, identity binding, audience, current
// digest and validity windows. A nonce is consumed once a package is returned.
// Without a durable guard, replay protection is process-local.
func (v *Verifier) Compile(catalog, request Envelope, snapshots []resolver.Snapshot, now time.Time) (compiler.Package, error) {
	clock := onward(now)
	empty := compiler.Package{}
	c, r, e := v.open(catalog, request, now)
	if e != nil {
		return empty, ErrDenied
	}
	n := now.Unix()
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.unused(r.Nonce, n) {
		return empty, ErrDenied
	}
	out, e := resolver.CompileComplete(c.Catalog, r.Request, snapshots, now)
	if e != nil {
		return empty, ErrDenied
	}
	if v.guard != nil && v.guard.Consume(v.scope(), r.Nonce, r.ExpiresAt, clock) != nil {
		return empty, ErrDenied
	}
	v.used[r.Nonce] = r.ExpiresAt
	return out, nil
}
