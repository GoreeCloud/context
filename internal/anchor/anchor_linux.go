//go:build linux

// Package anchor decides which keys and which catalog are current. It follows
// the approach of The Update Framework: an offline root signs a versioned key
// set, a short-lived signed head names the current catalog, and a local store
// refuses to go backwards. It is not a TUF implementation.
//
// The state directory must be private to the operator on one host. Restoring an
// older copy of it is not detectable.
package anchor

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/statefile"
	"github.com/GoreeCloud/context/internal/strictjson"
	"github.com/GoreeCloud/context/internal/trust"
)

var ErrUntrusted = errors.New("trust anchor refused")

const (
	// MaxKeySetLifetime bounds how long a withheld revocation can stay hidden.
	MaxKeySetLifetime = 90 * 24 * 3600
	// MaxHeadLifetime bounds how long a replaced catalog can stay current.
	MaxHeadLifetime = 900

	maxRoots      = 4
	maxKeys       = 256
	maxSignatures = 8
	maxHeads      = 1024
	maxState      = 1024 * 1024
	stateName     = "anchor.json"
	lockName      = "anchor.lock"
)

// Entry is one non-root key. Overlapping validity windows allow rotation.
type Entry struct {
	Role      keystore.Role `json:"role"`
	Principal string        `json:"principal,omitempty"` // Agent keys only.
	Public    []byte        `json:"public"`
	NotBefore int64         `json:"not_before"`
	NotAfter  int64         `json:"not_after"`
}

// KeySet is the complete list of trusted keys. A key that is absent is revoked.
type KeySet struct {
	Audience  string   `json:"audience"`
	Version   int64    `json:"version"`
	IssuedAt  int64    `json:"issued_at"`
	ExpiresAt int64    `json:"expires_at"`
	Roots     [][]byte `json:"roots"`
	Keys      []Entry  `json:"keys"`
}

type Signature struct {
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}

// SignedKeySet can carry an old and a new root signature.
type SignedKeySet struct {
	Payload    []byte      `json:"payload"`
	Signatures []Signature `json:"signatures"`
}

type Scope struct {
	Workspace string `json:"workspace"`
	Project   string `json:"project"`
	Platform  string `json:"platform,omitempty"`
}

// Head names the current catalog for one scope. Order is KeySetVersion, then
// Sequence, so a new key set also recovers from a sequence inflated by a
// compromised key.
type Head struct {
	Audience         string `json:"audience"`
	Scope            Scope  `json:"scope"`
	KeySetVersion    int64  `json:"key_set_version"`
	Sequence         int64  `json:"sequence"`
	CatalogDigest    string `json:"catalog_digest"`
	AcquisitionKeyID string `json:"acquisition_key_id,omitempty"`
	// AnswerKey is the public key with which the service signs its answers.
	AnswerKey []byte `json:"answer_key,omitempty"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
}

type mark struct {
	KeySetVersion int64  `json:"key_set_version"`
	Sequence      int64  `json:"sequence"`
	Digest        string `json:"digest"`
}
type state struct {
	KeySet SignedKeySet    `json:"key_set"`
	Heads  map[string]mark `json:"heads"`
}

type Anchor struct {
	dir      string
	audience string
}

func name(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}

func digestOK(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

// valid checks structure only. One public key may appear once, in one role.
func (k KeySet) valid() bool {
	if !name(k.Audience) || k.Version < 1 || k.IssuedAt <= 0 || k.ExpiresAt <= k.IssuedAt || k.ExpiresAt-k.IssuedAt > MaxKeySetLifetime || len(k.Roots) < 1 || len(k.Roots) > maxRoots || len(k.Keys) > maxKeys {
		return false
	}
	seen := map[string]bool{}
	add := func(p []byte) bool {
		if len(p) != ed25519.PublicKeySize || seen[string(p)] {
			return false
		}
		seen[string(p)] = true
		return true
	}
	for _, r := range k.Roots {
		if !add(r) {
			return false
		}
	}
	for _, e := range k.Keys {
		if !add(e.Public) || !e.Role.Valid() || e.Role == keystore.Root || (e.Role == keystore.Agent) != (e.Principal != "") || (e.Principal != "" && !name(e.Principal)) || e.NotBefore <= 0 || e.NotAfter <= e.NotBefore {
			return false
		}
	}
	return true
}

func (k KeySet) fresh(n int64) bool { return k.IssuedAt <= n && n < k.ExpiresAt }

// active returns the keys usable for a role right now.
func (k KeySet) active(role keystore.Role, n int64) []Entry {
	var out []Entry
	for _, e := range k.Keys {
		if e.Role == role && e.NotBefore <= n && n < e.NotAfter {
			out = append(out, e)
		}
	}
	return out
}

// signedBy requires a valid signature from at least one of the given roots.
func signedBy(s SignedKeySet, roots [][]byte) bool {
	for _, r := range roots {
		for _, sig := range s.Signatures {
			var k KeySet
			if sig.KeyID == keystore.ID(r) && trust.VerifyKeySet(r, trust.Envelope{Payload: s.Payload, Signature: sig.Signature}, &k) == nil {
				return true
			}
		}
	}
	return false
}

func decode(s SignedKeySet, audience string) (KeySet, error) {
	var k KeySet
	if len(s.Payload) == 0 || len(s.Payload) > maxState/2 || len(s.Signatures) < 1 || len(s.Signatures) > maxSignatures || strictjson.Decode(s.Payload, &k) != nil || !k.valid() || k.Audience != audience {
		return KeySet{}, ErrUntrusted
	}
	return k, nil
}

// SignKeySet is an offline root operation. When replacing a root, sign with
// both the old and the new root key.
func SignKeySet(k KeySet, roots ...ed25519.PrivateKey) (SignedKeySet, error) {
	if !k.valid() || len(roots) < 1 || len(roots) > maxSignatures {
		return SignedKeySet{}, ErrUntrusted
	}
	raw, e := json.Marshal(k)
	if e != nil {
		return SignedKeySet{}, ErrUntrusted
	}
	out := SignedKeySet{Payload: raw}
	for _, r := range roots {
		env, e := trust.SignKeySet(r, raw)
		if e != nil {
			return SignedKeySet{}, ErrUntrusted
		}
		out.Signatures = append(out.Signatures, Signature{KeyID: keystore.ID(r.Public().(ed25519.PublicKey)), Signature: env.Signature})
	}
	return out, nil
}

func (h Head) valid() bool {
	return name(h.Audience) && name(h.Scope.Workspace) && name(h.Scope.Project) && (h.Scope.Platform == "" || name(h.Scope.Platform)) && h.KeySetVersion >= 1 && h.Sequence >= 1 && digestOK(h.CatalogDigest) && (h.AcquisitionKeyID == "" || digestOK(h.AcquisitionKeyID)) && (len(h.AnswerKey) == 0 || len(h.AnswerKey) == ed25519.PublicKeySize) && h.IssuedAt > 0 && h.ExpiresAt > h.IssuedAt && h.ExpiresAt-h.IssuedAt <= MaxHeadLifetime
}

// SignHead uses the same key that signed the named catalog.
func SignHead(key ed25519.PrivateKey, h Head) (trust.Envelope, error) {
	if !h.valid() {
		return trust.Envelope{}, ErrUntrusted
	}
	raw, e := json.Marshal(h)
	if e != nil {
		return trust.Envelope{}, ErrUntrusted
	}
	env, e := trust.SignHead(key, raw)
	if e != nil {
		return trust.Envelope{}, ErrUntrusted
	}
	return env, nil
}

// Init trusts a first key set using a root key the operator obtained another
// way. It never replaces existing state.
func Init(dir, audience string, root ed25519.PublicKey, s SignedKeySet, now time.Time) (*Anchor, error) {
	k, e := decode(s, audience)
	if e != nil || now.IsZero() || len(root) != ed25519.PublicKeySize || !k.fresh(now.Unix()) || !signedBy(s, [][]byte{root}) || !signedBy(s, k.Roots) {
		return nil, ErrUntrusted
	}
	unlock, e := statefile.Lock(dir, lockName)
	if e != nil {
		return nil, ErrUntrusted
	}
	defer unlock()
	a := &Anchor{dir: dir, audience: audience}
	if a.save(state{KeySet: s, Heads: map[string]mark{}}, true) != nil {
		return nil, ErrUntrusted
	}
	return a, nil
}

// Open uses existing state and never creates it.
func Open(dir, audience string) (*Anchor, error) {
	a := &Anchor{dir: dir, audience: audience}
	unlock, e := statefile.Lock(dir, lockName)
	if e != nil {
		return nil, ErrUntrusted
	}
	defer unlock()
	if _, _, e = a.load(); e != nil {
		return nil, ErrUntrusted
	}
	return a, nil
}

func (a *Anchor) save(s state, create bool) error {
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > maxState || statefile.Write(a.dir, stateName, raw, create) != nil {
		return ErrUntrusted
	}
	return nil
}

func (a *Anchor) load() (state, KeySet, error) {
	var s state
	raw, e := statefile.Read(a.dir, stateName, maxState)
	if e != nil || strictjson.Decode(raw, &s) != nil || s.Heads == nil || len(s.Heads) > maxHeads {
		return state{}, KeySet{}, ErrUntrusted
	}
	k, e := decode(s.KeySet, a.audience)
	if e != nil || !signedBy(s.KeySet, k.Roots) {
		return state{}, KeySet{}, ErrUntrusted
	}
	for id, m := range s.Heads {
		if !digestOK(id) || m.KeySetVersion < 1 || m.KeySetVersion > k.Version || m.Sequence < 1 || !digestOK(m.Digest) {
			return state{}, KeySet{}, ErrUntrusted
		}
	}
	return s, k, nil
}

// Update installs a newer key set signed by a current root. If the roots
// change, a root of the new set must also sign, which proves it is usable. An
// expired current set can still be updated, so expiry is recoverable.
func (a *Anchor) Update(s SignedKeySet, now time.Time) error {
	if a == nil || now.IsZero() {
		return ErrUntrusted
	}
	next, e := decode(s, a.audience)
	if e != nil || !next.fresh(now.Unix()) {
		return ErrUntrusted
	}
	unlock, e := statefile.Lock(a.dir, lockName)
	if e != nil {
		return ErrUntrusted
	}
	defer unlock()
	st, current, e := a.load()
	if e != nil || next.Version <= current.Version || !signedBy(s, current.Roots) || !signedBy(s, next.Roots) {
		return ErrUntrusted
	}
	st.KeySet = s
	return a.save(st, false)
}

// CatchUp does the same as Update for someone who missed changes of the root key.
// Each step must be signed by a root that is trusted at that point and by one of
// its own. Steps that prove nothing are passed over. Only the last set has to be
// in force now, and only that one is stored.
func (a *Anchor) CatchUp(steps []SignedKeySet, last SignedKeySet, now time.Time) error {
	if a == nil || now.IsZero() {
		return ErrUntrusted
	}
	next, e := decode(last, a.audience)
	if e != nil || !next.fresh(now.Unix()) {
		return ErrUntrusted
	}
	unlock, e := statefile.Lock(a.dir, lockName)
	if e != nil {
		return ErrUntrusted
	}
	defer unlock()
	st, at, e := a.load()
	if e != nil {
		return ErrUntrusted
	}
	for _, s := range steps {
		if k, e := decode(s, a.audience); e == nil && k.Version > at.Version && k.Version < next.Version && signedBy(s, at.Roots) && signedBy(s, k.Roots) {
			at = k
		}
	}
	if next.Version <= at.Version || !signedBy(last, at.Roots) || !signedBy(last, next.Roots) {
		return ErrUntrusted
	}
	st.KeySet = last
	return a.save(st, false)
}

// SameRoots reports whether two key sets are signed by the same root keys.
func SameRoots(a, b KeySet) bool {
	if len(a.Roots) != len(b.Roots) {
		return false
	}
	for i := range a.Roots {
		if string(a.Roots[i]) != string(b.Roots[i]) {
			return false
		}
	}
	return true
}

// Current returns the trusted key set for inspection, even after it expires.
func (a *Anchor) Current() (KeySet, error) {
	if a == nil {
		return KeySet{}, ErrUntrusted
	}
	unlock, e := statefile.Lock(a.dir, lockName)
	if e != nil {
		return KeySet{}, ErrUntrusted
	}
	defer unlock()
	_, k, e := a.load()
	return k, e
}

// Signed returns the trusted key set as its roots signed it, for delivery.
func (a *Anchor) Signed() (SignedKeySet, error) {
	if a == nil {
		return SignedKeySet{}, ErrUntrusted
	}
	unlock, e := statefile.Lock(a.dir, lockName)
	if e != nil {
		return SignedKeySet{}, ErrUntrusted
	}
	defer unlock()
	s, _, e := a.load()
	return s.KeySet, e
}

// CopyTo starts a second, independent copy of this state in an empty private
// folder. The root uses it to keep its own record of what it signed.
func (a *Anchor) CopyTo(dir string) error {
	if a == nil {
		return ErrUntrusted
	}
	unlock, e := statefile.Lock(a.dir, lockName)
	if e != nil {
		return ErrUntrusted
	}
	defer unlock()
	s, _, e := a.load()
	if e != nil {
		return ErrUntrusted
	}
	return (&Anchor{dir: dir, audience: a.audience}).save(s, true)
}

// AuthorityKeys returns the keys that may classify instructions right now.
func (a *Anchor) AuthorityKeys(now time.Time) ([]ed25519.PublicKey, error) {
	k, e := a.Current()
	if e != nil || now.IsZero() || !k.fresh(now.Unix()) {
		return nil, ErrUntrusted
	}
	var out []ed25519.PublicKey
	for _, x := range k.active(keystore.Authority, now.Unix()) {
		out = append(out, x.Public)
	}
	if len(out) == 0 {
		return nil, ErrUntrusted
	}
	return out, nil
}

func scopeID(s Scope) string {
	return trust.Digest([]byte(s.Workspace + "\x00" + s.Project + "\x00" + s.Platform))
}

// accept verifies a head, refuses anything older than one already seen for the
// scope, and with record set saves it before returning.
func (a *Anchor) accept(env trust.Envelope, want Scope, now time.Time, record bool) (Head, ed25519.PublicKey, KeySet, error) {
	fail := func() (Head, ed25519.PublicKey, KeySet, error) { return Head{}, nil, KeySet{}, ErrUntrusted }
	unlock, e := statefile.Lock(a.dir, lockName)
	if e != nil {
		return fail()
	}
	defer unlock()
	st, k, e := a.load()
	n := now.Unix()
	if e != nil || !k.fresh(n) {
		return fail()
	}
	var h Head
	var signer ed25519.PublicKey
	for _, x := range k.active(keystore.Catalog, n) {
		var candidate Head
		if trust.VerifyHead(x.Public, env, &candidate) == nil {
			h, signer = candidate, x.Public
			break
		}
	}
	if signer == nil || !h.valid() || h.Audience != a.audience || h.Scope != want || h.KeySetVersion > k.Version || h.IssuedAt > n || n >= h.ExpiresAt {
		return fail()
	}
	id, digest := scopeID(want), trust.Digest(env.Payload)
	if old, ok := st.Heads[id]; ok {
		if h.KeySetVersion < old.KeySetVersion || h.KeySetVersion == old.KeySetVersion && (h.Sequence < old.Sequence || h.Sequence == old.Sequence && digest != old.Digest) {
			return fail()
		}
		if h.KeySetVersion == old.KeySetVersion && h.Sequence == old.Sequence {
			return h, signer, k, nil
		}
	} else if len(st.Heads) >= maxHeads {
		return fail()
	}
	st.Heads[id] = mark{KeySetVersion: h.KeySetVersion, Sequence: h.Sequence, Digest: digest}
	if record && a.save(st, false) != nil {
		return fail()
	}
	return h, signer, k, nil
}

// Check reports whether a head would be accepted now, without recording it.
func (a *Anchor) Check(head trust.Envelope, want Scope, now time.Time) error {
	if a == nil || now.IsZero() {
		return ErrUntrusted
	}
	_, _, _, e := a.accept(head, want, now, false)
	return e
}

// ErrNoAnswerKey means that a head is in order but names no answer key.
var ErrNoAnswerKey = errors.New("the head names no answer key")

// Answering accepts a head, records it, and returns the key that must have
// signed the answers for its catalog. A key that already has another job is
// refused.
func (a *Anchor) Answering(head trust.Envelope, want Scope, now time.Time) (ed25519.PublicKey, string, error) {
	if a == nil || now.IsZero() {
		return nil, "", ErrUntrusted
	}
	h, _, k, e := a.accept(head, want, now, true)
	if e != nil {
		return nil, "", ErrUntrusted
	}
	if len(h.AnswerKey) == 0 {
		return nil, "", ErrNoAnswerKey
	}
	for _, r := range k.Roots {
		if string(r) == string(h.AnswerKey) {
			return nil, "", ErrUntrusted
		}
	}
	for _, x := range k.Keys {
		if string(x.Public) == string(h.AnswerKey) {
			return nil, "", ErrUntrusted
		}
	}
	return h.AnswerKey, h.CatalogDigest, nil
}

// CheckPublication reports whether a head, its catalog and its source lists
// belong together and would be accepted now. It records nothing.
func (a *Anchor) CheckPublication(head trust.Envelope, want Scope, catalog trust.Envelope, lists []trust.Envelope, now time.Time) error {
	if a == nil || now.IsZero() {
		return ErrUntrusted
	}
	h, catalogKey, k, e := a.accept(head, want, now, false)
	if e != nil {
		return ErrUntrusted
	}
	c := trust.Config{Audience: a.audience, CatalogKey: catalogKey, CurrentCatalogDigest: h.CatalogDigest}
	for _, x := range k.active(keystore.Acquisition, now.Unix()) {
		if keystore.ID(x.Public) == h.AcquisitionKeyID {
			c.AcquisitionKey = x.Public
		}
	}
	if trust.CheckPublication(c, catalog, lists, now) != nil {
		return ErrUntrusted
	}
	return nil
}

// Verifier builds a request verifier from current keys and the current head. A
// durable replay guard is required, because each verifier is short-lived.
func (a *Anchor) Verifier(head trust.Envelope, want Scope, request trust.Envelope, guard trust.ReplayGuard, now time.Time) (*trust.Verifier, error) {
	if a == nil || now.IsZero() {
		return nil, ErrUntrusted
	}
	h, catalogKey, k, e := a.accept(head, want, now, true)
	if e != nil {
		return nil, ErrUntrusted
	}
	c := trust.Config{Audience: a.audience, CatalogKey: catalogKey, CurrentCatalogDigest: h.CatalogDigest}
	if h.AcquisitionKeyID != "" {
		for _, x := range k.active(keystore.Acquisition, now.Unix()) {
			if keystore.ID(x.Public) == h.AcquisitionKeyID {
				c.AcquisitionKey = x.Public
			}
		}
		if c.AcquisitionKey == nil {
			return nil, ErrUntrusted
		}
	}
	for _, x := range k.active(keystore.Agent, now.Unix()) {
		if trust.RequestSignedBy(x.Public, request) {
			c.AgentKey, c.Principal = x.Public, x.Principal
			break
		}
	}
	// This also refuses a missing guard and an unidentified agent.
	v, e := trust.NewWithReplay(c, guard)
	if e != nil {
		return nil, ErrUntrusted
	}
	return v, nil
}
