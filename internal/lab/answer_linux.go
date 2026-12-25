//go:build linux

package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/GoreeCloud/context/internal/anchor"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/statefile"
	"github.com/GoreeCloud/context/internal/strictjson"
	"github.com/GoreeCloud/context/internal/trust"
)

// The service signs every answer. Its key is named in the catalog pointer, which
// the issuer signs again every two minutes, so the chain is: root key, key list,
// catalog key, pointer, answer key, answer. The one who asks keeps a copy of the
// key list and checks all of it. A person approves nothing for this, and a key
// that is replaced or stolen is of no use once the last pointer to it is over.
//
// The service has to use the key without anyone present, so the key lies in its
// private folder as it is. Locking it with a second file next to it would not
// protect it from anyone.
const answerName = "answer.key"

// answerRole appears only in the service's proof that it holds the key. It is
// not a role in a key list, so it cannot be approved as one.
const answerRole = keystore.Role("answer")

// ErrUnproven means that something came back that this Context did not sign for
// this question. It must not be used, whatever it says.
var ErrUnproven = errors.New("the answer cannot be proven to come from this Context, so it was not used")

var (
	errOldPointer = errors.New("the approval in force is from before answers were signed; wait two minutes for the renewal, or run issue")
	errOldKeys    = errors.New("the key list of this Context is out of date; whoever looks after it has to renew it")
	errRoots      = errors.New("the keys of this Context were replaced in a way that this account did not see; ask whoever looks after it, then run pin")
)

// answerKey returns the service's own key and makes one the first time.
func (h *Home) answerKey() (ed25519.PrivateKey, error) {
	bad := errors.New("the key for signing answers cannot be used")
	if h.cfg.Duty != "" {
		return nil, bad
	}
	if !statefile.Exists(h.dir, answerName) {
		seed := make([]byte, ed25519.SeedSize)
		if _, e := rand.Read(seed); e != nil {
			return nil, errors.New("no random source")
		}
		// If another process was faster, its key counts.
		_ = statefile.Write(h.dir, answerName, []byte(hex.EncodeToString(seed)+"\n"), true)
	}
	raw, e := statefile.Read(h.dir, answerName, 128)
	if e != nil {
		return nil, bad
	}
	seed, e := hex.DecodeString(strings.TrimSpace(string(raw)))
	if e != nil || len(seed) != ed25519.SeedSize {
		return nil, bad
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func public(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// proveAnswerKey is the service's signed statement of which key it uses.
func proveAnswerKey(k ed25519.PrivateKey) (trust.Envelope, error) {
	raw, e := json.Marshal(keyRequest{Audience: audience, Role: answerRole, Public: public(k)})
	if e != nil {
		return trust.Envelope{}, e
	}
	return trust.SignKeyRequest(k, raw)
}

// answerPublic returns the key that the next pointer must name. The issuer asks
// the service through its own socket, which no other account can stand in for.
func (h *Home) answerPublic(ctx context.Context) (ed25519.PublicKey, error) {
	if h.cfg.Duty == "" {
		k, e := h.answerKey()
		if e != nil {
			return nil, e
		}
		return public(k), nil
	}
	var q trust.Envelope
	if e := h.call(ctx, http.MethodGet, "/v1/answer-key", nil, &q); e != nil {
		return nil, e
	}
	var x keyRequest
	if strictjson.Decode(q.Payload, &x) != nil || trust.VerifyKeyRequest(x.Public, q, &x) != nil || x.Audience != audience || x.Role != answerRole {
		return nil, errors.New("the service sent an unusable answer key")
	}
	return x.Public, nil
}

// question is a signed request together with what its answer is checked against.
type question struct {
	Request trust.Envelope    `json:"request"`
	Answer  ed25519.PublicKey `json:"answer_key"`
}

// follow returns the key list that this folder trusts, brought up to date. The
// agent's folder gets its first copy when it is split off. A folder from before
// that takes the list the service has now, over the service's own socket, and
// from then on accepts only what a root key it knows has signed.
func (h *Home) follow(ctx context.Context, now time.Time) (*anchor.Anchor, anchor.KeySet, error) {
	if h.cfg.Duty == "" || h.cfg.Duty == rootDuty {
		return h.anchorState()
	}
	var s anchor.SignedKeySet
	if e := h.call(ctx, http.MethodGet, "/v1/keys", nil, &s); e != nil {
		return nil, anchor.KeySet{}, e
	}
	if !statefile.Exists(h.sub("anchor"), "anchor.json") {
		// Another process may be doing the same. Then its result counts.
		_ = h.pin(s, now)
	}
	a, own, e := h.anchorState()
	if e != nil {
		return nil, own, e
	}
	mine, e := a.Signed()
	if e != nil || sameKeys(mine, s) || a.Update(s, now) == nil {
		return h.anchorState()
	}
	// Not accepted. An older list than ours changes nothing: ours stays in force.
	var next anchor.KeySet
	if strictjson.Decode(s.Payload, &next) != nil {
		return nil, own, errors.New("the service sent an unusable key list")
	}
	if a, own, e = h.anchorState(); e == nil && next.Version > own.Version {
		// The root key may have changed while this account was not looking.
		var c keyChanges
		if e = h.call(ctx, http.MethodGet, "/v1/key-changes", nil, &c); e != nil {
			return nil, own, e
		}
		if a.CatchUp(c.Changes, s, now) != nil {
			return nil, own, errRoots
		}
		return h.anchorState()
	}
	return a, own, e
}

// keyChanges are the key lists that brought a new root key, oldest first. Whoever
// missed some of them can check them one after the other.
type keyChanges struct {
	Changes []anchor.SignedKeySet `json:"changes"`
}

const (
	changesName = "key-changes.json"
	maxChanges  = 16
)

func (h *Home) changes() []anchor.SignedKeySet {
	var c keyChanges
	raw, e := statefile.Read(h.dir, changesName, maxResponse)
	if e != nil || strictjson.Decode(raw, &c) != nil || c.Changes == nil {
		return []anchor.SignedKeySet{}
	}
	return c.Changes
}

// remember keeps a list that is in force already. If that fails, those who miss
// it have to run pin.
func (h *Home) remember(s anchor.SignedKeySet) {
	c := append(h.changes(), s)
	if len(c) > maxChanges {
		c = c[len(c)-maxChanges:]
	}
	if raw, e := json.Marshal(keyChanges{c}); e == nil && len(raw) < maxResponse {
		_ = statefile.Write(h.dir, changesName, raw, false)
	}
}

func (h *Home) pin(s anchor.SignedKeySet, now time.Time) error {
	var k anchor.KeySet
	if strictjson.Decode(s.Payload, &k) != nil || len(k.Roots) == 0 {
		return ErrUnproven
	}
	if e := os.Mkdir(h.sub("anchor"), 0700); e != nil && !os.IsExist(e) {
		return e
	}
	_, e := anchor.Init(h.sub("anchor"), audience, k.Roots[0], s, now)
	return e
}

// Pin is a key list that a person is asked to trust from now on.
type Pin struct {
	Old, New string // Root key IDs. Old is empty if there is none yet.
	list     anchor.SignedKeySet
}

// NewPin reports which root key this folder trusts, and which one the service
// has now. It changes nothing.
func (h *Home) NewPin(ctx context.Context) (Pin, error) {
	var p Pin
	if h.cfg.Duty != agentDuty {
		return p, errors.New("pin is for the agent's own folder")
	}
	if e := h.call(ctx, http.MethodGet, "/v1/keys", nil, &p.list); e != nil {
		return p, e
	}
	var k anchor.KeySet
	if strictjson.Decode(p.list.Payload, &k) != nil || len(k.Roots) == 0 {
		return p, errors.New("the service sent an unusable key list")
	}
	p.New = keystore.ID(k.Roots[0])
	if _, own, e := h.anchorState(); e == nil {
		p.Old = keystore.ID(own.Roots[0])
	}
	return p, nil
}

// Accept forgets the old key list and trusts the new one. The old one is put
// back if the new one is not usable.
func (h *Home) Accept(p Pin, now time.Time) error {
	const name = "anchor.json"
	old, e := statefile.Read(h.sub("anchor"), name, 1024*1024)
	if e == nil && statefile.Remove(h.sub("anchor"), name) != nil {
		return errors.New("the old key list cannot be replaced")
	}
	if h.pin(p.list, now) != nil {
		if e == nil {
			_ = statefile.Write(h.sub("anchor"), name, old, true)
		}
		return errors.New("the new key list is not usable; nothing was changed")
	}
	return nil
}

// check accepts an answer only if this Context signed it for this question.
func (q question) check(got trust.Envelope) (compiler.Package, error) {
	var r trust.RequestPayload
	var a trust.AnswerPayload
	if strictjson.Decode(q.Request.Payload, &r) != nil || trust.VerifyAnswer(q.Answer, got, &a) != nil || a.Audience != r.Audience || a.CatalogDigest != r.CatalogDigest || a.RequestDigest != trust.Digest(q.Request.Payload) {
		return compiler.Package{}, ErrUnproven
	}
	return a.Package, nil
}

// answer signs a package for exactly one request.
func (s *service) answer(req trust.Envelope, digest string, p compiler.Package) (trust.Envelope, error) {
	raw, e := json.Marshal(trust.AnswerPayload{Audience: audience, CatalogDigest: digest, RequestDigest: trust.Digest(req.Payload), Package: p})
	if e != nil {
		return trust.Envelope{}, e
	}
	return trust.SignAnswer(s.key, raw)
}

func (s *service) named(d anchor.Head) bool { return bytes.Equal(d.AnswerKey, public(s.key)) }
