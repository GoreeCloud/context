//go:build linux

package anchor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/authority"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/gateway"
	"github.com/GoreeCloud/context/internal/issuer"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/replay"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
	"github.com/GoreeCloud/context/internal/trust"
)

const start = int64(1_000_000)

var scope = Scope{"w", "p", "linux"}

func at(n int64) time.Time { return time.Unix(n, 0) }

func private(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}

type world struct {
	t     *testing.T
	store *keystore.Store
	dir   string
	set   KeySet
	a     *Anchor
	pub   map[string]ed25519.PublicKey
}

func (w *world) key(role keystore.Role, name string) ed25519.PublicKey {
	w.t.Helper()
	p, e := w.store.Generate(role)
	if e != nil {
		w.t.Fatal(e)
	}
	w.pub[name] = p
	return p
}
func (w *world) signer(role keystore.Role, name string) ed25519.PrivateKey {
	w.t.Helper()
	k, e := w.store.Signer(role, keystore.ID(w.pub[name]))
	if e != nil {
		w.t.Fatal(e)
	}
	return k
}
func (w *world) entry(role keystore.Role, name, principal string) Entry {
	return Entry{Role: role, Principal: principal, Public: w.key(role, name), NotBefore: start - 100, NotAfter: start + 1_000_000}
}
func (w *world) sign(roots ...string) SignedKeySet {
	w.t.Helper()
	var ks []ed25519.PrivateKey
	for _, r := range roots {
		ks = append(ks, w.signer(keystore.Root, r))
	}
	s, e := SignKeySet(w.set, ks...)
	if e != nil {
		w.t.Fatal(e)
	}
	return s
}

func setup(t *testing.T) *world {
	t.Helper()
	wrap := make([]byte, 32)
	if _, e := rand.Read(wrap); e != nil {
		t.Fatal(e)
	}
	s, e := keystore.Open(private(t), wrap)
	if e != nil {
		t.Fatal(e)
	}
	w := &world{t: t, store: s, dir: private(t), pub: map[string]ed25519.PublicKey{}}
	w.set = KeySet{Audience: "context", Version: 1, IssuedAt: start - 100, ExpiresAt: start + 100_000, Roots: [][]byte{w.key(keystore.Root, "root")}}
	w.set.Keys = []Entry{w.entry(keystore.Catalog, "catalog", ""), w.entry(keystore.Acquisition, "acq", ""), w.entry(keystore.Authority, "auth", ""), w.entry(keystore.Agent, "agent", "agent")}
	if w.a, e = Init(w.dir, "context", w.pub["root"], w.sign("root"), at(start)); e != nil {
		t.Fatal(e)
	}
	return w
}

func digest(s string) string { return trust.Digest([]byte(s)) }

func (w *world) head(version, seq int64, catalog string) Head {
	return Head{Audience: "context", Scope: scope, KeySetVersion: version, Sequence: seq, CatalogDigest: digest(catalog), IssuedAt: start - 10, ExpiresAt: start + 500}
}
func (w *world) signHead(h Head, key string) trust.Envelope {
	w.t.Helper()
	e, err := SignHead(w.signer(keystore.Catalog, key), h)
	if err != nil {
		w.t.Fatal(err)
	}
	return e
}
func (w *world) accept(env trust.Envelope) error {
	_, _, _, e := w.a.accept(env, scope, at(start), true)
	return e
}

func TestInitPinsRootAndNeverReplaces(t *testing.T) {
	w := setup(t)
	if _, e := Init(w.dir, "context", w.pub["root"], w.sign("root"), at(start)); e == nil {
		t.Fatal("existing state replaced")
	}
	stranger := w.key(keystore.Root, "stranger")
	for name, try := range map[string]func() (*Anchor, error){
		"other pinned root": func() (*Anchor, error) { return Init(private(t), "context", stranger, w.sign("root"), at(start)) },
		"signed by stranger": func() (*Anchor, error) {
			return Init(private(t), "context", w.pub["root"], w.sign("stranger"), at(start))
		},
		"audience": func() (*Anchor, error) { return Init(private(t), "other", w.pub["root"], w.sign("root"), at(start)) },
		"expired": func() (*Anchor, error) {
			return Init(private(t), "context", w.pub["root"], w.sign("root"), at(w.set.ExpiresAt))
		},
		"future": func() (*Anchor, error) {
			return Init(private(t), "context", w.pub["root"], w.sign("root"), at(w.set.IssuedAt-1))
		},
		"no root": func() (*Anchor, error) { return Init(private(t), "context", nil, w.sign("root"), at(start)) },
	} {
		if a, e := try(); e != ErrUntrusted || a != nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, e := Open(private(t), "context"); e == nil {
		t.Fatal("missing state opened")
	}
	if _, e := Open(w.dir, "other"); e == nil {
		t.Fatal("wrong audience opened")
	}
	if _, e := Open(w.dir, "context"); e != nil {
		t.Fatal(e)
	}
}

func TestKeySetStructure(t *testing.T) {
	w := setup(t)
	root := w.signer(keystore.Root, "root")
	base := w.set
	for name, edit := range map[string]func(k *KeySet){
		"version zero": func(k *KeySet) { k.Version = 0 }, "too long": func(k *KeySet) { k.ExpiresAt = k.IssuedAt + MaxKeySetLifetime + 1 },
		"no roots": func(k *KeySet) { k.Roots = nil }, "root reused": func(k *KeySet) { k.Keys[0].Public = k.Roots[0] },
		"key in two roles": func(k *KeySet) { k.Keys[1].Public = k.Keys[0].Public }, "root as entry": func(k *KeySet) { k.Keys[0].Role = keystore.Root },
		"unknown role": func(k *KeySet) { k.Keys[0].Role = "admin" }, "agent without principal": func(k *KeySet) { k.Keys[3].Principal = "" },
		"principal on catalog": func(k *KeySet) { k.Keys[0].Principal = "agent" }, "bad principal": func(k *KeySet) { k.Keys[3].Principal = "a b" },
		"short key": func(k *KeySet) { k.Keys[0].Public = k.Keys[0].Public[:31] }, "empty window": func(k *KeySet) { k.Keys[0].NotAfter = k.Keys[0].NotBefore },
	} {
		k := base
		k.Keys = append([]Entry(nil), base.Keys...)
		edit(&k)
		if _, e := SignKeySet(k, root); e == nil {
			t.Errorf("%s signed", name)
		}
		raw, _ := json.Marshal(k)
		env, e := trust.SignKeySet(root, raw)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = Init(private(t), "context", w.pub["root"], SignedKeySet{Payload: raw, Signatures: []Signature{{KeyID: keystore.ID(w.pub["root"]), Signature: env.Signature}}}, at(start)); e == nil {
			t.Errorf("%s trusted", name)
		}
	}
}

func TestUpdateRules(t *testing.T) {
	w := setup(t)
	if w.a.Update(w.sign("root"), at(start)) == nil {
		t.Fatal("same version accepted")
	}
	v1 := w.sign("root")
	w.key(keystore.Root, "stranger")
	w.set.Version = 3
	if w.a.Update(w.sign("stranger"), at(start)) == nil {
		t.Fatal("stranger updated keys")
	}
	bad := w.sign("root")
	bad.Signatures[0].Signature[0] ^= 1
	if w.a.Update(bad, at(start)) == nil {
		t.Fatal("bad signature accepted")
	}
	mislabeled := w.sign("root")
	mislabeled.Signatures[0].KeyID = keystore.ID(w.pub["stranger"])
	if w.a.Update(mislabeled, at(start)) == nil {
		t.Fatal("mislabeled signature accepted")
	}
	if e := w.a.Update(w.sign("root"), at(start)); e != nil {
		t.Fatal(e)
	}
	w.set.Version = 2
	if w.a.Update(w.sign("root"), at(start)) == nil || w.a.Update(v1, at(start)) == nil {
		t.Fatal("rolled back")
	}
	if k, e := w.a.Current(); e != nil || k.Version != 3 {
		t.Fatalf("%d %v", k.Version, e)
	}
}

func TestRootRotationNeedsBothRoots(t *testing.T) {
	w := setup(t)
	w.set.Version, w.set.Roots = 2, [][]byte{w.key(keystore.Root, "new")}
	if w.a.Update(w.sign("root"), at(start)) == nil {
		t.Fatal("new root never proved")
	}
	if w.a.Update(w.sign("new"), at(start)) == nil {
		t.Fatal("new root appointed itself")
	}
	if e := w.a.Update(w.sign("root", "new"), at(start)); e != nil {
		t.Fatal(e)
	}
	w.set.Version = 3
	if w.a.Update(w.sign("root"), at(start)) == nil {
		t.Fatal("retired root still trusted")
	}
	if e := w.a.Update(w.sign("new"), at(start)); e != nil {
		t.Fatal(e)
	}
}

func TestExpiredKeySetStopsUseButCanRecover(t *testing.T) {
	w := setup(t)
	late := w.set.ExpiresAt
	h := w.head(1, 1, "c")
	h.IssuedAt, h.ExpiresAt = late-1, late+100
	env := w.signHead(h, "catalog")
	if _, _, _, e := w.a.accept(env, scope, at(late), true); e == nil {
		t.Fatal("expired key set used")
	}
	if _, e := w.a.AuthorityKeys(at(late)); e == nil {
		t.Fatal("expired authority keys used")
	}
	w.set.Version, w.set.IssuedAt, w.set.ExpiresAt = 2, late, late+1000
	if e := w.a.Update(w.sign("root"), at(late)); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := w.a.accept(env, scope, at(late), true); e != nil {
		t.Fatal(e)
	}
}

func TestHeadRules(t *testing.T) {
	for name, edit := range map[string]func(w *world, h *Head) trust.Envelope{
		"audience":        func(w *world, h *Head) trust.Envelope { h.Audience = "other"; return w.signHead(*h, "catalog") },
		"workspace":       func(w *world, h *Head) trust.Envelope { h.Scope.Workspace = "x"; return w.signHead(*h, "catalog") },
		"project":         func(w *world, h *Head) trust.Envelope { h.Scope.Project = "x"; return w.signHead(*h, "catalog") },
		"platform":        func(w *world, h *Head) trust.Envelope { h.Scope.Platform = "android"; return w.signHead(*h, "catalog") },
		"unknown key set": func(w *world, h *Head) trust.Envelope { h.KeySetVersion = 2; return w.signHead(*h, "catalog") },
		"expired":         func(w *world, h *Head) trust.Envelope { h.ExpiresAt = start; return w.signHead(*h, "catalog") },
		"future":          func(w *world, h *Head) trust.Envelope { h.IssuedAt = start + 1; return w.signHead(*h, "catalog") },
		"tampered":        func(w *world, h *Head) trust.Envelope { e := w.signHead(*h, "catalog"); e.Signature[0] ^= 1; return e },
		"not yet valid key": func(w *world, h *Head) trust.Envelope {
			w.rewindow("catalog", start+1, start+9)
			return w.signHead(*h, "catalog")
		},
		"retired key": func(w *world, h *Head) trust.Envelope {
			w.rewindow("catalog", start-9, start)
			return w.signHead(*h, "catalog")
		},
		"acquisition key signs": func(w *world, h *Head) trust.Envelope {
			e, _ := SignHead(w.signer(keystore.Acquisition, "acq"), *h)
			return e
		},
		"catalog signature": func(w *world, h *Head) trust.Envelope {
			raw, _ := json.Marshal(h)
			e, _ := trust.SignCatalog(w.signer(keystore.Catalog, "catalog"), raw)
			return e
		},
		"too long": func(w *world, h *Head) trust.Envelope {
			h.ExpiresAt = h.IssuedAt + MaxHeadLifetime + 1
			raw, _ := json.Marshal(h)
			e, _ := trust.SignHead(w.signer(keystore.Catalog, "catalog"), raw)
			return e
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := setup(t)
			h := w.head(1, 1, "c")
			env := edit(w, &h)
			if w.accept(env) == nil {
				t.Fatal("accepted")
			}
			if s, _, e := w.a.load(); e != nil || len(s.Heads) != 0 {
				t.Fatal("refused head was recorded")
			}
		})
	}
}

// rewindow publishes a new key set that changes one key's validity.
func (w *world) rewindow(name string, from, to int64) {
	w.t.Helper()
	w.set.Version++
	for i := range w.set.Keys {
		if string(w.set.Keys[i].Public) == string(w.pub[name]) {
			w.set.Keys[i].NotBefore, w.set.Keys[i].NotAfter = from, to
		}
	}
	if e := w.a.Update(w.sign("root"), at(start)); e != nil {
		w.t.Fatal(e)
	}
}

func TestHeadCannotGoBackwards(t *testing.T) {
	w := setup(t)
	one, two := w.signHead(w.head(1, 1, "one"), "catalog"), w.signHead(w.head(1, 2, "two"), "catalog")
	if w.accept(one) != nil || w.accept(two) != nil || w.accept(two) != nil {
		t.Fatal("valid heads refused")
	}
	if w.accept(one) == nil {
		t.Fatal("older head accepted")
	}
	if w.accept(w.signHead(w.head(1, 2, "different"), "catalog")) == nil {
		t.Fatal("two catalogs under one sequence")
	}
	again, e := Open(w.dir, "context")
	if e != nil {
		t.Fatal(e)
	}
	w.a = again
	if w.accept(one) == nil {
		t.Fatal("restart forgot the newest head")
	}
	other := Scope{"w", "other", "linux"}
	h := w.head(1, 1, "one")
	h.Scope = other
	if _, _, _, e := w.a.accept(w.signHead(h, "catalog"), other, at(start), true); e != nil {
		t.Fatal("scopes are not independent", e)
	}
}

func TestStolenCatalogKeyRecovery(t *testing.T) {
	w := setup(t)
	// The thief pushes the sequence to its maximum to lock everyone out.
	if e := w.accept(w.signHead(w.head(1, math.MaxInt64, "evil"), "catalog")); e != nil {
		t.Fatal(e)
	}
	w.set.Version = 2
	w.set.Keys[0] = w.entry(keystore.Catalog, "replacement", "")
	if e := w.a.Update(w.sign("root"), at(start)); e != nil {
		t.Fatal(e)
	}
	if w.accept(w.signHead(w.head(1, math.MaxInt64, "evil"), "catalog")) == nil || w.accept(w.signHead(w.head(2, 9, "evil"), "catalog")) == nil {
		t.Fatal("stolen key still works")
	}
	if e := w.accept(w.signHead(w.head(2, 1, "good"), "replacement")); e != nil {
		t.Fatal("cannot recover from an inflated sequence", e)
	}
	if w.accept(w.signHead(w.head(1, math.MaxInt64, "old"), "replacement")) == nil {
		t.Fatal("older key set version accepted")
	}
}

func TestDamagedState(t *testing.T) {
	w := setup(t)
	if e := w.accept(w.signHead(w.head(1, 1, "c"), "catalog")); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(w.dir, stateName)
	good, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	for name, bad := range map[string]string{
		"empty": "", "junk": "{", "no heads": strings.Replace(string(good), `"heads":{`, `"other":{`, 1),
		"future head": strings.Replace(string(good), `"key_set_version":1,"sequence"`, `"key_set_version":2,"sequence"`, 1),
		"bad digest":  strings.Replace(string(good), `"sequence":1,"digest":"`, `"sequence":1,"digest":"zz`, 1),
		"key set":     strings.Replace(string(good), `"signature":"`, `"signature":"AAAA`, 1),
	} {
		if bad == string(good) {
			t.Fatalf("%s: edit did not apply", name)
		}
		if e := os.WriteFile(path, []byte(bad), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := Open(w.dir, "context"); e == nil {
			t.Errorf("%s accepted", name)
		}
		if w.accept(w.signHead(w.head(1, 2, "c"), "catalog")) == nil {
			t.Errorf("%s: head accepted", name)
		}
	}
}

func TestConcurrentHeads(t *testing.T) {
	w := setup(t)
	var wg sync.WaitGroup
	for i := int64(1); i <= 20; i++ {
		env := w.signHead(w.head(1, i, "c"), "catalog")
		wg.Add(1)
		go func() { defer wg.Done(); _ = w.accept(env) }()
	}
	wg.Wait()
	if w.accept(w.signHead(w.head(1, 19, "c"), "catalog")) == nil {
		t.Fatal("final state is not the newest head")
	}
	if e := w.accept(w.signHead(w.head(1, 20, "c"), "catalog")); e != nil {
		t.Fatal(e)
	}
}

type memory map[string]string

func (m memory) Snapshot(_ context.Context, path string, max int) (source.Metadata, []byte, error) {
	b, ok := m[path]
	if !ok || len(b) > max {
		return source.Metadata{}, nil, source.ErrUnavailable
	}
	return source.Metadata{ETag: `"r1"`, FileID: "f-" + path, SHA256: resolver.Hash(b), Size: len(b)}, []byte(b), nil
}

type flow struct {
	*world
	guard *replay.Ledger
	files memory
	n     int
}

// issue classifies, issues a catalog, points the head at it and signs a
// manifest, using keys loaded from the encrypted store each time.
func (f *flow) issue(version, seq int64, catalogKey, acqKey string) (cat, head, acq trust.Envelope) {
	t := f.t
	t.Helper()
	ref := compiler.Ref{Source: "docs", ID: "rule", Revision: "r1"}
	raw, _ := json.Marshal(issuer.AuthorityPayload{Audience: "context", IssuedAt: start - 50, Manifest: authority.Manifest{Workspace: "w", ExpiresAt: start + 5000, RequiredTopics: []string{"storage"}, Clauses: []authority.Clause{{Ref: ref, Scope: authority.Scope{Workspace: "w"}, Tier: authority.Instructions, Topic: "storage", Value: "local", SHA256: resolver.Hash("required"), EffectiveAt: start - 90}}}})
	class, e := trust.SignAuthority(f.signer(keystore.Authority, "auth"), raw)
	if e != nil {
		t.Fatal(e)
	}
	auth, e := f.a.AuthorityKeys(at(start))
	if e != nil {
		t.Fatal(e)
	}
	cat, e = issuer.Issue(issuer.Config{Audience: "context", AuthorityKey: auth[0], CatalogKey: f.signer(keystore.Catalog, catalogKey)}, class, authority.Scope{Workspace: "w", Project: "p", Platform: "linux"}, trust.CatalogPayload{Audience: "context", IssuedAt: start - 5, ExpiresAt: start + 900, Catalog: resolver.Catalog{Workspace: "w", Project: "p", Sources: []resolver.Source{{ID: "docs", ValidUntil: start + 900, Pins: []resolver.Pin{{Ref: ref, Kind: "instruction", SHA256: resolver.Hash("required")}}}}, Grants: []resolver.Grant{{Principal: "agent", Destination: "local", ValidUntil: start + 900, MaxBudget: 64, Records: []compiler.Ref{ref}}}}}, at(start))
	if e != nil {
		t.Fatal(e)
	}
	h := f.head(version, seq, "")
	h.CatalogDigest, h.AcquisitionKeyID = trust.Digest(cat.Payload), keystore.ID(f.pub[acqKey])
	head = f.signHead(h, catalogKey)
	m, _, e := f.files.Snapshot(context.Background(), "rule.md", 64)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ = json.Marshal(trust.AcquisitionPayload{Audience: "context", CatalogDigest: h.CatalogDigest, Manifest: source.Manifest{Source: "docs", Workspace: "w", Project: "p", IssuedAt: start - 5, ExpiresAt: start + 200, Bindings: []source.Binding{{Ref: ref, RelativePath: "rule.md", Expected: m}}}})
	if acq, e = trust.SignAcquisition(f.signer(keystore.Acquisition, acqKey), raw); e != nil {
		t.Fatal(e)
	}
	return cat, head, acq
}

func (f *flow) ask(agentKey string, cat, head, acq trust.Envelope) error {
	f.t.Helper()
	f.n++
	raw, _ := json.Marshal(trust.RequestPayload{Audience: "context", CatalogDigest: trust.Digest(cat.Payload), Nonce: digest("nonce" + string(rune('a'+f.n))), IssuedAt: start - 1, ExpiresAt: start + 100, Request: resolver.Request{Principal: "agent", Destination: "local", Workspace: "w", Project: "p", Platform: "linux", Budget: 64}})
	req, e := trust.SignRequest(f.signer(keystore.Agent, agentKey), raw)
	if e != nil {
		f.t.Fatal(e)
	}
	v, e := f.a.Verifier(head, scope, req, f.guard, at(start))
	if e != nil {
		return e
	}
	g, e := gateway.New(v, map[string]source.Backend{"docs": f.files}, func() time.Time { return at(start) })
	if e != nil {
		f.t.Fatal(e)
	}
	p, e := g.Compile(context.Background(), cat, req, []trust.Envelope{acq})
	if e == nil && (len(p.Entries) != 1 || p.Entries[0].Content != "required" || !p.Entries[0].Required) {
		f.t.Fatalf("%+v", p)
	}
	return e
}

func TestFullFlowAndRotation(t *testing.T) {
	f := &flow{world: setup(t), files: memory{"rule.md": "required"}}
	var e error
	if f.guard, e = replay.Init(private(t), start); e != nil {
		t.Fatal(e)
	}
	c1, h1, a1 := f.issue(1, 1, "catalog", "acq")
	if e = f.ask("agent", c1, h1, a1); e != nil {
		t.Fatal(e)
	}
	// Overlap: add new keys while the old ones still work.
	f.set.Version = 2
	f.set.Keys = append(f.set.Keys, f.entry(keystore.Catalog, "catalog2", ""), f.entry(keystore.Acquisition, "acq2", ""), f.entry(keystore.Agent, "agent2", "agent"))
	if e = f.a.Update(f.sign("root"), at(start)); e != nil {
		t.Fatal(e)
	}
	if e = f.ask("agent", c1, h1, a1); e != nil {
		t.Fatal("old keys stopped during overlap", e)
	}
	if e = f.ask("agent2", c1, h1, a1); e != nil {
		t.Fatal("new agent key refused", e)
	}
	c2, h2, a2 := f.issue(2, 1, "catalog2", "acq2")
	if f.ask("agent", c1, h2, a1) == nil {
		t.Fatal("old catalog accepted under the new head")
	}
	if e = f.ask("agent", c2, h2, a2); e != nil {
		t.Fatal(e)
	}
	if f.ask("agent", c1, h1, a1) == nil {
		t.Fatal("replaced catalog still served")
	}
	if f.ask("agent", c2, h2, a1) == nil {
		t.Fatal("manifest from the replaced key accepted")
	}
	// Retire: drop the old keys.
	f.set.Version, f.set.Keys = 3, f.set.Keys[2:3]
	f.set.Keys = append(f.set.Keys, Entry{Role: keystore.Catalog, Public: f.pub["catalog2"], NotBefore: start - 100, NotAfter: start + 9999}, Entry{Role: keystore.Acquisition, Public: f.pub["acq2"], NotBefore: start - 100, NotAfter: start + 9999}, Entry{Role: keystore.Agent, Principal: "agent", Public: f.pub["agent2"], NotBefore: start - 100, NotAfter: start + 9999})
	if e = f.a.Update(f.sign("root"), at(start)); e != nil {
		t.Fatal(e)
	}
	if f.ask("agent", c2, h2, a2) == nil {
		t.Fatal("retired agent key accepted")
	}
	if e = f.ask("agent2", c2, h2, a2); e != nil {
		t.Fatal(e)
	}
	if e = f.store.Destroy(keystore.Agent, keystore.ID(f.pub["agent"])); e != nil {
		t.Fatal(e)
	}
}

func TestVerifierRefusals(t *testing.T) {
	f := &flow{world: setup(t), files: memory{"rule.md": "required"}}
	var e error
	if f.guard, e = replay.Init(private(t), start); e != nil {
		t.Fatal(e)
	}
	c, h, a := f.issue(1, 1, "catalog", "acq")
	if _, e = f.a.Verifier(h, scope, trust.Envelope{}, f.guard, at(start)); e != ErrUntrusted {
		t.Fatal("unsigned request")
	}
	req, e := trust.SignRequest(f.signer(keystore.Agent, "agent"), []byte(`{"audience":"context"}`))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.a.Verifier(h, scope, req, f.guard, at(start)); e != nil {
		t.Fatal("control case refused", e)
	}
	if _, e = f.a.Verifier(h, scope, req, nil, at(start)); e != ErrUntrusted {
		t.Fatal("no replay guard")
	}
	f.key(keystore.Agent, "stranger")
	if f.ask("stranger", c, h, a) == nil {
		t.Fatal("unlisted agent accepted")
	}
	// Same key, but the root assigned it to someone else.
	f.set.Version, f.set.Keys[3].Principal = 2, "other"
	if e = f.a.Update(f.sign("root"), at(start)); e != nil {
		t.Fatal(e)
	}
	if f.ask("agent", c, h, a) == nil {
		t.Fatal("agent claimed another principal")
	}
	f.set.Version, f.set.Keys[3].Principal = 3, "agent"
	f.set.Keys = append(f.set.Keys[:1:1], f.set.Keys[2:]...)
	if e = f.a.Update(f.sign("root"), at(start)); e != nil {
		t.Fatal(e)
	}
	if _, e = f.a.Verifier(h, scope, req, f.guard, at(start)); e != ErrUntrusted {
		t.Fatal("revoked acquisition key accepted")
	}
}

func TestUpdateMustBeFresh(t *testing.T) {
	w := setup(t)
	w.set.Version = 2
	s := w.sign("root")
	for name, n := range map[string]int64{"expired": w.set.ExpiresAt, "future": w.set.IssuedAt - 1} {
		if w.a.Update(s, at(n)) == nil {
			t.Fatalf("%s key set installed", name)
		}
	}
	if w.a.Update(s, time.Time{}) == nil {
		t.Fatal("no clock")
	}
	if e := w.a.Update(s, at(start)); e != nil {
		t.Fatal(e)
	}
}

func TestCheckDoesNotRecord(t *testing.T) {
	w := setup(t)
	two := w.signHead(w.head(1, 2, "two"), "catalog")
	if e := w.a.Check(two, scope, at(start)); e != nil {
		t.Fatal(e)
	}
	if e := w.accept(w.signHead(w.head(1, 1, "one"), "catalog")); e != nil {
		t.Fatal("check recorded the head", e)
	}
	if e := w.accept(two); e != nil {
		t.Fatal(e)
	}
	if w.a.Check(w.signHead(w.head(1, 1, "one"), "catalog"), scope, at(start)) == nil {
		t.Fatal("older head passed the check")
	}
}
