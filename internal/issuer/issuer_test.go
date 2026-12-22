package issuer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/authority"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/trust"
)

var now = time.Unix(100000, 0)

type kit struct {
	cfg     Config
	catPub  ed25519.PublicKey
	authKey ed25519.PrivateKey
	p       AuthorityPayload
	q       authority.Scope
	draft   trust.CatalogPayload
	rule    compiler.Ref
	raw     []byte // Overrides the signed payload when set.
}

func setup(t *testing.T) *kit {
	t.Helper()
	k := &kit{q: authority.Scope{Workspace: "w", Project: "p", Platform: "linux"}, rule: compiler.Ref{Source: "docs", ID: "rule", Revision: "r1"}}
	ap, ak, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cp, ck, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	k.authKey, k.catPub = ak, cp
	k.cfg = Config{Audience: "context", AuthorityKey: ap, CatalogKey: ck}
	pref := compiler.Ref{Source: "docs", ID: "pref", Revision: "r1"}
	k.p = AuthorityPayload{Audience: "context", IssuedAt: 90000, Manifest: authority.Manifest{Workspace: "w", ExpiresAt: 200000, RequiredTopics: []string{"storage"}, Clauses: []authority.Clause{
		{Ref: k.rule, Scope: authority.Scope{Workspace: "w"}, Tier: authority.Instructions, Topic: "storage", Value: "local", SHA256: resolver.Hash("rule"), EffectiveAt: 80000},
		{Ref: pref, Scope: k.q, Tier: authority.Preferences, Topic: "storage", Value: "remote", SHA256: resolver.Hash("pref"), EffectiveAt: 80000},
	}}}
	k.draft = trust.CatalogPayload{Audience: "context", IssuedAt: 100000, ExpiresAt: 103600, Catalog: resolver.Catalog{Workspace: "w", Project: "p",
		Sources: []resolver.Source{{ID: "docs", ValidUntil: 103600, Pins: []resolver.Pin{{Ref: k.rule, Kind: "instruction", SHA256: resolver.Hash("rule"), ExternalAllowed: true}, {Ref: pref, Kind: "instruction", SHA256: resolver.Hash("pref")}}}},
		Grants:  []resolver.Grant{{Principal: "agent", Destination: "local", ValidUntil: 103600, MaxBudget: 64, Records: []compiler.Ref{k.rule, pref}}}}}
	return k
}

func (k *kit) issue(t *testing.T) (trust.Envelope, error) {
	t.Helper()
	raw := k.raw
	if raw == nil {
		var e error
		if raw, e = json.Marshal(k.p); e != nil {
			t.Fatal(e)
		}
	}
	env, e := trust.SignAuthority(k.authKey, raw)
	if e != nil {
		t.Fatal(e)
	}
	return Issue(k.cfg, env, k.q, k.draft, now)
}

func TestIssuedCatalogCompiles(t *testing.T) {
	k := setup(t)
	cat, e := k.issue(t)
	if e != nil {
		t.Fatal(e)
	}
	if len(k.draft.Catalog.Required) != 0 || k.draft.Catalog.Platform != "" {
		t.Fatal("caller draft was changed")
	}
	ap, ak, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	d := trust.Digest(cat.Payload)
	v, e := trust.New(trust.Config{Audience: "context", Principal: "agent", CatalogKey: k.catPub, AgentKey: ap, CurrentCatalogDigest: d})
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(trust.RequestPayload{Audience: "context", CatalogDigest: d, Nonce: trust.Digest([]byte("n")), IssuedAt: 100000, ExpiresAt: 100100, Request: resolver.Request{Principal: "agent", Destination: "local", Workspace: "w", Project: "p", Platform: "linux", Budget: 64}})
	req, e := trust.SignRequest(ak, raw)
	if e != nil {
		t.Fatal(e)
	}
	p, e := v.Compile(cat, req, []resolver.Snapshot{{Ref: k.rule, Content: "rule"}, {Ref: compiler.Ref{Source: "docs", ID: "pref", Revision: "r1"}, Content: "pref"}}, now)
	if e != nil || len(p.Entries) != 1 || p.Entries[0].Ref != k.rule || !p.Entries[0].Required {
		t.Fatalf("%+v %v", p, e)
	}
}

func TestRefused(t *testing.T) {
	for name, edit := range map[string]func(k *kit){
		"signed by catalog issuer": func(k *kit) { k.authKey = k.cfg.CatalogKey },
		"shared key":               func(k *kit) { k.cfg.AuthorityKey = k.catPub; k.authKey = k.cfg.CatalogKey },
		"no authority key":         func(k *kit) { k.cfg.AuthorityKey = nil },
		"no catalog key":           func(k *kit) { k.cfg.CatalogKey = nil },
		"classification audience":  func(k *kit) { k.p.Audience = "other" },
		"classification future":    func(k *kit) { k.p.IssuedAt = 100001 },
		"classification undated":   func(k *kit) { k.p.IssuedAt = 0; k.p.Manifest.ExpiresAt = 150000 },
		"classification expired":   func(k *kit) { k.p.Manifest.ExpiresAt = 100000 },
		"classification too long":  func(k *kit) { k.p.Manifest.ExpiresAt = 90000 + MaxAuthorityLifetime + 1 },
		"catalog outlives it":      func(k *kit) { k.p.Manifest.ExpiresAt = 103599 },
		"catalog audience":         func(k *kit) { k.draft.Audience = "other" },
		"catalog too long":         func(k *kit) { k.draft.ExpiresAt = 103601 },
		"catalog expired":          func(k *kit) { k.draft.IssuedAt = 99000; k.draft.ExpiresAt = 100000 },
		"catalog future":           func(k *kit) { k.draft.IssuedAt = 100001 },
		"clause pending":           func(k *kit) { k.p.Manifest.Clauses[1].EffectiveAt = 103000 },
		"wrong platform draft":     func(k *kit) { k.draft.Catalog.Platform = "android" },
		"wrong project":            func(k *kit) { k.q.Project = "other" },
		"content differs":          func(k *kit) { k.draft.Catalog.Sources[0].Pins[0].SHA256 = resolver.Hash("edited") },
		"no grants":                func(k *kit) { k.draft.Catalog.Grants = nil },
		"grant omits mandatory":    func(k *kit) { k.draft.Catalog.Grants[0].Records = k.draft.Catalog.Grants[0].Records[1:] },
		"grant expired":            func(k *kit) { k.draft.Catalog.Grants[0].ValidUntil = 100000 },
		"mandatory not external": func(k *kit) {
			k.draft.Catalog.Grants[0].External = true
			k.draft.Catalog.Sources[0].Pins[0].ExternalAllowed = false
		},
		"unknown field": func(k *kit) {
			b, _ := json.Marshal(k.p)
			k.raw = []byte(strings.Replace(string(b), `"audience"`, `"note":"x","audience"`, 1))
		},
		"duplicate tier": func(k *kit) {
			b, _ := json.Marshal(k.p)
			k.raw = []byte(strings.Replace(string(b), `"tier":6`, `"tier":6,"Tier":1`, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			k := setup(t)
			edit(k)
			if out, e := k.issue(t); e != ErrRefused || len(out.Payload) != 0 || len(out.Signature) != 0 {
				t.Fatalf("issued: %v", e)
			}
		})
	}
}

func TestWrongDomainAndTampering(t *testing.T) {
	k := setup(t)
	raw, _ := json.Marshal(k.p)
	for name, sign := range map[string]func(ed25519.PrivateKey, []byte) (trust.Envelope, error){"catalog": trust.SignCatalog, "request": trust.SignRequest, "acquisition": trust.SignAcquisition} {
		env, e := sign(k.authKey, raw)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = Issue(k.cfg, env, k.q, k.draft, now); e != ErrRefused {
			t.Fatalf("%s signature accepted as authority", name)
		}
	}
	env, e := trust.SignAuthority(k.authKey, raw)
	if e != nil {
		t.Fatal(e)
	}
	env.Payload = []byte(strings.Replace(string(raw), `"tier":6`, `"tier":1`, 1))
	if _, e = Issue(k.cfg, env, k.q, k.draft, now); e != ErrRefused {
		t.Fatal("tampered classification accepted")
	}
}

// A clause for another platform must not force a shorter catalog, and a
// catalog ending exactly when a clause starts is allowed.
func TestPendingClauseBoundary(t *testing.T) {
	k := setup(t)
	k.p.Manifest.Clauses[1].Scope.Platform = "android"
	k.p.Manifest.Clauses[1].EffectiveAt = 103000
	if _, e := k.issue(t); e != nil {
		t.Fatal("unrelated clause blocked issuance", e)
	}
	k = setup(t)
	k.p.Manifest.Clauses[1].EffectiveAt = 103000
	k.draft.ExpiresAt = 103000
	if _, e := k.issue(t); e != nil {
		t.Fatal("shortened catalog refused", e)
	}
}
