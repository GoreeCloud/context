package trust

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/authority"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
)

func TestAuthorityToSignedCompilation(t *testing.T) {
	s := fixture(t)
	n := time.Unix(1000, 0)
	q := authority.Scope{Workspace: "w", Project: "p", Platform: "linux"}
	pin := s.c.Catalog.Sources[0].Pins[0]
	pref := compiler.Ref{Source: "docs", ID: "preference", Revision: "r1"}
	prefText := "Use alternate behavior."
	s.c.Catalog.Sources[0].Pins = append(s.c.Catalog.Sources[0].Pins, resolver.Pin{Ref: pref, Kind: "instruction", SHA256: resolver.Hash(prefText)})
	s.c.Catalog.Grants[0].Records = append(s.c.Catalog.Grants[0].Records, pref)
	s.snapshots = append(s.snapshots, resolver.Snapshot{Ref: pref, Content: prefText})
	m := authority.Manifest{Workspace: "w", ExpiresAt: 1100, RequiredTopics: []string{"behavior"}, Clauses: []authority.Clause{
		{Ref: pin.Ref, Scope: authority.Scope{Workspace: "w"}, Tier: authority.Instructions, Topic: "behavior", Value: "required", SHA256: pin.SHA256, EffectiveAt: 800},
		{Ref: pref, Scope: q, Tier: authority.Preferences, Topic: "behavior", Value: "alternate", SHA256: resolver.Hash(prefText), EffectiveAt: 900},
	}}
	bound, e := authority.BindCatalog(m, q, s.c.Catalog, n)
	if e != nil {
		t.Fatal(e)
	}
	s.c.Catalog = bound
	s.r.Request.Platform = "linux"
	v, cat, req := s.envelopes(t)
	p, e := v.Compile(cat, req, s.snapshots, n)
	if e != nil || len(p.Entries) != 2 || !p.Entries[0].Required || p.Entries[0].Content != "required" {
		t.Fatalf("%+v %v", p, e)
	}
	for _, entry := range p.Entries {
		if entry.Ref == pref {
			t.Fatal("superseded preference delivered")
		}
	}
	// A valid signed request with an insufficient budget must not produce a partial package.
	s.r.Request.Budget = 1
	s.r.Nonce = Digest([]byte("small-budget"))
	raw, e := json.Marshal(s.r)
	if e != nil {
		t.Fatal(e)
	}
	small, e := SignRequest(s.rk, raw)
	if e != nil {
		t.Fatal(e)
	}
	if p, e = v.Compile(cat, small, s.snapshots, n); e == nil || len(p.Entries) != 0 {
		t.Fatal("mandatory instruction truncated")
	}
}
