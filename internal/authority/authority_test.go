package authority

import (
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"reflect"
	"testing"
	"time"
)

var now = time.Unix(1000, 0)
var q = Scope{"w", "p", "linux"}

func clause(id string, t Tier, topic, value string, s Scope) Clause {
	return Clause{Ref: compiler.Ref{Source: "docs", ID: id, Revision: "r1"}, Tier: t, Topic: topic, Value: value, Scope: s, SHA256: resolver.Hash(id + " exact"), EffectiveAt: 800}
}
func manifest(cs ...Clause) Manifest {
	return Manifest{Workspace: "w", ExpiresAt: 1100, RequiredTopics: []string{"storage"}, Clauses: cs}
}
func TestHierarchyAndScope(t *testing.T) {
	a := clause("a", Instructions, "storage", "open", Scope{"w", "", ""})
	b := clause("b", Preferences, "storage", "other", q)
	c := clause("c", Requirements, "storage", "open", q)
	d := clause("d", Policies, "storage", "other", Scope{"w", "other", "linux"})
	x := clause("x", Standards, "security", "encrypt", q)
	m := manifest(a, b, c, d, x)
	out, e := Resolve(m, q, now)
	if e != nil || !reflect.DeepEqual(out.Required, []compiler.Ref{a.Ref, c.Ref, x.Ref}) || len(out.Excluded) != 1 || out.Excluded[0].Ref != b.Ref {
		t.Fatalf("%+v %v", out, e)
	}
	for i, j := 0, len(m.Clauses)-1; i < j; i, j = i+1, j-1 {
		m.Clauses[i], m.Clauses[j] = m.Clauses[j], m.Clauses[i]
	}
	again, e := Resolve(m, q, now)
	if e != nil || !reflect.DeepEqual(out, again) {
		t.Fatal("not deterministic")
	}
}
func TestExplicitSupersession(t *testing.T) {
	old := clause("old", Instructions, "storage", "old", Scope{"w", "", ""})
	newer := clause("new", Instructions, "storage", "new", q)
	newer.EffectiveAt = 900
	m := manifest(old, newer)
	if _, e := Resolve(m, q, now); e == nil {
		t.Fatal("date/specificity resolved conflict")
	}
	newer.Founder = true
	newer.Supersedes = []compiler.Ref{old.Ref}
	m = manifest(old, newer)
	out, e := Resolve(m, q, now)
	if e != nil || len(out.Required) != 1 || out.Required[0] != newer.Ref {
		t.Fatalf("%+v %v", out, e)
	}
	out, e = Resolve(m, Scope{"w", "else", "linux"}, now)
	if e != nil || len(out.Required) != 1 || out.Required[0] != old.Ref {
		t.Fatal("override escaped scope")
	}
	newer.EffectiveAt = 1050
	m = manifest(old, newer)
	out, e = Resolve(m, q, now)
	if e != nil || out.Required[0] != old.Ref {
		t.Fatal("future directive applied")
	}
}
func TestRejectInvalid(t *testing.T) {
	for _, name := range []string{"expired", "missing topic", "duplicate revision", "unattested", "wrong topic", "broader", "not newer", "lower tier", "unknown target", "bad digest", "wrong workspace"} {
		t.Run(name, func(t *testing.T) {
			a := clause("a", Instructions, "storage", "a", q)
			b := clause("b", Instructions, "storage", "b", q)
			b.Founder = true
			b.EffectiveAt = 900
			b.Supersedes = []compiler.Ref{a.Ref}
			m := manifest(a, b)
			switch name {
			case "expired":
				m.ExpiresAt = 1000
			case "missing topic":
				m.RequiredTopics = []string{"missing"}
			case "duplicate revision":
				m.Clauses[1].Ref = a.Ref
				m.Clauses[1].Ref.Revision = "r2"
			case "unattested":
				m.Clauses[1].Founder = false
			case "wrong topic":
				m.Clauses[1].Topic = "security"
			case "broader":
				m.Clauses[1].Scope = Scope{"w", "", ""}
			case "not newer":
				m.Clauses[1].EffectiveAt = 800
			case "lower tier":
				m.Clauses[1].Tier = Policies
			case "unknown target":
				m.Clauses[1].Supersedes[0].ID = "unknown"
			case "bad digest":
				m.Clauses[1].SHA256 = "bad"
			case "wrong workspace":
				m.Clauses[1].Scope.Workspace = "other"
			}
			if r, e := Resolve(m, q, now); e == nil || len(r.Required) != 0 {
				t.Fatalf("accepted %+v %v", r, e)
			}
		})
	}
}
func TestBindAndCompile(t *testing.T) {
	a := clause("a", Instructions, "storage", "open", q)
	b := clause("b", Preferences, "storage", "other", q)
	m := manifest(a, b)
	c := resolver.Catalog{Workspace: "w", Project: "p", Sources: []resolver.Source{{ID: "docs", ValidUntil: 1100, Pins: []resolver.Pin{{Ref: a.Ref, Kind: "instruction", SHA256: a.SHA256}, {Ref: b.Ref, Kind: "instruction", SHA256: b.SHA256}}}}, Grants: []resolver.Grant{{Principal: "agent", Destination: "local", ValidUntil: 1100, MaxBudget: 64, Records: []compiler.Ref{a.Ref, b.Ref}}}}
	bound, e := BindCatalog(m, q, c, now)
	if e != nil || len(bound.Required) != 1 || len(c.Required) != 0 {
		t.Fatal("bind", e)
	}
	req := resolver.Request{Principal: "agent", Destination: "local", Workspace: "w", Project: "p", Platform: "linux", Budget: 64}
	snapshots := []resolver.Snapshot{{Ref: a.Ref, Content: "a exact"}, {Ref: b.Ref, Content: "b exact"}}
	p, e := resolver.CompileComplete(bound, req, snapshots, now)
	if e != nil || len(p.Entries) != 1 || p.Entries[0].Content != "a exact" || !p.Entries[0].Required {
		t.Fatalf("%+v %v", p, e)
	}
	if bound.Platform != "linux" || c.Platform != "" {
		t.Fatal("platform not bound, or caller catalog changed")
	}
	for _, platform := range []string{"", "android", "Linux"} {
		other := req
		other.Platform = platform
		if p, e := resolver.CompileComplete(bound, other, snapshots, now); e == nil || len(p.Entries) != 0 {
			t.Fatalf("served platform %q from a linux catalog", platform)
		}
	}
	rebind := bound
	rebind.Platform = "android"
	if _, e = BindCatalog(m, q, rebind, now); e == nil {
		t.Fatal("platform rebound")
	}
	req.Budget = 1
	if p, e = resolver.CompileComplete(bound, req, snapshots, now); e == nil || len(p.Entries) != 0 {
		t.Fatal("truncated mandatory")
	}
	c.Required = []compiler.Ref{b.Ref}
	if _, e = BindCatalog(m, q, c, now); e == nil {
		t.Fatal("existing mandatory pin removed")
	}
	c.Required = nil
	c.Sources[0].Pins[0].SHA256 = resolver.Hash("wrong")
	if _, e = BindCatalog(m, q, c, now); e == nil {
		t.Fatal("wrong digest")
	}
}

func TestNextChange(t *testing.T) {
	at := func(id string, when int64, s Scope) Clause {
		c := clause(id, Rules, "storage", "open", s)
		c.EffectiveAt = when
		return c
	}
	past, later, sooner, other := at("a", 1000, q), at("b", 1300, q), at("c", 1200, q), at("d", 1100, Scope{"w", "p", "android"})
	for _, m := range []Manifest{manifest(past, later, sooner, other), manifest(other, sooner, later, past)} {
		if n := NextChange(m, q, now); n != 1200 {
			t.Fatalf("next change %d", n)
		}
	}
	if n := NextChange(manifest(past, other), q, now); n != 0 {
		t.Fatalf("unexpected pending change %d", n)
	}
}

// Without a required topic, only the topic check can refuse this.
func TestSupersessionStaysInItsTopic(t *testing.T) {
	a := clause("a", Instructions, "storage", "a", q)
	b := clause("b", Instructions, "security", "b", q)
	b.Founder, b.EffectiveAt, b.Supersedes = true, 900, []compiler.Ref{a.Ref}
	m := manifest(a, b)
	m.RequiredTopics = nil
	if r, e := Resolve(m, q, now); e == nil {
		t.Fatalf("%+v", r)
	}
}
