package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"sync"
	"testing"
	"time"
)

type sample struct {
	cfg       Config
	c         CatalogPayload
	r         RequestPayload
	ck, rk    ed25519.PrivateKey
	snapshots []resolver.Snapshot
}

func fixture(t *testing.T) sample {
	t.Helper()
	cp, ck, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	rp, rk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	a := compiler.Ref{Source: "docs", ID: "directive", Revision: "r1"}
	b := compiler.Ref{Source: "docs", ID: "record", Revision: "r2"}
	c := CatalogPayload{Audience: "context", IssuedAt: 900, ExpiresAt: 1200, Catalog: resolver.Catalog{Workspace: "w", Project: "p", Sources: []resolver.Source{{ID: "docs", ValidUntil: 1200, Pins: []resolver.Pin{{Ref: a, Kind: "instruction", SHA256: resolver.Hash("required"), ExternalAllowed: true}, {Ref: b, Kind: "knowledge", SHA256: resolver.Hash("record"), ExternalAllowed: true}}}}, Required: []compiler.Ref{a}, Grants: []resolver.Grant{{Principal: "agent", Destination: "local", ValidUntil: 1200, MaxBudget: 64, Records: []compiler.Ref{a, b}}}}}
	r := RequestPayload{Audience: "context", Nonce: Digest([]byte("nonce")), IssuedAt: 990, ExpiresAt: 1100, Request: resolver.Request{Principal: "agent", Destination: "local", Workspace: "w", Project: "p", Budget: 64}}
	return sample{Config{Audience: "context", CatalogKey: cp, AgentKey: rp, Principal: "agent"}, c, r, ck, rk, []resolver.Snapshot{{Ref: a, Content: "required"}, {Ref: b, Content: "record"}}}
}
func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func (s *sample) envelopes(t *testing.T) (*Verifier, Envelope, Envelope) {
	t.Helper()
	a, e := SignCatalog(s.ck, encode(t, s.c))
	if e != nil {
		t.Fatal(e)
	}
	s.cfg.CurrentCatalogDigest = Digest(a.Payload)
	s.r.CatalogDigest = s.cfg.CurrentCatalogDigest
	b, e := SignRequest(s.rk, encode(t, s.r))
	if e != nil {
		t.Fatal(e)
	}
	v, e := New(s.cfg)
	if e != nil {
		t.Fatal(e)
	}
	return v, a, b
}
func TestSignedCompileAndReplay(t *testing.T) {
	s := fixture(t)
	v, c, r := s.envelopes(t)
	p, e := v.Compile(c, r, s.snapshots, time.Unix(1000, 0))
	if e != nil || len(p.Entries) != 2 || p.ContentBytes != 14 {
		t.Fatalf("%+v %v", p, e)
	}
	if p, e = v.Compile(c, r, s.snapshots, time.Unix(1000, 0)); e == nil || len(p.Entries) != 0 {
		t.Fatal("replay accepted")
	}
}
func TestDenied(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*sample, *Verifier, *Envelope, *Envelope)
	}{
		{"catalog signature", func(s *sample, v *Verifier, c, r *Envelope) { c.Signature[0] ^= 1 }},
		{"request signature", func(s *sample, v *Verifier, c, r *Envelope) { r.Signature[0] ^= 1 }},
		{"catalog bytes", func(s *sample, v *Verifier, c, r *Envelope) { c.Payload = append(c.Payload, ' ') }},
		{"old catalog", func(s *sample, v *Verifier, c, r *Envelope) { v.cfg.CurrentCatalogDigest = Digest([]byte("new")) }},
		{"wrong domain", func(s *sample, v *Verifier, c, r *Envelope) {
			r.Signature = ed25519.Sign(s.rk, message("catalog", r.Payload))
		}},
		{"wrong key", func(s *sample, v *Verifier, c, r *Envelope) {
			r.Signature = ed25519.Sign(s.ck, message("request", r.Payload))
		}},
		{"wrong principal", func(s *sample, v *Verifier, c, r *Envelope) { v.cfg.Principal = "other" }},
		{"wrong audience", func(s *sample, v *Verifier, c, r *Envelope) { v.cfg.Audience = "other" }},
		{"request expiry", func(s *sample, v *Verifier, c, r *Envelope) {
			s.r.ExpiresAt = 1000
			*r, _ = SignRequest(s.rk, encode(t, s.r))
		}},
		{"future request", func(s *sample, v *Verifier, c, r *Envelope) {
			s.r.IssuedAt = 1001
			*r, _ = SignRequest(s.rk, encode(t, s.r))
		}},
		{"wrong digest", func(s *sample, v *Verifier, c, r *Envelope) {
			s.r.CatalogDigest = Digest([]byte("wrong"))
			*r, _ = SignRequest(s.rk, encode(t, s.r))
		}},
		{"bad nonce", func(s *sample, v *Verifier, c, r *Envelope) {
			s.r.Nonce = "bad"
			*r, _ = SignRequest(s.rk, encode(t, s.r))
		}},
		{"missing optional", func(s *sample, v *Verifier, c, r *Envelope) { s.snapshots = s.snapshots[:1] }},
		{"stale optional", func(s *sample, v *Verifier, c, r *Envelope) { s.snapshots[1].Revision = "r1" }},
		{"tamper snapshot", func(s *sample, v *Verifier, c, r *Envelope) { s.snapshots[1].Content = "changed" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture(t)
			v, c, r := s.envelopes(t)
			tc.mutate(&s, v, &c, &r)
			p, e := v.Compile(c, r, s.snapshots, time.Unix(1000, 0))
			if e == nil || len(p.Entries) != 0 {
				t.Fatalf("accepted %+v %v", p, e)
			}
		})
	}
}
func TestConcurrentReplay(t *testing.T) {
	s := fixture(t)
	v, c, r := s.envelopes(t)
	var wg sync.WaitGroup
	results := make(chan bool, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := v.Compile(c, r, s.snapshots, time.Unix(1000, 0)); results <- e == nil }()
	}
	wg.Wait()
	close(results)
	n := 0
	for ok := range results {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("successful requests %d", n)
	}
}
func TestConfig(t *testing.T) {
	s := fixture(t)
	_, _, _ = s.envelopes(t)
	s.cfg.AgentKey = s.cfg.CatalogKey
	if _, e := New(s.cfg); e == nil {
		t.Fatal("same key accepted")
	}
}

func TestZeroVerifier(t *testing.T) {
	var v Verifier
	if _, e := v.Compile(Envelope{}, Envelope{}, nil, time.Unix(1000, 0)); e == nil {
		t.Fatal("zero verifier accepted")
	}
}

// Each case is correctly signed and fails exactly one binding or time check.
func TestSignedButNotAcceptable(t *testing.T) {
	refuse := func(t *testing.T, v *Verifier, c, r Envelope, s sample) {
		t.Helper()
		if p, e := v.Compile(c, r, s.snapshots, time.Unix(1000, 0)); e == nil || len(p.Entries) != 0 {
			t.Fatal("accepted")
		}
		if _, e := v.Plan(c, r, time.Unix(1000, 0)); e == nil {
			t.Fatal("planned")
		}
	}
	t.Run("control", func(t *testing.T) {
		s := fixture(t)
		v, c, r := s.envelopes(t)
		if _, e := v.Compile(c, r, s.snapshots, time.Unix(1000, 0)); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("outdated catalog, current request", func(t *testing.T) {
		s := fixture(t)
		_, old, _ := s.envelopes(t)
		s.c.IssuedAt++
		v, _, r := s.envelopes(t)
		refuse(t, v, old, r, s)
	})
	for name, edit := range map[string]func(*sample){
		"catalog audience":         func(s *sample) { s.c.Audience = "other" },
		"catalog not yet valid":    func(s *sample) { s.c.IssuedAt = 1001 },
		"catalog lifetime":         func(s *sample) { s.c.ExpiresAt = s.c.IssuedAt + 3601 },
		"request audience":         func(s *sample) { s.r.Audience = "other" },
		"request outlives catalog": func(s *sample) { s.r.ExpiresAt = s.c.ExpiresAt + 1 },
		"request lifetime":         func(s *sample) { s.r.IssuedAt = 850 - 1; s.r.ExpiresAt = 1150 },
	} {
		t.Run(name, func(t *testing.T) {
			s := fixture(t)
			edit(&s)
			v, c, r := s.envelopes(t)
			refuse(t, v, c, r, s)
		})
	}
}

type busyGuard struct{ check, consume int64 }

func (g *busyGuard) Check(_, _ string, _ int64, clock func() int64) error {
	time.Sleep(60 * time.Millisecond)
	g.check = clock()
	return nil
}
func (g *busyGuard) Consume(_, _ string, _ int64, clock func() int64) error {
	time.Sleep(60 * time.Millisecond)
	g.consume = clock()
	return nil
}

// A guard that is busy gets the time when it is ready, not the time from before.
func TestGuardGetsTheTimeAfterTheWork(t *testing.T) {
	s := fixture(t)
	_, c, r := s.envelopes(t)
	g := &busyGuard{}
	v, e := NewWithReplay(s.cfg, g)
	if e != nil {
		t.Fatal(e)
	}
	almost := time.Unix(1000, 0).Add(-50 * time.Millisecond)
	if _, e = v.Plan(c, r, almost); e != nil {
		t.Fatal(e)
	}
	if _, e = v.Compile(c, r, s.snapshots, almost); e != nil {
		t.Fatal(e)
	}
	if g.check < 1000 || g.consume < 1000 {
		t.Fatalf("%+v", *g)
	}
}
