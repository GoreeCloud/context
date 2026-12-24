//go:build linux

package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/opencloud"
	"github.com/GoreeCloud/context/internal/replay"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
	"github.com/GoreeCloud/context/internal/trust"
)

type backend struct {
	mu    sync.Mutex
	meta  map[string]source.Metadata
	body  map[string]string
	reads []string
	hook  func(path string)
}

func (b *backend) Snapshot(ctx context.Context, path string, max int) (source.Metadata, []byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reads = append(b.reads, path)
	if b.hook != nil {
		b.hook(path)
	}
	m, ok := b.meta[path]
	if !ok || ctx.Err() != nil || len(b.body[path]) > max {
		return source.Metadata{}, nil, source.ErrUnavailable
	}
	return m, []byte(b.body[path]), nil
}

type world struct {
	t                   *testing.T
	catKey, reqKey, acq ed25519.PrivateKey
	cfg                 trust.Config
	cat                 trust.CatalogPayload
	req                 trust.RequestPayload
	manifests           []trust.AcquisitionPayload
	docs, repo          *backend
	now                 int64
	guard               trust.ReplayGuard
}

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return p, k
}

// Two sources. docs/private is pinned and located but never granted;
// repo/state is granted but may not leave the host.
func setup(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, now: 1000, docs: &backend{meta: map[string]source.Metadata{}, body: map[string]string{}}, repo: &backend{meta: map[string]source.Metadata{}, body: map[string]string{}}}
	w.cfg = trust.Config{Audience: "context", Principal: "agent"}
	w.cfg.CatalogKey, w.catKey = key(t)
	w.cfg.AgentKey, w.reqKey = key(t)
	w.cfg.AcquisitionKey, w.acq = key(t)
	add := func(b *backend, src, id, content string) (compiler.Ref, source.Binding) {
		ref := compiler.Ref{Source: src, ID: id, Revision: "r1"}
		path := "Projects/Example/" + id + ".md"
		m := source.Metadata{ETag: `"` + id + `"`, FileID: "file-" + id, SHA256: resolver.Hash(content), Size: len(content)}
		b.meta[path], b.body[path] = m, content
		return ref, source.Binding{Ref: ref, RelativePath: path, Expected: m}
	}
	rule, bRule := add(w.docs, "docs", "rule", "required")
	private, bPrivate := add(w.docs, "docs", "private", "secret")
	state, bState := add(w.repo, "repo", "state", "checkpoint")
	pin := func(r compiler.Ref, kind, content string, ext bool) resolver.Pin {
		return resolver.Pin{Ref: r, Kind: kind, SHA256: resolver.Hash(content), ExternalAllowed: ext}
	}
	w.cat = trust.CatalogPayload{Audience: "context", IssuedAt: 900, ExpiresAt: 1300, Catalog: resolver.Catalog{
		Workspace: "w", Project: "p", Platform: "linux",
		Sources: []resolver.Source{
			{ID: "docs", ValidUntil: 1300, Pins: []resolver.Pin{pin(rule, "instruction", "required", true), pin(private, "memory", "secret", false)}},
			{ID: "repo", ValidUntil: 1300, Pins: []resolver.Pin{pin(state, "checkpoint", "checkpoint", false)}},
		},
		Required: []compiler.Ref{rule},
		Grants: []resolver.Grant{
			{Principal: "agent", Destination: "local", ValidUntil: 1300, MaxBudget: 64, Records: []compiler.Ref{rule, state}},
			{Principal: "agent", Destination: "remote", External: true, ValidUntil: 1300, MaxBudget: 64, Records: []compiler.Ref{rule, state}},
		},
	}}
	w.req = trust.RequestPayload{Audience: "context", Nonce: trust.Digest([]byte("n1")), IssuedAt: 990, ExpiresAt: 1100, Request: resolver.Request{Principal: "agent", Destination: "local", Workspace: "w", Project: "p", Platform: "linux", Budget: 64}}
	man := func(src string, b ...source.Binding) trust.AcquisitionPayload {
		return trust.AcquisitionPayload{Audience: "context", Manifest: source.Manifest{Source: src, Workspace: "w", Project: "p", IssuedAt: 950, ExpiresAt: 1150, Bindings: b}}
	}
	w.manifests = []trust.AcquisitionPayload{man("docs", bRule, bPrivate), man("repo", bState)}
	return w
}

func raw(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

type signed struct {
	g            *Gateway
	catalog, req trust.Envelope
	acq          []trust.Envelope
}

// sign binds everything to the current catalog, then lets edit break it.
func (w *world) sign(edit func()) *signed {
	w.t.Helper()
	c, e := trust.SignCatalog(w.catKey, raw(w.t, w.cat))
	if e != nil {
		w.t.Fatal(e)
	}
	w.cfg.CurrentCatalogDigest = trust.Digest(c.Payload)
	w.req.CatalogDigest = w.cfg.CurrentCatalogDigest
	for i := range w.manifests {
		w.manifests[i].CatalogDigest = w.cfg.CurrentCatalogDigest
	}
	if edit != nil {
		edit()
	}
	s := &signed{catalog: c}
	if s.req, e = trust.SignRequest(w.reqKey, raw(w.t, w.req)); e != nil {
		w.t.Fatal(e)
	}
	for _, m := range w.manifests {
		env, e := trust.SignAcquisition(w.acq, raw(w.t, m))
		if e != nil {
			w.t.Fatal(e)
		}
		s.acq = append(s.acq, env)
	}
	s.g = w.gateway()
	return s
}

func (w *world) gateway() *Gateway {
	w.t.Helper()
	v, e := trust.New(w.cfg)
	if w.guard != nil {
		v, e = trust.NewWithReplay(w.cfg, w.guard)
	}
	if e != nil {
		w.t.Fatal(e)
	}
	g, e := New(v, map[string]source.Backend{"docs": w.docs, "repo": w.repo}, func() time.Time { return time.Unix(w.now, 0) })
	if e != nil {
		w.t.Fatal(e)
	}
	return g
}

func (s *signed) run() (compiler.Package, error) {
	return s.g.Compile(context.Background(), s.catalog, s.req, s.acq)
}
func (w *world) reads() []string { return append(append([]string{}, w.docs.reads...), w.repo.reads...) }

func denied(t *testing.T, p compiler.Package, e error) {
	t.Helper()
	if e != ErrDenied || len(p.Entries) != 0 || p.ContentBytes != 0 || p.OmittedForBudget != 0 {
		t.Fatalf("not denied cleanly: %+v %v", p, e)
	}
}

func TestCompileReadsOnlyGranted(t *testing.T) {
	w := setup(t)
	s := w.sign(nil)
	p, e := s.run()
	if e != nil || len(p.Entries) != 2 || p.Entries[0].Content != "required" || !p.Entries[0].Required || p.Entries[1].Content != "checkpoint" {
		t.Fatalf("%+v %v", p, e)
	}
	if got := w.reads(); len(got) != 2 || strings.Contains(strings.Join(got, " "), "private") {
		t.Fatalf("read ungranted record: %v", got)
	}
}

func TestExternalDestinationSkipsLocalRecords(t *testing.T) {
	w := setup(t)
	w.req.Request.Destination = "remote"
	w.manifests = w.manifests[:1]
	p, e := w.sign(nil).run()
	if e != nil || len(p.Entries) != 1 || p.Entries[0].ID != "rule" || len(w.repo.reads) != 0 {
		t.Fatalf("%+v %v reads=%v", p, e, w.repo.reads)
	}
}

func TestDeniedBeforeAnyRead(t *testing.T) {
	cases := map[string]func(w *world) *signed{
		"request signature":  func(w *world) *signed { s := w.sign(nil); s.req.Signature[0] ^= 1; return s },
		"catalog signature":  func(w *world) *signed { s := w.sign(nil); s.catalog.Signature[0] ^= 1; return s },
		"manifest signature": func(w *world) *signed { s := w.sign(nil); s.acq[0].Signature[0] ^= 1; return s },
		"manifest payload":   func(w *world) *signed { s := w.sign(nil); s.acq[0].Payload = append(s.acq[0].Payload, ' '); return s },
		"manifest signed by agent": func(w *world) *signed {
			w.acq = w.reqKey
			return w.sign(nil)
		},
		"manifest signed by catalog issuer": func(w *world) *signed {
			w.acq = w.catKey
			return w.sign(nil)
		},
		"manifest from another domain": func(w *world) *signed {
			s := w.sign(nil)
			s.acq[0], _ = trust.SignRequest(w.acq, s.acq[0].Payload)
			return s
		},
		"no acquisition key": func(w *world) *signed { w.cfg.AcquisitionKey = nil; return w.sign(nil) },
		"manifest audience":  func(w *world) *signed { w.manifests[0].Audience = "other"; return w.sign(nil) },
		"manifest for another catalog": func(w *world) *signed {
			return w.sign(func() { w.manifests[0].CatalogDigest = trust.Digest([]byte("old")) })
		},
		"manifest expired":    func(w *world) *signed { w.manifests[1].Manifest.ExpiresAt = 1000; return w.sign(nil) },
		"manifest future":     func(w *world) *signed { w.manifests[1].Manifest.IssuedAt = 1001; return w.sign(nil) },
		"manifest long lease": func(w *world) *signed { w.manifests[1].Manifest.ExpiresAt = 1251; return w.sign(nil) },
		"manifest workspace":  func(w *world) *signed { w.manifests[1].Manifest.Workspace = "other"; return w.sign(nil) },
		"manifest project":    func(w *world) *signed { w.manifests[1].Manifest.Project = "other"; return w.sign(nil) },
		"manifest traversal": func(w *world) *signed {
			w.manifests[1].Manifest.Bindings[0].RelativePath = "../state.md"
			return w.sign(nil)
		},
		"digest differs from catalog": func(w *world) *signed {
			w.manifests[1].Manifest.Bindings[0].Expected.SHA256 = resolver.Hash("forged")
			return w.sign(nil)
		},
		"revision differs from catalog": func(w *world) *signed {
			w.manifests[1].Manifest.Bindings[0].Ref.Revision = "r2"
			return w.sign(nil)
		},
		"missing manifest":   func(w *world) *signed { w.manifests = w.manifests[:1]; return w.sign(nil) },
		"duplicate manifest": func(w *world) *signed { w.manifests[1] = w.manifests[0]; return w.sign(nil) },
		"extra manifest": func(w *world) *signed {
			w.manifests = append(w.manifests, w.manifests[0])
			return w.sign(nil)
		},
		"unneeded source": func(w *world) *signed { w.req.Request.Destination = "remote"; return w.sign(nil) },
		"platform":        func(w *world) *signed { w.req.Request.Platform = "android"; return w.sign(nil) },
		"platform absent": func(w *world) *signed { w.req.Request.Platform = ""; return w.sign(nil) },
		"principal":       func(w *world) *signed { w.req.Request.Principal = "other"; return w.sign(nil) },
		"budget cap":      func(w *world) *signed { w.req.Request.Budget = 65; return w.sign(nil) },
		"request expired": func(w *world) *signed { s := w.sign(nil); w.now = 1100; return s },
		"missing backend": func(w *world) *signed { s := w.sign(nil); delete(s.g.backends, "repo"); return s },
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			w := setup(t)
			p, e := build(w).run()
			denied(t, p, e)
			if r := w.reads(); len(r) != 0 {
				t.Fatalf("source read before denial: %v", r)
			}
		})
	}
}

func TestFailedReadReturnsNothingAndKeepsNonce(t *testing.T) {
	w := setup(t)
	s := w.sign(nil)
	path := "Projects/Example/state.md"
	good := w.repo.meta[path]
	changed := good
	changed.ETag = `"changed"`
	w.repo.meta[path] = changed
	p, e := s.run()
	denied(t, p, e)
	if len(w.docs.reads) != 1 {
		t.Fatal("expected failure after the first source")
	}
	w.repo.meta[path] = good
	if p, e = s.run(); e != nil || len(p.Entries) != 2 {
		t.Fatalf("retry after recovery: %+v %v", p, e)
	}
}

func TestExpiryDuringRead(t *testing.T) {
	for name, at := range map[string]int64{"request": 1100, "manifest": 1150} {
		t.Run(name, func(t *testing.T) {
			w := setup(t)
			if name == "manifest" {
				w.req.ExpiresAt = 1250 // Only the source lease lapses.
			}
			s := w.sign(nil)
			w.repo.hook = func(string) { w.now = at }
			p, e := s.run()
			denied(t, p, e)
		})
	}
}

func TestReplayIsRefusedBeforeReading(t *testing.T) {
	w := setup(t)
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	ledger, e := replay.Init(dir, 1000)
	if e != nil {
		t.Fatal(e)
	}
	w.guard = ledger
	s := w.sign(nil)
	if _, e = s.run(); e != nil {
		t.Fatal(e)
	}
	before := len(w.reads())
	p, e := s.run()
	denied(t, p, e)
	// A restarted process has no memory of the nonce, only the ledger.
	if w.guard, e = replay.Open(dir); e != nil {
		t.Fatal(e)
	}
	s.g = w.gateway()
	p, e = s.run()
	denied(t, p, e)
	if len(w.reads()) != before {
		t.Fatal("replay caused a source read")
	}
}

func TestConcurrentDuplicateRequests(t *testing.T) {
	w := setup(t)
	s := w.sign(nil)
	var wg sync.WaitGroup
	ok := make(chan bool, 16)
	for i := 0; i < cap(ok); i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := s.run(); ok <- e == nil }()
	}
	wg.Wait()
	close(ok)
	n := 0
	for v := range ok {
		if v {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d successes for one nonce", n)
	}
}

func TestCancelledAndInvalidConstruction(t *testing.T) {
	w := setup(t)
	s := w.sign(nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p, e := s.g.Compile(ctx, s.catalog, s.req, s.acq)
	denied(t, p, e)
	var zero *Gateway
	p, e = zero.Compile(context.Background(), s.catalog, s.req, s.acq)
	denied(t, p, e)
	v, e := trust.New(w.cfg)
	if e != nil {
		t.Fatal(e)
	}
	clock := func() time.Time { return time.Unix(1000, 0) }
	for _, bad := range []func() (*Gateway, error){
		func() (*Gateway, error) { return New(nil, map[string]source.Backend{"docs": w.docs}, clock) },
		func() (*Gateway, error) { return New(v, nil, clock) },
		func() (*Gateway, error) { return New(v, map[string]source.Backend{"docs": nil}, clock) },
		func() (*Gateway, error) { return New(v, map[string]source.Backend{"docs": w.docs}, nil) },
	} {
		if g, e := bad(); e == nil || g != nil {
			t.Fatal("invalid gateway accepted")
		}
	}
	for _, k := range []ed25519.PublicKey{w.cfg.AgentKey, w.cfg.CatalogKey, {1, 2, 3}} {
		c := w.cfg
		c.AcquisitionKey = k
		if _, e := trust.New(c); e == nil {
			t.Fatal("shared or malformed acquisition key accepted")
		}
	}
}

func TestTotalSizeAcrossSources(t *testing.T) {
	w := setup(t)
	big := strings.Repeat("x", compiler.MaxContentBytes)
	w.cat.Catalog.Grants = w.cat.Catalog.Grants[:1]
	for i, src := range []string{"docs", "repo"} {
		for n := 0; n < 9; n++ {
			ref := compiler.Ref{Source: src, ID: src + string(rune('a'+n)), Revision: "r1"}
			w.cat.Catalog.Sources[i].Pins = append(w.cat.Catalog.Sources[i].Pins, resolver.Pin{Ref: ref, Kind: "knowledge", SHA256: resolver.Hash(big)})
			w.cat.Catalog.Grants[0].Records = append(w.cat.Catalog.Grants[0].Records, ref)
			w.manifests[i].Manifest.Bindings = append(w.manifests[i].Manifest.Bindings, source.Binding{Ref: ref, RelativePath: ref.ID + ".md", Expected: source.Metadata{ETag: `"r1"`, FileID: ref.ID, SHA256: resolver.Hash(big), Size: len(big)}})
		}
	}
	p, e := w.sign(nil).run()
	denied(t, p, e)
	if len(w.reads()) != 0 {
		t.Fatal("oversized batch was read")
	}
}

func TestReplayWithoutLedgerIsRefusedBeforeReading(t *testing.T) {
	w := setup(t)
	s := w.sign(nil)
	if _, e := s.run(); e != nil {
		t.Fatal(e)
	}
	before := len(w.reads())
	p, e := s.run()
	denied(t, p, e)
	if len(w.reads()) != before {
		t.Fatal("replay caused a source read")
	}
}

// The real WebDAV backend against a synthetic HTTPS server: only granted files
// are requested, and a changed file yields nothing.
func TestOpenCloudEndToEnd(t *testing.T) {
	const space = "space-1$owner-1"
	w := setup(t)
	var mu sync.Mutex
	var requests []string
	changed := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		path, ok := strings.CutPrefix(r.URL.Path, "/dav/spaces/"+space+"/GoreeCloud/")
		body, found := w.docs.body[path]
		if !ok || !found || r.Method != http.MethodGet {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		m := w.docs.meta[path]
		if changed {
			m.ETag = `"changed"`
		}
		rw.Header().Set("ETag", m.ETag)
		rw.Header().Set("OC-FileId", space+"!"+m.FileID)
		_, _ = rw.Write([]byte(body))
	}))
	defer srv.Close()
	for i := range w.manifests[0].Manifest.Bindings {
		b := &w.manifests[0].Manifest.Bindings[i]
		b.Expected.FileID = space + "!" + b.Expected.FileID
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	docs, e := opencloud.New(opencloud.Config{Origin: srv.URL, SpaceID: space, Folder: "GoreeCloud", Username: "reader", Token: "synthetic", RootCAs: pool})
	if e != nil {
		t.Fatal(e)
	}
	s := w.sign(nil)
	s.g.backends["docs"] = docs
	mu.Lock()
	changed = true
	mu.Unlock()
	p, e := s.run()
	denied(t, p, e)
	mu.Lock()
	changed = false
	mu.Unlock()
	if p, e = s.run(); e != nil || len(p.Entries) != 2 || p.Entries[0].Content != "required" {
		t.Fatalf("%+v %v", p, e)
	}
	want := "GET /dav/spaces/" + space + "/GoreeCloud/Projects/Example/rule.md"
	for _, r := range requests {
		if r != want {
			t.Fatalf("unexpected request %q", r)
		}
	}
	if len(requests) != 2 {
		t.Fatalf("%v", requests)
	}
}

// A question is searched only in what the request may read anyway.
func TestQuestionStaysInsideTheGrant(t *testing.T) {
	w := setup(t)
	w.req.Request.Question = "secret private checkpoint"
	p, e := w.sign(nil).run()
	if e != nil || len(p.Entries) != 2 || p.Entries[0].ID != "rule" || p.Entries[1].ID != "state" || p.NoMatch != 0 {
		t.Fatalf("%+v %v", p, e)
	}
	w = setup(t)
	w.req.Request.Question = "secret"
	if p, e = w.sign(nil).run(); e != nil || len(p.Entries) != 1 || p.NoMatch != 1 {
		t.Fatalf("an ungranted record changed the answer: %+v %v", p, e)
	}
	for _, path := range w.docs.reads {
		if path != "Projects/Example/rule.md" {
			t.Errorf("read %s", path)
		}
	}
	// The question is part of what the agent signs.
	w = setup(t)
	w.req.Request.Question = "checkpoint"
	s := w.sign(nil)
	s.req.Payload = []byte(strings.Replace(string(s.req.Payload), `"question":"checkpoint"`, `"question":"something"`, 1))
	if !strings.Contains(string(s.req.Payload), "something") {
		t.Fatal("the test changed nothing")
	}
	if _, e = s.run(); e != ErrDenied {
		t.Fatal("a changed question was accepted")
	}
	w = setup(t)
	w.req.Request.Question = "a\x00b"
	if _, e = w.sign(nil).run(); e != ErrDenied || len(w.docs.reads)+len(w.repo.reads) != 0 {
		t.Fatal("a damaged question was accepted, or files were read for it")
	}
}
