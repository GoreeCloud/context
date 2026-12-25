//go:build linux

package lab

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/anchor"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/trust"
)

// folders is a home split into one folder for each job, under one account.
type folders struct {
	*testing.T
	a    apart
	stop func()
}

func split(t *testing.T) *folders {
	t.Helper()
	base, e := os.MkdirTemp("", "gcl")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	prepare(t, base, func(path, _, _ string, mode os.FileMode) {
		if mode != 0 {
			if e := os.Chmod(path, mode); e != nil {
				t.Fatal(e)
			}
		}
	})
	return &folders{T: t, a: apart{base: base, run: func(_ string, j job) outcome { return do(j) }}}
}
func (f *folders) open(who string) *Home {
	f.Helper()
	h, e := Open(f.a.folder(who))
	if e != nil {
		f.Fatal(who, e)
	}
	return h
}
func (f *folders) start() {
	f.Helper()
	run, stop := context.WithCancel(ctx)
	ready, done := make(chan struct{}), make(chan error, 1)
	h := f.open("service")
	go func() { done <- h.Serve(run, time.Now, func() { close(ready) }) }()
	select {
	case <-ready:
	case e := <-done:
		stop()
		f.Fatal(e)
	}
	once := false
	f.stop = func() {
		if !once {
			once = true
			stop()
			if e := <-done; e != nil {
				f.Error(e)
			}
		}
	}
	f.Cleanup(f.stop)
}
func (f *folders) must(e error) {
	f.Helper()
	if e != nil {
		f.Fatal(e)
	}
}
func (f *folders) version() int64 {
	f.Helper()
	_, k, e := f.open("service").anchorState()
	f.must(e)
	return k.Version
}
func (f *folders) published() bundle {
	f.Helper()
	b, _, e := f.open("service").published()
	f.must(e)
	return b
}

// Anyone who can reach the socket may send documents. Only sound, newer ones
// may take effect.
func TestPublishRefusals(t *testing.T) {
	f := split(t)
	f.start()
	f.must(f.a.issue())
	first := f.published()
	// Unchanged files approved in the same second would give the same catalog.
	f.must(f.a.write("status.md", "Second version.\n"))
	f.must(f.a.issue())
	second := f.published()
	agent := f.open("agent")
	post := func(v any) error { return agent.post(ctx, "/v1/publish", v, "no") }
	with := func(edit func(*bundle)) bundle {
		b := second
		b.Acquisitions = append([]trust.Envelope(nil), second.Acquisitions...)
		edit(&b)
		return b
	}
	for name, b := range map[string]bundle{
		"nothing":           {},
		"the same again":    second,
		"an older one":      first,
		"older source list": with(func(b *bundle) { b.Acquisitions = first.Acquisitions }),
		"no source list":    with(func(b *bundle) { b.Acquisitions = nil }),
		"list sent twice":   with(func(b *bundle) { b.Acquisitions = append(b.Acquisitions, b.Acquisitions[0]) }),
		"older catalog":     with(func(b *bundle) { b.Catalog = first.Catalog }),
		"catalog as list":   with(func(b *bundle) { b.Acquisitions[0] = b.Catalog }),
	} {
		if post(b) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// The same documents under a pointer that has not been published yet: each
	// part is still checked, so a mixed set cannot get in first.
	h := f.open("service")
	f.must(os.Remove(h.sub(bundleName)))
	for name, b := range map[string]bundle{
		"older source list": with(func(b *bundle) { b.Acquisitions = first.Acquisitions }),
		"no source list":    with(func(b *bundle) { b.Acquisitions = nil }),
		"list sent twice":   with(func(b *bundle) { b.Acquisitions = append(b.Acquisitions, b.Acquisitions[0]) }),
		"older catalog":     with(func(b *bundle) { b.Catalog = first.Catalog }),
		"unsigned catalog":  with(func(b *bundle) { b.Catalog.Signature = make([]byte, 64) }),
		"unsigned list":     with(func(b *bundle) { b.Acquisitions[0].Signature = make([]byte, 64) }),
		"unsigned pointer":  with(func(b *bundle) { b.Head.Signature = make([]byte, 64) }),
	} {
		if post(b) == nil {
			t.Errorf("%s was accepted first", name)
		}
	}
	if e := post(second); e != nil {
		t.Fatal("the sound set was refused", e)
	}
	if _, e := f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
}

func TestKeyListDelivery(t *testing.T) {
	f := split(t)
	f.start()
	f.must(f.a.issue())
	root := f.open("root")
	a, _, e := root.anchorState()
	f.must(e)
	old, e := a.Signed()
	f.must(e)
	f.must(root.Deliver()) // Sending the current list again is harmless.
	f.must(f.a.rotate(keystore.Agent))
	if f.version() != 2 {
		t.Fatal(f.version())
	}
	agent := f.open("agent")
	bad := old
	bad.Payload = append([]byte(nil), old.Payload...)
	bad.Payload[len(bad.Payload)/2] ^= 1
	for name, s := range map[string]anchor.SignedKeySet{"an older list": old, "a changed list": bad, "nothing": {}} {
		if agent.post(ctx, "/v1/keys", s, "no") == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	// With the service stopped, nothing changes on either side.
	f.stop()
	if f.a.rotate(keystore.Root) == nil {
		t.Fatal("changed keys without the service")
	}
	_, k, e := root.anchorState()
	f.must(e)
	if k.Version != 2 {
		t.Fatal("the root moved ahead of the service")
	}
	// A list that was saved but never arrived can be sent later, even when the
	// root key itself changed.
	s, e := root.store(rootDuty, rootDuty.file(f.a.keys("root")))
	f.must(e)
	p, e := s.Generate(keystore.Root)
	f.must(e)
	was, e := s.Signer(keystore.Root, keystore.ID(k.Roots[0]))
	f.must(e)
	now, e := s.Signer(keystore.Root, keystore.ID(p))
	f.must(e)
	k.Version, k.Roots, k.IssuedAt = 3, [][]byte{p}, time.Now().Unix()
	signed, e := anchor.SignKeySet(k, was, now)
	f.must(e)
	f.must(a.Update(signed, time.Now()))
	if root.Deliver() == nil {
		t.Fatal("delivered to a stopped service")
	}
	f.start()
	f.must(f.a.rotate(keystore.Root))
	if f.version() != 4 {
		t.Fatal("the missed list was skipped", f.version())
	}
	if _, e = f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
	if f.open("agent").Deliver() == nil || f.open("service").Deliver() == nil {
		t.Fatal("deliver outside the root's folder")
	}
}

func TestKeyRequests(t *testing.T) {
	f := split(t)
	f.start()
	f.must(f.a.issue())
	root, agent := f.open("root"), f.open("agent")
	rk, ak := f.a.keys("root"), f.a.keys("agent")
	q, e := agent.NewKey(ak, keystore.Agent)
	f.must(e)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	f.must(e)
	sign := func(x keyRequest) trust.Envelope {
		raw, _ := json.Marshal(x)
		env, e := trust.SignKeyRequest(key, raw)
		f.must(e)
		return env
	}
	var x keyRequest
	f.must(json.Unmarshal(q.Payload, &x))
	stolen := sign(keyRequest{Audience: audience, Role: keystore.Agent, Public: x.Public})
	for name, c := range map[string]struct {
		role keystore.Role
		q    trust.Envelope
	}{
		"another role than asked":  {keystore.Catalog, q},
		"asking for more":          {keystore.Agent, sign(keyRequest{Audience: audience, Role: keystore.Catalog, Public: pub})},
		"someone else's key":       {keystore.Agent, stolen},
		"another system's request": {keystore.Agent, sign(keyRequest{Audience: "other", Role: keystore.Agent, Public: pub})},
		"no signature":             {keystore.Agent, trust.Envelope{Payload: q.Payload}},
		"nothing":                  {keystore.Agent, trust.Envelope{}},
		"short key":                {keystore.Agent, sign(keyRequest{Audience: audience, Role: keystore.Agent, Public: pub[:31]})},
		"root":                     {keystore.Root, sign(keyRequest{Audience: audience, Role: keystore.Root, Public: pub})},
		"unknown role":             {"admin", sign(keyRequest{Audience: audience, Role: "admin", Public: pub})},
	} {
		if _, e := root.Approve(rk, c.role, c.q, time.Now()); e == nil {
			t.Errorf("%s was approved", name)
		}
	}
	if f.version() != 1 {
		t.Fatal("a refused request changed the key list")
	}
	// Until it is approved, the agent keeps using its old key.
	if _, e = f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
	if e = agent.Forget(ctx, ak, keystore.Agent, keystore.ID(x.Public)); e != nil {
		t.Fatal("an unapproved key could not be dropped", e)
	}
	q, e = agent.NewKey(ak, keystore.Agent)
	f.must(e)
	f.must(json.Unmarshal(q.Payload, &x))
	if _, e = root.Approve(rk, keystore.Agent, q, time.Now()); e != nil {
		t.Fatal(e)
	}
	if _, e = root.Approve(rk, keystore.Agent, q, time.Now()); e == nil {
		t.Fatal("the same key was approved twice")
	}
	if agent.Forget(ctx, ak, keystore.Agent, keystore.ID(x.Public)) == nil {
		t.Fatal("deleted a key that is still trusted")
	}
	c, e := root.Retire(rk, keystore.Agent, time.Now())
	if e != nil || len(c.RetiredKeys) != 1 || c.RetiredKeys[0] == keystore.ID(x.Public) {
		t.Fatal(c, e)
	}
	if _, e = f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{"", "nope", keystore.ID(pub)} {
		if agent.Forget(ctx, ak, keystore.Agent, id) == nil {
			t.Fatal("forgot", id)
		}
	}
	f.must(agent.Forget(ctx, ak, keystore.Agent, c.RetiredKeys[0]))
	if m, _ := filepath.Glob(filepath.Join(agent.storeDir(agentDuty), "*.key")); len(m) != 1 {
		t.Fatal(m)
	}
	path := filepath.Join(f.a.base, "request")
	raw, _ := json.Marshal(q)
	f.must(os.WriteFile(path, raw, 0644))
	if got, e := LoadKeyRequest(path); e != nil || string(got.Payload) != string(q.Payload) {
		t.Fatal(e)
	}
	for _, bad := range []string{"", "{}x", string(raw) + strings.Repeat(" ", maxKeyRequest)} {
		f.must(os.WriteFile(path, []byte(bad), 0644))
		if _, e := LoadKeyRequest(path); e == nil {
			t.Fatal("loaded a bad request")
		}
	}
}

// Someone in the wrong folder is told so, and nothing happens.
func TestWrongFolder(t *testing.T) {
	r := setup(t) // Not split.
	f := split(t)
	f.start()
	f.must(f.a.issue())
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	f.must(e)
	raw, _ := json.Marshal(keyRequest{Audience: audience, Role: keystore.Agent, Public: pub})
	q, e := trust.SignKeyRequest(key, raw)
	f.must(e)
	root := f.open("root")
	s, e := r.h.store(agentDuty, r.agent)
	f.must(e)
	spare, e := s.Generate(keystore.Agent)
	f.must(e)
	for name, c := range map[string]struct {
		want string
		do   func() error
	}{
		"approve before a split": {"only the root's own folder", func() error { _, e := r.h.Approve(r.keys, keystore.Agent, q, time.Now()); return e }},
		"forget before a split":  {"own folder", func() error { return r.h.Forget(ctx, r.keys, keystore.Agent, keystore.ID(spare)) }},
		"newkey before a split":  {"own folder", func() error { _, e := r.h.NewKey(r.keys, keystore.Agent); return e }},
		"root rotates the agent": {"another account", func() error { _, e := root.Rotate(f.a.keys("root"), keystore.Agent, time.Now()); return e }},
		"root asks for status":   {"service's folder", func() error { _, e := root.Status(time.Now()); return e }},
		"root serves":            {"belongs to the root", func() error { return root.Serve(ctx, time.Now, nil) }},
		"agent rotates":          {"not in this folder", func() error { _, e := f.open("agent").Rotate(f.a.keys("agent"), keystore.Agent, time.Now()); return e }},
	} {
		if e := c.do(); e == nil || !strings.Contains(e.Error(), c.want) {
			t.Errorf("%s: %v", name, e)
		}
	}
	if _, e := s.Signer(keystore.Agent, keystore.ID(spare)); e != nil {
		t.Fatal("a refused forget deleted the key")
	}
}

func TestSplitRefusals(t *testing.T) {
	r := setup(t)
	n := func(s string) string { return filepath.Join(r.base, s) }
	if e := r.h.Split("agent", n("x")); e == nil || !strings.Contains(e.Error(), "-socket") {
		t.Fatal("split a home that others cannot reach", e)
	}
	c := r.config()
	c.Socket = n("run/s")
	h, e := Init(n("h2"), n("k2"), c, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(n("taken"), 0700); e != nil {
		t.Fatal(e)
	}
	for name, x := range map[string][2]string{"unknown job": {"service", n("x")}, "no job": {"", n("x")}, "no folder": {"agent", ""}, "existing folder": {"agent", n("taken")}, "inside the home": {"agent", n("h2/x")}, "inside the source": {"agent", n("f/x")}, "no parent": {"agent", n("none/x")}} {
		if h.Split(x[0], x[1]) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, e = os.Stat(n("x")); e == nil {
		t.Fatal("a refused split left a folder")
	}
	// A damaged store must not be half moved.
	odd := filepath.Join(h.storeDir(agentDuty), "odd")
	if e = os.WriteFile(odd, nil, 0644); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(odd, 0644); e != nil {
		t.Fatal(e)
	}
	if h.Split("agent", n("x")) == nil {
		t.Fatal("moved a store with a file others can read")
	}
	if _, e = os.Stat(n("x")); e == nil {
		t.Fatal("a failed split left keys behind")
	}
	if e = os.Remove(odd); e != nil {
		t.Fatal(e)
	}
	if e = h.Split("agent", n("x")); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(h.storeDir(agentDuty)); !os.IsNotExist(e) {
		t.Fatal("the service still has the agent's keys")
	}
	if h.Split("agent", n("y")) == nil {
		t.Fatal("split twice")
	}
	a, e := Open(n("x"))
	if e != nil {
		t.Fatal(e)
	}
	if a.Split("agent", n("y")) == nil || a.Serve(ctx, time.Now, nil) == nil {
		t.Fatal("the agent's folder acted as the service's")
	}
	if _, e = a.Status(time.Now()); e == nil {
		t.Fatal("status from the agent's folder")
	}
	if _, e = h.NewKey(n("k2"), keystore.Catalog); e == nil {
		t.Fatal("newkey in the service's folder")
	}
	if h.Forget(ctx, n("k2"), keystore.Catalog, "") == nil {
		t.Fatal("forget in the service's folder")
	}
	// The program an assistant starts must not depend on the service being up.
	if e = a.ServeMCP(ctx, agentDuty.file(n("k2")), "local", 100, strings.NewReader(""), &strings.Builder{}); e != nil {
		t.Fatal(e)
	}
}

func TestSocketFolder(t *testing.T) {
	f := split(t)
	run := filepath.Join(f.a.base, "run")
	h := f.open("service")
	for _, mode := range []os.FileMode{0770, 0757, 0777 | os.ModeSticky} {
		f.must(os.Chmod(run, mode))
		if h.Serve(ctx, time.Now, nil) == nil {
			t.Errorf("served from a folder with mode %v", mode)
		}
	}
	f.must(os.Chmod(run, 0750))
	f.start()
	f.must(f.a.issue())
	f.must(os.Chmod(run, 0770))
	if _, e := f.a.ask("local", 4096); e == nil || e.Error() != errNoService.Error() {
		t.Fatal("trusted a socket that others could have placed", e)
	}
	f.must(os.Chmod(run, 0750))
	if _, e := f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
	// A plain file in the socket's place is not a service.
	f.stop()
	f.must(os.WriteFile(h.socket(), nil, 0600))
	if h.genuineSocket() {
		t.Fatal("a file passed for a socket")
	}
}

// Where another account could have made the socket's folder first, that account
// could pose as the service.
func TestSocketFolderPlace(t *testing.T) {
	f := split(t)
	f.start()
	f.must(f.a.issue())
	base := f.a.base
	ask := func() error { _, e := f.a.ask("local", 4096); return e }
	f.must(ask())
	for _, mode := range []os.FileMode{0777, 0777 | os.ModeSticky, 0770} {
		f.must(os.Chmod(base, mode))
		if e := ask(); e == nil || !strings.Contains(e.Error(), "socket's folder") {
			t.Errorf("trusted a socket folder made inside one with mode %v: %v", mode, e)
		}
	}
	f.must(os.Chmod(base, 0700))
	f.must(ask())
	f.stop()
	f.must(os.Chmod(base, 0777|os.ModeSticky))
	brief, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if f.open("service").Serve(brief, time.Now, nil) == nil {
		t.Error("served from there")
	}
	f.must(os.Chmod(base, 0700))
}

// An unclear answer about what is in use must stop a retirement.
func TestRetireNeedsAClearAnswer(t *testing.T) {
	f := split(t)
	h := f.open("service")
	s, e := h.handler(time.Now)
	f.must(e)
	l, e := h.listen()
	f.must(e)
	broken := false
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if broken && r.URL.Path == "/v1/current" {
			_, _ = w.Write([]byte("{}"))
			return
		}
		s.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	f.must(f.a.issue())
	f.must(f.a.rotate(keystore.Catalog))
	broken = true
	if _, e = f.open("root").Retire(f.a.keys("root"), keystore.Catalog, time.Now()); e == nil {
		t.Fatal("retired a key that is still in use")
	}
	broken = false
	if _, e := f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
}

// A list that is saved but not delivered still says which keys it retired.
func TestFailedDeliveryKeepsTheKeyIDs(t *testing.T) {
	f := split(t)
	h := f.open("service")
	s, e := h.handler(time.Now)
	f.must(e)
	l, e := h.listen()
	f.must(e)
	deliveries, limit := 0, 99
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/keys" && r.Method == http.MethodPost {
			if deliveries++; deliveries > limit {
				reply(w, http.StatusForbidden, map[string]string{"error": "no"})
				return
			}
		}
		s.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	f.must(f.a.rotate(keystore.Agent))
	deliveries, limit = 0, 1
	root := f.open("root")
	c, e := root.Retire(f.a.keys("root"), keystore.Agent, time.Now())
	if e == nil || !strings.Contains(e.Error(), "run deliver") || c.Version != 3 || len(c.RetiredKeys) != 1 {
		t.Fatal(c, e)
	}
	limit = 99
	f.must(root.Deliver())
	if f.version() != 3 {
		t.Fatal(f.version())
	}
	agent := f.open("agent")
	f.must(agent.Forget(ctx, f.a.keys("agent"), keystore.Agent, c.RetiredKeys[0]))
}

func TestFoldersHoldNoMoreThanNeeded(t *testing.T) {
	f := split(t)
	for _, who := range []string{"root", "agent"} {
		raw, e := os.ReadFile(filepath.Join(f.a.folder(who), configName))
		if e != nil || strings.Contains(string(raw), filepath.Join(f.a.base, "files")) {
			t.Errorf("the %s's settings name the source folder: %v", who, e)
		}
	}
	if f.open("issuer").cfg.Source == "" {
		t.Error("the issuer needs the source folder")
	}
}

func TestWritesAreLimited(t *testing.T) {
	f := split(t)
	h := f.open("service")
	s, e := h.handler(time.Now)
	f.must(e)
	s.fair, _ = paused()
	end, ok := s.fair.begin(ctx, -1, writing)
	if !ok {
		t.Fatal("no place")
	}
	for _, path := range []string{"/v1/publish", "/v1/keys"} {
		w := newRecorder(s, "POST", path, "{}")
		if w.Code != http.StatusTooManyRequests {
			t.Fatal(path, w.Code)
		}
	}
	end()
	body := &counter{r: strings.NewReader(strings.Repeat(" ", 16*1024*1024))}
	if w := newRecorderFrom(s, "POST", "/v1/publish", body); w.Code != http.StatusForbidden || body.n > maxBundle+64*1024 {
		t.Fatal(w.Code, body.n)
	}
	// Reading is not held up by writers.
	if w := newRecorder(s, "GET", "/v1/keys", ""); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "sealed") {
		t.Fatal(w.Code)
	}
}

func newRecorder(s *service, method, path, body string) *httptest.ResponseRecorder {
	return newRecorderFrom(s, method, path, strings.NewReader(body))
}
func newRecorderFrom(s *service, method, path string, body io.Reader) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(method, path, body))
	return w
}
