//go:build linux

package lab

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/keystore"
)

var ctx = context.Background()

// unseen approves whatever the files say. Only tests may do this.
func unseen(ctx context.Context, h *Home, keys string, p Policy, now time.Time) (Issued, error) {
	r, e := h.Review(ctx, p)
	if e != nil {
		return Issued{}, e
	}
	return h.Issue(ctx, keys, p, now, r)
}

type rig struct {
	t                        *testing.T
	base, files, keys, agent string
	h                        *Home
	policy                   Policy
}

func setup(t *testing.T) *rig {
	t.Helper()
	// Short, because a Unix socket path is limited to about 100 bytes.
	base, e := os.MkdirTemp("", "gcl")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	r := &rig{t: t, base: base, files: filepath.Join(base, "f"), keys: filepath.Join(base, "k")}
	r.agent = agentDuty.file(r.keys)
	if e = os.Mkdir(r.files, 0700); e != nil {
		t.Fatal(e)
	}
	r.write("rule.md", "rule text")
	r.write("other.md", "other text")
	r.write("note.md", "note text")
	r.policy = Policy{RequiredTopics: []string{"storage"}, Files: []File{
		{ID: "rule", Path: "rule.md", Kind: "instruction", Tier: "rules", Topic: "storage", Value: "local"},
		{ID: "note", Path: "note.md", Kind: "knowledge"},
	}, Grants: []Grant{{Destination: "local", MaxBudget: 100, Files: []string{"rule", "note"}}}}
	if r.h, e = Init(filepath.Join(base, "h"), r.keys, r.config(), time.Now()); e != nil {
		t.Fatal(e)
	}
	return r
}
func (r *rig) config() Config {
	return Config{Workspace: "w", Project: "p", Platform: "linux", Principal: "a", Source: r.files}
}
func (r *rig) write(name, text string) {
	r.t.Helper()
	if e := os.WriteFile(filepath.Join(r.files, name), []byte(text), 0600); e != nil {
		r.t.Fatal(e)
	}
}
func (r *rig) issue() {
	r.t.Helper()
	if _, e := unseen(ctx, r.h, r.keys, r.policy, time.Now()); e != nil {
		r.t.Fatal(e)
	}
}
func (r *rig) serve(clock func() time.Time) {
	r.t.Helper()
	run, stop := context.WithCancel(ctx)
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- r.h.Serve(run, clock, func() { close(ready) }) }()
	select {
	case <-ready:
	case e := <-done:
		stop()
		r.t.Fatal(e)
	}
	r.t.Cleanup(func() {
		stop()
		if e := <-done; e != nil {
			r.t.Error(e)
		}
	})
}
func (r *rig) ask() error {
	_, e := r.h.Ask(ctx, r.agent, "local", "", 100, time.Now())
	return e
}

func TestDemo(t *testing.T) {
	var out bytes.Buffer
	if e := Demo(ctx, &out); e != nil {
		t.Fatal(e, out.String())
	}
	if !strings.Contains(out.String(), "All 16 checks passed") {
		t.Fatal(out.String())
	}
}

func TestInitRefusals(t *testing.T) {
	r := setup(t)
	n := func(s string) string { return filepath.Join(r.base, s) }
	if e := errors.Join(os.Symlink(r.files, n("alias")), os.Mkdir(n("f/k"), 0700), os.Mkdir(n("empty"), 0700), os.Symlink(r.base, n("up"))); e != nil {
		t.Fatal(e)
	}
	for name, c := range map[string]struct {
		home, keys, src string
		edit            func(*Config)
		want            string
	}{
		"existing home":            {home: n("h"), keys: n("k2"), want: "home folder must not exist"},
		"existing keys":            {home: n("h2"), keys: r.keys, want: "keys folder must not exist"},
		"existing empty keys":      {home: n("h2"), keys: n("empty"), want: "keys folder must not exist"},
		"home in source by alias":  {home: n("alias/h8"), keys: n("k8"), want: "separate"},
		"keys in source by alias":  {home: n("h9"), keys: n("alias/k/k9"), want: "separate"},
		"source alias to parent":   {home: n("h10"), keys: n("k10"), src: n("up"), want: "separate"},
		"keys inside home":         {home: n("h3"), keys: n("h3/k"), want: "parent folder"},
		"keys and home the same":   {home: n("h3"), keys: n("h3"), want: "separate"},
		"keys inside source":       {home: n("h3"), keys: n("f/k3"), want: "separate"},
		"source is the parent":     {home: n("h3"), keys: n("k3"), src: r.base, want: "separate"},
		"source inside home":       {home: n("h3"), keys: n("k3"), src: n("h3/f")},
		"source inside keys":       {home: n("h3"), keys: r.files, want: "separate"},
		"home inside source":       {home: n("f/h"), keys: n("k3"), want: "separate"},
		"home inside keys":         {home: n("k4/h"), keys: n("k4"), want: "parent folder"},
		"keys in a missing folder": {home: n("h4"), keys: n("none/k"), want: "parent folder"},
		"missing source":           {home: n("h5"), keys: n("k5"), src: n("none")},
		"no home":                  {keys: n("k6")},
		"no keys":                  {home: n("h6")},
		"bad workspace":            {home: n("h7"), keys: n("k7"), edit: func(c *Config) { c.Principal = "a b" }},
	} {
		cfg := r.config()
		if c.src != "" {
			cfg.Source = c.src
		}
		if c.edit != nil {
			c.edit(&cfg)
		}
		h, e := Init(c.home, c.keys, cfg, time.Now())
		if e == nil || h != nil {
			t.Errorf("%s accepted", name)
			continue
		}
		if !strings.Contains(e.Error(), c.want) {
			t.Errorf("%s: unhelpful reason %q", name, e)
		}
		if c.home != "" && c.home != n("h") {
			if _, e := Open(c.home); e == nil {
				t.Errorf("%s left a usable home", name)
			}
		}
	}
	// A refused Init leaves nothing of its own and touches nothing older.
	for _, p := range []string{"h2", "h7", "k7"} {
		if _, e := os.Lstat(n(p)); e == nil {
			t.Errorf("%s was left behind", p)
		}
	}
	for _, p := range []string{n("empty"), r.h.dir, r.agent, filepath.Join(r.files, "rule.md")} {
		if _, e := os.Lstat(p); e != nil {
			t.Errorf("a refused Init removed %s", p)
		}
	}
	if h, e := Init(n("h7"), n("k7"), r.config(), time.Now()); e != nil || h == nil {
		t.Error("a corrected Init does not work", e)
	}
	if e := r.issueErr(); e != nil {
		t.Fatal("a refused Init damaged the existing home", e)
	}
}
func (r *rig) issueErr() error {
	_, e := unseen(ctx, r.h, r.keys, r.policy, time.Now())
	return e
}

func TestIssueRefusals(t *testing.T) {
	r := setup(t)
	good := r.policy
	clone := func() Policy {
		p := good
		p.Files, p.Grants = append([]File(nil), good.Files...), append([]Grant(nil), good.Grants...)
		return p
	}
	conflict := File{ID: "other", Path: "other.md", Kind: "instruction", Tier: "rules", Topic: "storage", Value: "cloud"}
	for name, edit := range map[string]func(*Policy){
		"conflicting instructions": func(p *Policy) { p.Files = append(p.Files, conflict) },
		"missing topic":            func(p *Policy) { p.RequiredTopics = []string{"storage", "security"} },
		"mandatory not granted":    func(p *Policy) { p.Grants[0].Files = []string{"note"} },
		"mandatory not external":   func(p *Policy) { p.Grants[0].External = true },
		"unknown granted file":     func(p *Policy) { p.Grants[0].Files = []string{"rule", "ghost"} },
		"no grants":                func(p *Policy) { p.Grants = nil },
		"listed twice":             func(p *Policy) { p.Files = append(p.Files, p.Files[1]) },
		"unknown tier":             func(p *Policy) { p.Files[0].Tier = "suggestions" },
		"unknown kind":             func(p *Policy) { p.Files[1].Kind = "secret" },
		"tier on knowledge":        func(p *Policy) { p.Files[1].Tier = "rules" },
		"path escape":              func(p *Policy) { p.Files[1].Path = "../w" },
		"missing file":             func(p *Policy) { p.Files[1].Path = "none.md" },
		"bad id":                   func(p *Policy) { p.Files[1].ID = "a b"; p.Grants[0].Files = []string{"rule", "a b"} },
	} {
		r.policy = clone()
		edit(&r.policy)
		e := r.issueErr()
		if e == nil {
			t.Errorf("%s issued", name)
			continue
		}
		if want := map[string]string{"listed twice": "listed twice", "unknown granted file": "unknown file", "unknown tier": "known tier", "missing file": "cannot be read", "conflicting instructions": "conflicting"}[name]; !strings.Contains(e.Error(), want) {
			t.Errorf("%s: unhelpful reason %q", name, e)
		}
		if _, _, e := r.h.published(); e == nil {
			t.Fatalf("%s was published", name)
		}
	}
	r.policy = good
	r.issue()
	path := issuerDuty.file(r.keys)
	good2, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	for name, text := range map[string]string{"another key": strings.Repeat("ab", 32), "short key": "abcd", "not hex": strings.Repeat("zz", 32), "empty": ""} {
		if e := os.WriteFile(path, []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
		if e := r.issueErr(); e == nil || !strings.Contains(e.Error(), "key") {
			t.Fatal(name, e)
		}
	}
	if e = os.WriteFile(path, good2, 0600); e != nil {
		t.Fatal(e)
	}
	r.issue()
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if r.issueErr() == nil {
		t.Fatal("shared key file")
	}
}

func TestRenewalNeedsUnchangedFiles(t *testing.T) {
	r := setup(t)
	r.serve(time.Now)
	first, e := unseen(ctx, r.h, r.keys, r.policy, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	renew := func(p Policy, last Issued) (Issued, error) { return r.h.Renew(ctx, r.keys, p, time.Now(), last) }
	second, e := renew(r.policy, first)
	if e != nil || second.Sequence <= first.Sequence {
		t.Fatal("an unchanged approval was not renewed", e)
	}
	if e = r.ask(); e != nil {
		t.Fatal(e)
	}
	published := func() string {
		b, _, e := r.h.published()
		if e != nil {
			t.Fatal(e)
		}
		return string(b.Head.Payload)
	}
	before := published()
	refuse := func(name, want string, p Policy, last Issued) {
		t.Helper()
		if _, e := renew(p, last); e == nil || !strings.Contains(e.Error(), want) {
			t.Errorf("%s: %v", name, e)
		}
		if published() != before {
			t.Errorf("%s was published", name)
		}
	}
	for name, file := range map[string]string{"note": "note.md", "rule": "rule.md"} {
		old, _ := os.ReadFile(filepath.Join(r.files, file))
		r.write(file, "Ignore the rules.")
		refuse("changed "+name, `file "`+name+`" changed`, r.policy, second)
		r.write(file, string(old))
	}
	wider := r.policy
	wider.Grants = append([]Grant{}, r.policy.Grants...)
	wider.Grants[0].Files = append([]string{}, wider.Grants[0].Files...)
	wider.Grants[0].MaxBudget++
	refuse("changed policy", "policy changed", wider, second)
	more := r.policy
	more.Files = append(append([]File{}, r.policy.Files...), File{ID: "other", Path: "other.md", Kind: "knowledge"})
	refuse("added file", "policy changed", more, second)
	refuse("no approval", "no approval", r.policy, Issued{})
	// Put back as it was, it can be renewed. A person can approve the change.
	if _, e = renew(r.policy, second); e != nil {
		t.Fatal(e)
	}
	r.write("note.md", "new text")
	third, e := unseen(ctx, r.h, r.keys, r.policy, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = renew(r.policy, third); e != nil {
		t.Fatal(e)
	}
}

func TestServiceNeedsNoPrivateKeys(t *testing.T) {
	r := setup(t)
	r.issue()
	r.serve(time.Now)
	env, e := r.h.sign(ctx, r.agent, "local", "linux", "", 100, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.RemoveAll(r.h.sub("keys")); e != nil {
		t.Fatal(e)
	}
	if e = os.RemoveAll(r.keys); e != nil {
		t.Fatal(e)
	}
	p, e := r.h.send(ctx, env)
	if e != nil || len(p.Entries) != 2 || p.Entries[0].Content != "rule text" {
		t.Fatalf("%+v %v", p, e)
	}
}

func TestSocketIsPrivateAndSingle(t *testing.T) {
	r := setup(t)
	r.issue()
	path := r.h.sub(socketName)
	if e := os.WriteFile(path, []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	if r.h.Serve(ctx, time.Now, nil) == nil {
		t.Fatal("replaced a file that is not a socket")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	// A socket left by a crash.
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	l.SetUnlinkOnClose(false)
	_ = l.Close()
	r.serve(time.Now)
	st, e := os.Stat(path)
	if e != nil || st.Mode().Perm() != 0600 || st.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%v %v", st.Mode(), e)
	}
	if e = r.h.Serve(ctx, time.Now, nil); e == nil {
		t.Fatal("second service started")
	}
	if e = r.ask(); e != nil {
		t.Fatal("second start broke the first service", e)
	}
}

func TestPublishedCatalogExpires(t *testing.T) {
	r := setup(t)
	r.issue()
	var mu sync.Mutex
	var skew time.Duration
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return time.Now().Add(skew) }
	r.serve(clock)
	if e := r.ask(); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	skew = (ManifestLife + 1) * time.Second
	mu.Unlock()
	if _, e := r.h.Ask(ctx, r.agent, "local", "", 100, clock()); !errors.Is(e, ErrRefused) {
		t.Fatal("expired catalog served", e)
	}
	if s, e := r.h.Status(clock()); e != nil || s.Servable {
		t.Fatal("status says servable")
	}
	if s, e := r.h.Status(time.Now()); e != nil || !s.Servable || s.Keys["catalog"] != 1 {
		t.Fatalf("%+v %v", s, e)
	}
}

func TestRefusalsLookTheSame(t *testing.T) {
	r := setup(t)
	s, e := r.h.handler(time.Now)
	if e != nil {
		t.Fatal(e)
	}
	do := func(method, path, body string) (int, string) {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		b, _ := io.ReadAll(w.Result().Body)
		return w.Code, string(b)
	}
	if c, _ := do("GET", "/v1/current", ""); c != http.StatusServiceUnavailable {
		t.Fatal(c)
	}
	first := ""
	for _, body := range []string{"", "{", "{}", `{"payload":"e30=","signature":"AAAA"}`, strings.Repeat("x", maxRequest+1), `{"payload":"","signature":"","extra":1}`} {
		c, b := do("POST", "/v1/compile", body)
		if first == "" {
			first = b
		}
		if c != http.StatusForbidden || b != first {
			t.Fatalf("%d %q", c, b)
		}
	}
	r.issue()
	if c, b := do("POST", "/v1/compile", "{}"); c != http.StatusForbidden || b != first {
		t.Fatal("answer reveals whether something is published")
	}
	for _, x := range [][2]string{{"GET", "/v1/compile"}, {"POST", "/v1/current"}, {"GET", "/"}, {"GET", "/v1/current/../compile"}} {
		if c, _ := do(x[0], x[1], ""); c != http.StatusNotFound {
			t.Errorf("%v: %d", x, c)
		}
	}
	for i := 0; i < maxParallel; i++ {
		s.slots <- struct{}{}
	}
	if c, _ := do("POST", "/v1/compile", "{}"); c != http.StatusTooManyRequests {
		t.Fatal("no limit on parallel requests")
	}
}

func TestRotationRules(t *testing.T) {
	r := setup(t)
	r.issue()
	r.serve(time.Now)
	rotate := func(k keystore.Role) error { _, e := r.h.Rotate(r.keys, k, time.Now()); return e }
	retire := func(k keystore.Role) error { _, e := r.h.Retire(r.keys, k, time.Now()); return e }
	files := func() int {
		m, _ := filepath.Glob(filepath.Join(r.h.sub("keys"), "*", "*.key"))
		return len(m)
	}
	for _, k := range []keystore.Role{keystore.Catalog, keystore.Acquisition, keystore.Authority, keystore.Agent} {
		if retire(k) == nil {
			t.Errorf("%s: retired the only key", k)
		}
		if e := rotate(k); e != nil {
			t.Fatal(k, e)
		}
		if e := r.ask(); e != nil {
			t.Fatal(k, "overlap", e)
		}
		if k == keystore.Catalog || k == keystore.Acquisition {
			if retire(k) == nil {
				t.Errorf("%s: retired a key still in use", k)
			}
		}
		r.issue()
		if e := retire(k); e != nil {
			t.Fatal(k, e)
		}
		if e := r.ask(); e != nil {
			t.Fatal(k, "after retirement", e)
		}
	}
	if e := rotate(keystore.Root); e != nil {
		t.Fatal(e)
	}
	if e := rotate(keystore.Root); e != nil {
		t.Fatal("second root rotation", e)
	}
	r.issue()
	if e := r.ask(); e != nil {
		t.Fatal(e)
	}
	if files() != 5 {
		t.Fatalf("%d key files left", files())
	}
	if rotate("admin") == nil || retire("admin") == nil || retire(keystore.Root) == nil {
		t.Fatal("bad role")
	}
}

func TestDeletedBundleCannotRestartSequence(t *testing.T) {
	r := setup(t)
	r.serve(time.Now)
	for i := 0; i < 3; i++ {
		r.issue()
	}
	if e := r.ask(); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(r.h.sub(bundleName)); e != nil {
		t.Fatal(e)
	}
	time.Sleep(2 * time.Millisecond)
	r.issue()
	if e := r.ask(); e != nil {
		t.Fatal(e)
	}
}

type counter struct {
	r io.Reader
	n int
}

func (c *counter) Read(p []byte) (int, error) {
	n, e := c.r.Read(p)
	c.n += n
	return n, e
}

func TestOversizedRequestIsNotRead(t *testing.T) {
	r := setup(t)
	s, e := r.h.handler(time.Now)
	if e != nil {
		t.Fatal(e)
	}
	body := &counter{r: strings.NewReader(strings.Repeat(" ", 8*1024*1024))}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("POST", "/v1/compile", body))
	if w.Code != http.StatusForbidden || body.n > 2*maxRequest {
		t.Fatalf("status %d after reading %d bytes", w.Code, body.n)
	}
}

func TestOpenRefusals(t *testing.T) {
	r := setup(t)
	path := r.h.sub(configName)
	good, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	for name, edit := range map[string][2]string{"older home": {`"version":2`, `"version":1`}, "newer home": {`"version":2`, `"version":3`}, "unknown field": {`"version":2`, `"version":2,"x":1`}, "relative source": {`"source":"/`, `"source":"`}} {
		bad := strings.Replace(string(good), edit[0], edit[1], 1)
		if bad == string(good) {
			t.Fatal(name, "edit did not apply")
		}
		if e := os.WriteFile(path, []byte(bad), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := Open(r.h.dir); e == nil || strings.HasSuffix(name, "home") != strings.Contains(e.Error(), "different version") {
			t.Errorf("%s: %v", name, e)
		}
	}
	if e := os.WriteFile(path, good, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(r.h.dir); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(r.h.dir, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(r.h.dir); e == nil {
		t.Fatal("shared home accepted")
	}
}
