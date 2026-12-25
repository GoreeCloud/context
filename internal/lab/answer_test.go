//go:build linux

package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/anchor"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/statefile"
	"github.com/GoreeCloud/context/internal/trust"
)

// between sits between everyone and the service, and may change what the service
// says. It stands for a relay or a network that nobody should have to trust.
type between struct {
	s      *service
	mu     sync.Mutex
	change map[string]func([]byte) []byte
}

func (b *between) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	b.s.ServeHTTP(rec, r)
	raw := rec.Body.Bytes()
	b.mu.Lock()
	if f := b.change[r.Method+" "+r.URL.Path]; f != nil && rec.Code == http.StatusOK {
		raw = f(raw)
	}
	b.mu.Unlock()
	w.WriteHeader(rec.Code)
	_, _ = w.Write(raw)
}
func (b *between) set(what string, f func([]byte) []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.change = map[string]func([]byte) []byte{what: f}
}

// tapped is a lab with a folder for each job and someone in between.
func tapped(t *testing.T) (*folders, *between) {
	t.Helper()
	f := split(t)
	h := f.open("service")
	s, e := h.handler(time.Now)
	f.must(e)
	l, e := h.listen()
	f.must(e)
	// These tests are not about limits: ten seconds pass between any two looks at
	// the clock.
	clock := time.Now()
	s.fair.now = func() time.Time { clock = clock.Add(10 * time.Second); return clock }
	b := &between{s: s}
	srv := &http.Server{Handler: b, ConnContext: withAccount}
	go func() { _ = srv.Serve(s.fair.listener(l)) }()
	t.Cleanup(func() { _ = srv.Close(); _ = s.files.Close() })
	f.must(f.a.issue())
	return f, b
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// opened decodes an answer without checking it.
func opened(t *testing.T, raw []byte) (trust.Envelope, trust.AnswerPayload) {
	t.Helper()
	var env trust.Envelope
	var a trust.AnswerPayload
	if e := errors.Join(json.Unmarshal(raw, &env), json.Unmarshal(env.Payload, &a)); e != nil {
		t.Fatal(e)
	}
	return env, a
}

const (
	answers  = "POST /v1/compile"
	pointers = "GET /v1/current"
	lists    = "GET /v1/keys"
)

func TestTamperedAnswersAreThrownAway(t *testing.T) {
	f, b := tapped(t)
	_, stranger, _ := ed25519.GenerateKey(nil)
	var first []byte
	b.set(answers, func(raw []byte) []byte { first = bytes.Clone(raw); return raw })
	p, e := f.a.ask("local", 4096)
	if e != nil || len(p.Entries) != 2 {
		t.Fatal(p, e)
	}
	sign := func(k ed25519.PrivateKey, a trust.AnswerPayload) []byte {
		env, e := trust.SignAnswer(k, encode(t, a))
		if e != nil {
			t.Fatal(e)
		}
		return encode(t, env)
	}
	lie := func(a trust.AnswerPayload) trust.AnswerPayload {
		a.Package.Entries[1].Content = "The backup FAILED.\n"
		return a
	}
	for name, change := range map[string]func([]byte) []byte{
		"changed text": func(raw []byte) []byte {
			env, a := opened(t, raw)
			env.Payload = encode(t, lie(a))
			return encode(t, env)
		},
		"changed text, signed by someone else": func(raw []byte) []byte { _, a := opened(t, raw); return sign(stranger, lie(a)) },
		"same text, signed by someone else":    func(raw []byte) []byte { _, a := opened(t, raw); return sign(stranger, a) },
		"broken signature": func(raw []byte) []byte {
			env, _ := opened(t, raw)
			env.Signature[5] ^= 1
			return encode(t, env)
		},
		"no signature":      func(raw []byte) []byte { env, _ := opened(t, raw); env.Signature = nil; return encode(t, env) },
		"an earlier answer": func([]byte) []byte { return first },
		// Signed by the right key, but not for this.
		"other question": func(raw []byte) []byte {
			_, a := opened(t, raw)
			a.RequestDigest = trust.Digest([]byte("x"))
			return sign(b.s.key, a)
		},
		"other approval": func(raw []byte) []byte {
			_, a := opened(t, raw)
			a.CatalogDigest = trust.Digest([]byte("x"))
			return sign(b.s.key, a)
		},
		"other service": func(raw []byte) []byte { _, a := opened(t, raw); a.Audience = "other"; return sign(b.s.key, a) },
		"another kind of document": func(raw []byte) []byte {
			env, _ := opened(t, raw)
			q, _ := trust.SignKeyRequest(b.s.key, env.Payload)
			return encode(t, q)
		},
	} {
		b.set(answers, change)
		p, e := f.a.ask("local", 4096)
		if !errors.Is(e, ErrUnproven) && e.Error() != ErrUnproven.Error() || len(p.Entries) != 0 {
			t.Errorf("%s: %v %v", name, p, e)
		}
	}
	// What the service sent before answers were signed.
	b.set(answers, func(raw []byte) []byte { _, a := opened(t, raw); return encode(t, a.Package) })
	if p, e = f.a.ask("local", 4096); e == nil || len(p.Entries) != 0 {
		t.Error("an unsigned answer was used:", p)
	}
	b.set("", nil)
	if _, e = f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
}

// Someone in between also controls the key list and the pointer.
func TestFakeKeysAreNotFollowed(t *testing.T) {
	f, b := tapped(t)
	other, o := tapped(t) // A complete Context of the attacker's own.
	from := func(path string) []byte {
		w := newRecorder(o.s, "GET", path, "")
		return w.Body.Bytes()
	}
	unproven := func(name string, want ...error) {
		t.Helper()
		p, e := f.a.ask("local", 4096)
		ok := false
		for _, w := range want {
			ok = ok || e != nil && e.Error() == w.Error()
		}
		if !ok || len(p.Entries) != 0 {
			t.Errorf("%s: %v %v", name, p, e)
		}
	}
	if _, e := f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
	b.set(pointers, func([]byte) []byte { return from("/v1/current") })
	unproven("the attacker's pointer", ErrUnproven)
	all := func() {
		b.change = map[string]func([]byte) []byte{lists: func([]byte) []byte { return from("/v1/keys") }, pointers: func([]byte) []byte { return from("/v1/current") }}
	}
	all()
	unproven("the attacker's key list and pointer", ErrUnproven)
	f.must(other.a.rotate(keystore.Agent))
	f.must(other.a.issue())
	unproven("a newer list from the attacker", errRoots)
	// The pointer names a key of the attacker, but the signature is not right.
	_, stranger, _ := ed25519.GenerateKey(nil)
	b.set(pointers, func(raw []byte) []byte {
		var c current
		var d anchor.Head
		f.must(errors.Join(json.Unmarshal(raw, &c), json.Unmarshal(c.Head.Payload, &d)))
		d.AnswerKey = public(stranger)
		c.Head.Payload = encode(t, d)
		return encode(t, c)
	})
	unproven("a changed pointer", ErrUnproven)
	// An older pointer that was right once.
	var old []byte
	b.set(pointers, func(raw []byte) []byte { old = bytes.Clone(raw); return raw })
	if _, e := f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
	f.must(f.a.issue())
	b.set("", nil)
	if _, e := f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
	b.set(pointers, func([]byte) []byte { return old })
	unproven("an older pointer", ErrUnproven)
	b.set(lists, func([]byte) []byte { return []byte("{}") })
	if _, e := f.a.ask("local", 4096); e == nil {
		t.Error("an empty key list")
	}
	b.set("", nil)
	if _, e := f.a.ask("local", 4096); e != nil {
		t.Fatal("the attack left something behind:", e)
	}
}

// Once can be bad luck: two programs under one account can overtake each other.
// More than that is not tried again.
func TestUnprovenIsTriedAgainOnce(t *testing.T) {
	f, b := tapped(t)
	n, bad := 0, 1
	b.set(answers, func(raw []byte) []byte {
		if n++; n <= bad {
			env, _ := opened(t, raw)
			env.Signature[0] ^= 1
			return encode(t, env)
		}
		return raw
	})
	if p, e := f.a.ask("local", 4096); e != nil || len(p.Entries) != 2 || n != 2 {
		t.Fatal(n, e)
	}
	n, bad = 0, 9
	if _, e := f.a.ask("local", 4096); !errors.Is(e, ErrUnproven) && e.Error() != ErrUnproven.Error() || n != 2 {
		t.Fatal(n, e)
	}
}

// A false key list must not talk the agent into deleting its own key.
func TestForgetBelievesOnlyItsOwnList(t *testing.T) {
	f, b := tapped(t)
	other, o := tapped(t)
	f.must(other.a.rotate(keystore.Agent))
	h := f.open("agent")
	_, set, e := h.anchorState()
	f.must(e)
	mine, e := newest(set, keystore.Agent)
	f.must(e)
	b.set(lists, func([]byte) []byte { return newRecorder(o.s, "GET", "/v1/keys", "").Body.Bytes() })
	if e = h.Forget(ctx, f.a.keys("agent"), keystore.Agent, keystore.ID(mine)); e == nil {
		t.Fatal("deleted a key that is in use")
	}
	b.set("", nil)
	if _, e = f.a.ask("local", 4096); e != nil {
		t.Fatal(e)
	}
}

func TestIssuerNamesOnlyTheServicesKey(t *testing.T) {
	f, b := tapped(t)
	_, stranger, _ := ed25519.GenerateKey(nil)
	fake, e := proveAnswerKey(stranger)
	f.must(e)
	const proof = "GET /v1/answer-key"
	b.set(proof, func([]byte) []byte { return encode(t, fake) })
	if e = f.a.issue(); e == nil || !strings.Contains(e.Error(), "did not accept") {
		t.Fatal("a pointer to a stranger's key was published:", e)
	}
	for name, x := range map[string]struct {
		q     func(*keyRequest)
		after func(*trust.Envelope)
	}{
		"other role":     {q: func(q *keyRequest) { q.Role = keystore.Agent }},
		"other service":  {q: func(q *keyRequest) { q.Audience = "other" }},
		"no possession":  {q: func(q *keyRequest) { q.Public = public(b.s.key) }},
		"short key":      {q: func(q *keyRequest) { q.Public = q.Public[:31] }},
		"bad signature":  {after: func(x *trust.Envelope) { x.Signature[0] ^= 1 }},
		"nothing inside": {after: func(x *trust.Envelope) { *x = trust.Envelope{} }},
	} {
		q := keyRequest{Audience: audience, Role: answerRole, Public: public(stranger)}
		if x.q != nil {
			x.q(&q)
		}
		env, e := trust.SignKeyRequest(stranger, encode(t, q))
		f.must(e)
		if x.after != nil {
			x.after(&env)
		}
		b.set(proof, func([]byte) []byte { return encode(t, env) })
		if e = f.a.issue(); e == nil || !strings.Contains(e.Error(), "unusable answer key") {
			t.Errorf("%s: %v", name, e)
		}
	}
	b.set("", nil)
	f.must(f.a.issue())
	// It cannot be made a trusted key of another kind either.
	proven, e := proveAnswerKey(b.s.key)
	f.must(e)
	for _, r := range []keystore.Role{answerRole, keystore.Agent, keystore.Catalog} {
		if _, e = f.open("root").Approve(f.a.keys("root"), r, proven, time.Now()); e == nil {
			t.Error("approved as", r)
		}
	}
}

func TestAnswerKeyStays(t *testing.T) {
	r := setup(t)
	path := r.h.sub(answerName)
	a, e := r.h.answerKey()
	if e != nil {
		t.Fatal(e)
	}
	r.issue()
	if st, e := os.Stat(path); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	if b, e := r.h.answerKey(); e != nil || !a.Equal(b) {
		t.Fatal("another key after a restart", e)
	}
	// A damaged key is not quietly replaced.
	for _, bad := range []string{"", "xx", strings.Repeat("0", 62), strings.Repeat("z", 64)} {
		if e = os.WriteFile(path, []byte(bad), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = r.h.handler(time.Now); e == nil || !strings.Contains(e.Error(), "signing answers") {
			t.Fatalf("%q: %v", bad, e)
		}
	}
	// A lost one is, and works from the next approval on.
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	r.serve(time.Now)
	if e = r.ask(); !errors.Is(e, ErrRefused) {
		t.Fatal("answered with a key that nobody named:", e)
	}
	r.issue()
	if e = r.ask(); e != nil {
		t.Fatal(e)
	}
	// Two that start at once agree on one key.
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	got := make(chan string, 16)
	for range 16 {
		go func() { k, _ := r.h.answerKey(); got <- string(k) }()
	}
	one := <-got
	for range 15 {
		if x := <-got; x != one || x == "" {
			t.Fatal("two keys")
		}
	}
	if _, e = (&Home{dir: r.h.dir, cfg: Config{Duty: agentDuty}}).answerKey(); e == nil {
		t.Fatal("the agent's folder has an answer key")
	}
}

func TestPublishedPointerMustNameTheKey(t *testing.T) {
	r := setup(t)
	r.issue()
	b, d, e := r.h.published()
	if e != nil {
		t.Fatal(e)
	}
	_, set, _ := r.h.anchorState()
	s, e := r.h.store(issuerDuty, issuerDuty.file(r.keys))
	if e != nil {
		t.Fatal(e)
	}
	key, e := r.h.signer(s, set, keystore.Catalog)
	if e != nil {
		t.Fatal(e)
	}
	right := d.AnswerKey
	for name, k := range map[string][]byte{"none": nil, "another": bytes.Repeat([]byte{7}, 32), "right": right} {
		d.Sequence++
		d.AnswerKey = k
		if b.Head, e = anchor.SignHead(key, d); e != nil {
			t.Fatal(e)
		}
		if e = r.h.save(b, time.Now()); (e == nil) != (name == "right") {
			t.Errorf("%s: %v", name, e)
		}
	}
}

func TestOldAndExpired(t *testing.T) {
	f, b := tapped(t)
	h := f.open("agent")
	key := agentDuty.file(f.a.keys("agent"))
	ask := func(now time.Time) error { _, e := h.Ask(ctx, key, "local", "", 4096, now); return e }
	if e := ask(time.Now()); e != nil {
		t.Fatal(e)
	}
	if e := ask(time.Now().Add((headLife + 5) * time.Second)); !errors.Is(e, ErrRefused) {
		t.Error("a pointer that is over:", e)
	}
	if e := ask(time.Now().Add((keySetLife + 5) * time.Second)); !errors.Is(e, errOldKeys) {
		t.Error("a key list that is over:", e)
	}
	// Approved by the version before this one.
	d := f.open("service")
	pub, head, e := d.published()
	f.must(e)
	i := f.open("issuer")
	s, e := i.store(issuerDuty, issuerDuty.file(f.a.keys("issuer")))
	f.must(e)
	set, e := i.keySet(ctx)
	f.must(e)
	k, e := i.signer(s, set, keystore.Catalog)
	f.must(e)
	head.AnswerKey = nil
	head.Sequence++
	pub.Head, e = anchor.SignHead(k, head)
	f.must(e)
	f.must(statefile.Write(d.dir, bundleName, encode(t, pub), false))
	if e = ask(time.Now()); !errors.Is(e, errOldPointer) {
		t.Error("an approval from before:", e)
	}
	f.must(f.a.issue())
	if e = ask(time.Now()); e != nil {
		t.Error(e)
	}
	_ = b
}

func TestFollowingTheKeyList(t *testing.T) {
	f, _ := tapped(t)
	h := f.open("agent")
	ask := func() error { _, e := f.a.ask("local", 4096); return e }
	version := func() int64 { _, k, e := h.anchorState(); f.must(e); return k.Version }
	if !statefile.Exists(h.sub("anchor"), "anchor.json") || version() != 1 {
		t.Fatal("the agent's folder has no copy of the key list")
	}
	// Several changes under one root, seen late.
	f.must(f.a.rotate(keystore.Agent))
	f.must(f.a.rotate(keystore.Catalog))
	f.must(f.a.issue())
	f.must(ask())
	if version() != 3 {
		t.Fatal(version())
	}
	// A new root key, seen.
	f.must(f.a.rotate(keystore.Root))
	f.must(ask())
	f.must(f.a.rotate(keystore.Agent))
	f.must(ask())
	if version() != 5 {
		t.Fatal(version())
	}
	if _, e := f.open("issuer").NewPin(ctx); e == nil {
		t.Error("pin works outside the agent's folder")
	}
	// Several new root keys that this account did not see, with other changes in
	// between.
	f.must(f.a.rotate(keystore.Root))
	f.must(f.a.rotate(keystore.Agent))
	f.must(f.a.rotate(keystore.Root))
	f.must(f.a.rotate(keystore.Root))
	f.must(f.a.rotate(keystore.Agent))
	f.must(ask())
	if version() != 10 {
		t.Fatal(version())
	}
	service := f.open("service")
	if n := len(service.changes()); n != 4 {
		t.Fatal(n)
	}
	// The same, and the way there is lost.
	f.must(f.a.rotate(keystore.Root))
	f.must(f.a.rotate(keystore.Agent))
	f.must(os.Remove(service.sub(changesName)))
	for range 2 {
		if e := ask(); e == nil || e.Error() != errRoots.Error() {
			t.Fatal(e)
		}
	}
	p, e := h.NewPin(ctx)
	f.must(e)
	s, e := f.open("service").Status(time.Now())
	f.must(e)
	if p.New != s.RootKey || p.Old == p.New || len(p.Old) != 64 {
		t.Fatal(p.Old, p.New, s.RootKey)
	}
	before, _ := os.ReadFile(h.sub("anchor/anchor.json"))
	bad := p
	bad.list.Signatures = nil
	if e = h.Accept(bad, time.Now()); e == nil || !strings.Contains(e.Error(), "nothing was changed") {
		t.Fatal(e)
	}
	if after, _ := os.ReadFile(h.sub("anchor/anchor.json")); !bytes.Equal(before, after) || len(after) == 0 {
		t.Fatal("a failed pin lost the old list")
	}
	if ask() == nil {
		t.Fatal("trusted before anyone agreed")
	}
	f.must(h.Accept(p, time.Now()))
	f.must(ask())
	// A folder that was made before there was such a copy.
	f.must(os.RemoveAll(h.sub("anchor")))
	if p, e = h.NewPin(ctx); e != nil || p.Old != "" {
		t.Fatal(p.Old, e)
	}
	done := make(chan error, 8)
	for range 8 {
		go func() { done <- ask() }()
	}
	for range 8 {
		if e = <-done; e != nil {
			t.Error("asking at once with a new copy:", e)
		}
	}
	if version() != 12 {
		t.Fatal(version())
	}
	for range maxChanges + 3 {
		f.must(f.a.rotate(keystore.Root))
	}
	if n := len(service.changes()); n != maxChanges {
		t.Fatal(n)
	}
	if e = ask(); e == nil || e.Error() != errRoots.Error() {
		t.Fatal("followed a chain with a gap:", e)
	}
	f.must(os.RemoveAll(h.sub("anchor")))
	f.must(ask())
	// The latest changes are the ones that are kept.
	for range 3 {
		f.must(f.a.rotate(keystore.Root))
	}
	f.must(ask())
	// Interrupted while it was made.
	f.must(os.Remove(h.sub("anchor/anchor.json")))
	f.must(ask())
}

// Renewals and questions at the same time, from separate folders.
func TestAskingWhileRenewing(t *testing.T) {
	f, _ := tapped(t)
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			case <-time.After(150 * time.Millisecond):
				if e := f.a.issue(); e != nil {
					done <- e
					return
				}
			}
		}
	}()
	for i := range 20 {
		if _, e := f.a.ask("local", 4096); e != nil {
			t.Errorf("%d: %v", i, e)
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(stop)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}

func TestAssistantHearsAboutTampering(t *testing.T) {
	r := setup(t)
	for e, want := range map[error]string{ErrUnproven: "thrown away", errOldPointer: "wait two minutes", errOldKeys: "out of date", errRoots: "run pin"} {
		got := r.h.mcpServer(100, func(context.Context, string, int) (question, error) { return question{}, e }).Tools[0].Call(ctx, nil)
		if !got.IsError || !strings.Contains(got.Text, want) || got.Structured != nil {
			t.Errorf("%v: %+v", e, got)
		}
	}
	var none compiler.Package
	if p, e := (question{}).check(trust.Envelope{}); !errors.Is(e, ErrUnproven) || len(p.Entries) != len(none.Entries) {
		t.Fatal(e)
	}
}
