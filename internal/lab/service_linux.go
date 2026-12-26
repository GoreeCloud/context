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
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/GoreeCloud/context/internal/anchor"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/gateway"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/localsource"
	"github.com/GoreeCloud/context/internal/replay"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
	"github.com/GoreeCloud/context/internal/statefile"
	"github.com/GoreeCloud/context/internal/strictjson"
	"github.com/GoreeCloud/context/internal/trust"
)

const (
	socketName  = "context.sock"
	maxRequest  = 64 * 1024
	maxResponse = 3 * 1024 * 1024 // A signed answer carries its content encoded.
)

// ErrRefused is all an agent learns when a request is not served.
var ErrRefused = errors.New("context refused the request")

// ErrBusy says nothing about the request: the caller's account has sent too much
// at the moment.
var ErrBusy = errors.New("context is busy with other requests from this account; try again in a few seconds")

func isQueueFull(e error) bool { return errors.Is(e, syscall.EAGAIN) }

type service struct {
	home   *Home
	anchor *anchor.Anchor
	ledger *replay.Ledger
	files  *localsource.Backend
	clock  func() time.Time
	fair   *fair
	key    ed25519.PrivateKey // Signs answers.
	desks  chan struct{}      // For questions that are worked on.
}

// At the same moment. Searching needs about eight times the size of the files,
// and the unit has a limit for memory. The others wait, like in a queue.
const maxDesks = 4

// Handler serves requests using public keys and published documents. The only
// private key it has is the one for its answers.
func (h *Home) handler(clock func() time.Time) (*service, error) {
	if h.cfg.Duty != "" {
		return nil, fmt.Errorf("this folder belongs to the %s; serve needs the service's folder", h.cfg.Duty)
	}
	a, _, e := h.anchorState()
	if e != nil {
		return nil, e
	}
	l, e := replay.Open(h.sub("replay"))
	if e != nil {
		return nil, errors.New("replay state is missing or damaged")
	}
	f, e := localsource.New(h.cfg.Source)
	if e != nil {
		return nil, errors.New("the source folder cannot be opened")
	}
	k, e := h.answerKey()
	if e != nil {
		return nil, e
	}
	return &service{home: h, key: k, anchor: a, ledger: l, files: f, clock: clock, fair: newFair(), desks: make(chan struct{}, maxDesks)}, nil
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k := looking
	if r.Method == http.MethodPost {
		k = writing
		if r.URL.Path == "/v1/compile" {
			k = asking
		}
	}
	end, ok := s.fair.begin(r.Context(), account(r), k)
	if !ok {
		tooBusy(w)
		return
	}
	defer end()
	switch {
	case r.URL.Path == "/v1/current" && r.Method == http.MethodGet:
		// The digest names a catalog but reveals nothing in it.
		b, d, e := s.home.published()
		if e != nil {
			reply(w, http.StatusServiceUnavailable, map[string]string{"error": "nothing published"})
			return
		}
		reply(w, http.StatusOK, current{Digest: d.CatalogDigest, Head: b.Head})
	case r.URL.Path == "/v1/origin" && r.Method == http.MethodGet:
		// Whether Drive can be asked, and nothing about any file.
		reply(w, http.StatusOK, s.home.origin())
	case r.URL.Path == "/v1/keys" && r.Method == http.MethodGet:
		// Public keys and the agent's name.
		k, e := s.anchor.Signed()
		if e != nil {
			reply(w, http.StatusServiceUnavailable, map[string]string{"error": "no key list"})
			return
		}
		reply(w, http.StatusOK, k)
	case r.URL.Path == "/v1/key-changes" && r.Method == http.MethodGet:
		reply(w, http.StatusOK, keyChanges{s.home.changes()})
	case r.URL.Path == "/v1/answer-key" && r.Method == http.MethodGet:
		k, e := proveAnswerKey(s.key)
		if e != nil {
			reply(w, http.StatusServiceUnavailable, map[string]string{"error": "no answer key"})
			return
		}
		reply(w, http.StatusOK, k)
	case r.URL.Path == "/v1/keys" && r.Method == http.MethodPost:
		s.write(w, r, maxKeyList, s.acceptKeys)
	case r.URL.Path == "/v1/publish" && r.Method == http.MethodPost:
		s.write(w, r, maxBundle, s.acceptBundle)
	case r.URL.Path == "/v1/compile" && r.Method == http.MethodPost:
		p, e := s.compile(w, r)
		if errors.Is(e, ErrBusy) {
			tooBusy(w)
			return
		}
		if e != nil {
			reply(w, http.StatusForbidden, map[string]string{"error": "context unavailable"})
			return
		}
		reply(w, http.StatusOK, p)
	default:
		reply(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

// write takes a signed document. Whoever sends it, only its signatures and its
// order decide whether it is accepted.
func (s *service) write(w http.ResponseWriter, r *http.Request, max int64, accept func([]byte) error) {
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if e != nil || accept(raw) != nil {
		reply(w, http.StatusForbidden, map[string]string{"error": "not accepted"})
		return
	}
	reply(w, http.StatusOK, accepted{OK: true})
}

func (s *service) acceptKeys(raw []byte) error {
	var next anchor.SignedKeySet
	if strictjson.Decode(raw, &next) != nil {
		return ErrRefused
	}
	// Delivering the list already in force is harmless.
	if now, e := s.anchor.Signed(); e == nil && sameKeys(now, next) {
		return nil
	}
	before, e := s.anchor.Current()
	if e != nil {
		return e
	}
	if e = s.anchor.Update(next, s.clock()); e != nil {
		return e
	}
	if after, e := s.anchor.Current(); e == nil && !anchor.SameRoots(before, after) {
		s.home.remember(next)
	}
	return nil
}

func (s *service) acceptBundle(raw []byte) error {
	var b bundle
	if strictjson.Decode(raw, &b) != nil {
		return ErrRefused
	}
	unlock, e := statefile.Lock(s.home.dir, "issue.lock")
	if e != nil {
		return ErrRefused
	}
	defer unlock()
	return s.home.save(b, s.clock())
}

func (s *service) compile(w http.ResponseWriter, r *http.Request) (trust.Envelope, error) {
	var none trust.Envelope
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	if e != nil {
		return none, ErrRefused
	}
	var req trust.Envelope
	if strictjson.Decode(raw, &req) != nil {
		return none, ErrRefused
	}
	b, d, e := s.home.published()
	if e != nil || !s.named(d) {
		return none, ErrRefused
	}
	v, e := s.anchor.Verifier(b.Head, s.home.scope(), req, s.ledger, s.clock())
	if e != nil {
		return none, ErrRefused
	}
	g, e := gateway.New(v, map[string]source.Backend{sourceID: s.files}, s.clock)
	if e != nil {
		return none, ErrRefused
	}
	wait := time.NewTimer(s.fair.wait)
	defer wait.Stop()
	select {
	case s.desks <- struct{}{}:
	case <-wait.C:
		return none, ErrBusy
	case <-r.Context().Done():
		return none, ErrRefused
	}
	p, e := func() (compiler.Package, error) {
		defer func() { <-s.desks }() // Also if this goes wrong badly.
		return g.Compile(r.Context(), b.Catalog, req, b.Acquisitions)
	}()
	if e != nil {
		return none, ErrRefused
	}
	out, e := s.answer(req, d.CatalogDigest, p)
	if e != nil {
		return none, ErrRefused
	}
	return out, nil
}

// listen opens a Unix socket inside the private home. There is no TCP listener.
func (h *Home) listen() (net.Listener, error) {
	path, mode := h.socket(), os.FileMode(0600)
	if h.cfg.Socket != "" {
		mode = 0666 // The folder decides who can reach it.
	}
	if len(path) > 100 {
		return nil, errors.New("the socket path is too long; use a shorter one")
	}
	if !h.safePlace() {
		return nil, errPlace
	}
	if st, e := os.Lstat(filepath.Dir(path)); e != nil || !st.IsDir() || owner(st) != os.Geteuid() || st.Mode().Perm()&0022 != 0 {
		return nil, errors.New("the socket's folder must exist, belong to the service's account and be writable by no one else")
	}
	if st, e := os.Lstat(path); e == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("something else is using the socket name")
		}
		if c, e := net.DialTimeout("unix", path, time.Second); e == nil {
			_ = c.Close()
			return nil, errors.New("the service is already running for this home")
		}
		if os.Remove(path) != nil {
			return nil, errors.New("an old socket cannot be removed")
		}
	}
	l, e := net.Listen("unix", path)
	if e != nil {
		return nil, errors.New("the local socket cannot be opened")
	}
	if os.Chmod(path, mode) != nil {
		_ = l.Close()
		return nil, errors.New("the local socket cannot be made private")
	}
	return l, nil
}

func (s *service) server() *http.Server {
	return &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 * 1024, ConnContext: withAccount}
}

// Serve runs until ctx ends. ready is called once requests are accepted.
func (h *Home) Serve(ctx context.Context, clock func() time.Time, ready func()) error {
	s, e := h.handler(clock)
	if e != nil {
		return e
	}
	defer s.files.Close()
	l, e := h.listen()
	if e != nil {
		return e
	}
	srv := s.server()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(s.fair.listener(l)) }()
	if ready != nil {
		ready()
	}
	select {
	case e = <-done:
		return errors.New("the service stopped unexpectedly")
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(stop)
		return nil
	}
}

// client reports in reached whether a connection was made.
func (h *Home) client(reached *atomic.Bool) *http.Client {
	return &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, e := dial(ctx, h.socket())
		reached.Store(e == nil)
		return c, e
	}}}
}

func (h *Home) call(ctx context.Context, method, path string, body []byte, out any) error {
	if !h.safePlace() {
		return errPlace
	}
	if !h.genuineSocket() {
		return errNoService
	}
	r, e := http.NewRequestWithContext(ctx, method, "http://context"+path, bytes.NewReader(body))
	if e != nil {
		return errors.New("the request cannot be built")
	}
	var reached atomic.Bool
	resp, e := h.client(&reached).Do(r)
	// In a flood, a connection over the limit may be closed without an answer.
	if e != nil && ctx.Err() == nil && (isQueueFull(e) || reached.Load()) {
		return ErrBusy
	}
	if e != nil {
		return errNoService
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if e != nil || len(raw) > maxResponse {
		return errors.New("the service sent an unusable answer")
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return ErrBusy
	}
	if resp.StatusCode != http.StatusOK {
		return ErrRefused
	}
	if strictjson.Decode(raw, out) != nil {
		return errors.New("the service sent an unusable answer")
	}
	return nil
}

// sign builds one fresh request as the lab's agent. Before that it checks who may
// answer it.
func (h *Home) sign(ctx context.Context, agentFile, destination, platform, words string, budget int, now time.Time) (question, error) {
	var none question
	s, e := h.store(agentDuty, agentFile)
	if e != nil {
		return none, e
	}
	a, set, e := h.follow(ctx, now)
	if e != nil {
		return none, e
	}
	if set.ExpiresAt <= now.Unix() {
		return none, errOldKeys
	}
	key, e := h.signer(s, set, keystore.Agent)
	if e != nil {
		return none, e
	}
	var cur current
	if e = h.call(ctx, http.MethodGet, "/v1/current", nil, &cur); e != nil {
		return none, e
	}
	answers, digest, e := a.Answering(cur.Head, h.scope(), now)
	if errors.Is(e, anchor.ErrNoAnswerKey) {
		return none, errOldPointer
	}
	if e != nil {
		// A pointer that is simply over means that nothing is approved now.
		var d anchor.Head
		if strictjson.Decode(cur.Head.Payload, &d) == nil && d.ExpiresAt <= now.Unix() {
			return none, ErrRefused
		}
		return none, ErrUnproven
	}
	nonce := make([]byte, 32)
	if _, e = rand.Read(nonce); e != nil {
		return none, errors.New("no random source")
	}
	n := now.Unix()
	raw, e := json.Marshal(trust.RequestPayload{Audience: audience, CatalogDigest: digest, Nonce: hex.EncodeToString(nonce), IssuedAt: n, ExpiresAt: n + 60, Request: resolver.Request{Principal: h.cfg.Principal, Destination: destination, Workspace: h.cfg.Workspace, Project: h.cfg.Project, Platform: platform, Budget: budget, Question: words}})
	if e != nil {
		return none, errors.New("the request cannot be encoded")
	}
	env, e := trust.SignRequest(key, raw)
	if e != nil {
		return none, errors.New("the request cannot be signed")
	}
	return question{Request: env, Answer: answers}, nil
}

func (h *Home) send(ctx context.Context, q question) (compiler.Package, error) {
	raw, e := json.Marshal(q.Request)
	if e != nil {
		return compiler.Package{}, errors.New("the request cannot be encoded")
	}
	var got trust.Envelope
	if e = h.call(ctx, http.MethodPost, "/v1/compile", raw, &got); e != nil {
		return compiler.Package{}, e
	}
	return q.check(got)
}

// Ask signs a request as the lab's agent and returns the service's answer. With
// a question, only the matching parts of the files come back. Rules stay whole.
func (h *Home) Ask(ctx context.Context, agentFile, destination, words string, budget int, now time.Time) (compiler.Package, error) {
	return h.exchange(ctx, func(ctx context.Context) (question, error) {
		return h.sign(ctx, agentFile, destination, h.cfg.Platform, words, budget, now)
	})
}

// exchange sends one signed request. A request names the catalog it was made
// for, and a renewal can put a newer one in its place on the way. Then a refusal
// is followed by one new request. The same goes for something that cannot be
// proven, because two programs under one account can overtake each other.
func (h *Home) exchange(ctx context.Context, sign func(context.Context) (question, error)) (compiler.Package, error) {
	for again := false; ; again = true {
		q, e := sign(ctx)
		var p compiler.Package
		if e == nil {
			p, e = h.send(ctx, q)
		}
		if again || !errors.Is(e, ErrUnproven) && (!errors.Is(e, ErrRefused) || !h.overtaken(ctx, q)) {
			return p, h.why(ctx, e, time.Now())
		}
	}
}

// overtaken reports whether another catalog is in force than the one a request
// was made for.
func (h *Home) overtaken(ctx context.Context, q question) bool {
	var r trust.RequestPayload
	var now current
	return strictjson.Decode(q.Request.Payload, &r) == nil && h.call(ctx, http.MethodGet, "/v1/current", nil, &now) == nil && now.Digest != r.CatalogDigest
}
