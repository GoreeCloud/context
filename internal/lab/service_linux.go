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
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/GoreeCloud/context/internal/anchor"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/gateway"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/localsource"
	"github.com/GoreeCloud/context/internal/replay"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
	"github.com/GoreeCloud/context/internal/strictjson"
	"github.com/GoreeCloud/context/internal/trust"
)

const (
	socketName  = "context.sock"
	maxRequest  = 64 * 1024
	maxResponse = 2 * 1024 * 1024
	maxParallel = 4
)

// ErrRefused is all an agent learns when a request is not served.
var ErrRefused = errors.New("context refused the request")

type service struct {
	home   *Home
	anchor *anchor.Anchor
	ledger *replay.Ledger
	files  *localsource.Backend
	clock  func() time.Time
	slots  chan struct{}
}

// Handler serves requests using public keys and published documents only. It
// never opens the key store.
func (h *Home) handler(clock func() time.Time) (*service, error) {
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
	return &service{home: h, anchor: a, ledger: l, files: f, clock: clock, slots: make(chan struct{}, maxParallel)}, nil
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/current" && r.Method == http.MethodGet:
		// The digest names a catalog but reveals nothing in it.
		_, d, e := s.home.published()
		if e != nil {
			reply(w, http.StatusServiceUnavailable, map[string]string{"error": "nothing published"})
			return
		}
		reply(w, http.StatusOK, map[string]string{"catalog_digest": d.CatalogDigest})
	case r.URL.Path == "/v1/compile" && r.Method == http.MethodPost:
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		default:
			reply(w, http.StatusTooManyRequests, map[string]string{"error": "busy"})
			return
		}
		p, e := s.compile(w, r)
		if e != nil {
			reply(w, http.StatusForbidden, map[string]string{"error": "context unavailable"})
			return
		}
		reply(w, http.StatusOK, p)
	default:
		reply(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (s *service) compile(w http.ResponseWriter, r *http.Request) (compiler.Package, error) {
	var none compiler.Package
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	if e != nil {
		return none, ErrRefused
	}
	var req trust.Envelope
	if strictjson.Decode(raw, &req) != nil {
		return none, ErrRefused
	}
	b, _, e := s.home.published()
	if e != nil {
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
	p, e := g.Compile(r.Context(), b.Catalog, req, b.Acquisitions)
	if e != nil {
		return none, ErrRefused
	}
	return p, nil
}

// listen opens a Unix socket inside the private home. There is no TCP listener.
func (h *Home) listen() (net.Listener, error) {
	path := h.sub(socketName)
	if len(path) > 100 {
		return nil, errors.New("the home path is too long for a socket; use a shorter one")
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
	if os.Chmod(path, 0600) != nil {
		_ = l.Close()
		return nil, errors.New("the local socket cannot be made private")
	}
	return l, nil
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
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 * 1024}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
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

func (h *Home) client() *http.Client {
	return &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", h.sub(socketName))
	}}}
}

func (h *Home) call(ctx context.Context, method, path string, body []byte, out any) error {
	r, e := http.NewRequestWithContext(ctx, method, "http://context"+path, bytes.NewReader(body))
	if e != nil {
		return errors.New("the request cannot be built")
	}
	resp, e := h.client().Do(r)
	if e != nil {
		return errors.New("the service is not running for this home")
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if e != nil || len(raw) > maxResponse {
		return errors.New("the service sent an unusable answer")
	}
	if resp.StatusCode != http.StatusOK {
		return ErrRefused
	}
	if strictjson.Decode(raw, out) != nil {
		return errors.New("the service sent an unusable answer")
	}
	return nil
}

// agentKey unlocks the current agent key with the agent's own unlock file.
func (h *Home) agentKey(file string) (ed25519.PrivateKey, error) {
	s, e := h.store(agentDuty, file)
	if e != nil {
		return nil, e
	}
	_, set, e := h.anchorState()
	if e != nil {
		return nil, e
	}
	return h.signer(s, set, keystore.Agent)
}

// sign builds one fresh request as the lab's agent.
func (h *Home) sign(ctx context.Context, agentFile, destination, platform string, budget int, now time.Time) (trust.Envelope, error) {
	var none trust.Envelope
	key, e := h.agentKey(agentFile)
	if e != nil {
		return none, e
	}
	var current struct {
		Digest string `json:"catalog_digest"`
	}
	if e = h.call(ctx, http.MethodGet, "/v1/current", nil, &current); e != nil {
		return none, e
	}
	nonce := make([]byte, 32)
	if _, e = rand.Read(nonce); e != nil {
		return none, errors.New("no random source")
	}
	n := now.Unix()
	raw, e := json.Marshal(trust.RequestPayload{Audience: audience, CatalogDigest: current.Digest, Nonce: hex.EncodeToString(nonce), IssuedAt: n, ExpiresAt: n + 60, Request: resolver.Request{Principal: h.cfg.Principal, Destination: destination, Workspace: h.cfg.Workspace, Project: h.cfg.Project, Platform: platform, Budget: budget}})
	if e != nil {
		return none, errors.New("the request cannot be encoded")
	}
	env, e := trust.SignRequest(key, raw)
	if e != nil {
		return none, errors.New("the request cannot be signed")
	}
	return env, nil
}

func (h *Home) send(ctx context.Context, env trust.Envelope) (compiler.Package, error) {
	var p compiler.Package
	raw, e := json.Marshal(env)
	if e != nil {
		return p, errors.New("the request cannot be encoded")
	}
	if e = h.call(ctx, http.MethodPost, "/v1/compile", raw, &p); e != nil {
		return compiler.Package{}, e
	}
	return p, nil
}

// Ask signs a request as the lab's agent and returns the service's answer.
func (h *Home) Ask(ctx context.Context, agentFile, destination string, budget int, now time.Time) (compiler.Package, error) {
	env, e := h.sign(ctx, agentFile, destination, h.cfg.Platform, budget, now)
	if e != nil {
		return compiler.Package{}, e
	}
	return h.send(ctx, env)
}
