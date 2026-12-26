//go:build linux

package gateway

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/opencloud"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
	"github.com/GoreeCloud/context/internal/trust"
)

// TestLivePipeline runs signed authorization, a live read and compilation with
// the same private settings as the opencloud package's TestLive. Keys are
// generated for the run. It never logs names, addresses or content.
func TestLivePipeline(t *testing.T) {
	path := os.Getenv("GC_CONTEXT_LIVE_CONFIG")
	if path == "" {
		t.Skip("GC_CONTEXT_LIVE_CONFIG is not set")
	}
	var c struct {
		Origin     string            `json:"origin"`
		SpaceID    string            `json:"space_id"`
		SharedID   string            `json:"shared_id"`
		Files      map[string]string `json:"files"`
		Credential string            `json:"credential"`
		CA         string            `json:"ca"`
	}
	var k struct {
		Username, Token, Secret string
		TokenURL                string `json:"token_url"`
		ClientID                string `json:"client_id"`
	}
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, &c) != nil {
		t.Fatal("live configuration is not readable")
	}
	raw, e = os.ReadFile(c.Credential)
	if e != nil || json.Unmarshal(raw, &k) != nil {
		t.Fatal("live credential is not readable")
	}
	cfg := opencloud.Config{Origin: c.Origin, SpaceID: c.SpaceID, FolderID: c.SharedID, Username: k.Username, Token: k.Token}
	if k.TokenURL != "" {
		cfg.SignIn = &opencloud.SignIn{TokenURL: k.TokenURL, ClientID: k.ClientID, Secret: k.Secret}
	}
	if c.CA != "" {
		raw, e := os.ReadFile(c.CA)
		if cfg.RootCAs = x509.NewCertPool(); e != nil || !cfg.RootCAs.AppendCertsFromPEM(raw) {
			t.Fatal("private authority is not readable")
		}
	}
	live, e := opencloud.New(cfg)
	if e != nil {
		t.Fatal("backend configuration refused")
	}
	w := setup(t)
	w.now = time.Now().Unix()
	n := w.now
	rule := compiler.Ref{Source: "docs", ID: "rule", Revision: "r1"}
	state := compiler.Ref{Source: "docs", ID: "state", Revision: "r1"}
	files := map[compiler.Ref]string{rule: "rule.md", state: "state.md"}
	var pins []resolver.Pin
	var bindings []source.Binding
	for _, r := range []compiler.Ref{rule, state} {
		m, _, e := live.Snapshot(context.Background(), files[r], 4096)
		if e != nil || m.SHA256 != c.Files[files[r]] {
			t.Fatal("live file missing or different")
		}
		kind := "knowledge"
		if r == rule {
			kind = "instruction"
		}
		pins = append(pins, resolver.Pin{Ref: r, Kind: kind, SHA256: m.SHA256})
		bindings = append(bindings, source.Binding{Ref: r, RelativePath: files[r], Expected: m})
	}
	w.cat = trust.CatalogPayload{Audience: "context", IssuedAt: n - 5, ExpiresAt: n + 600, Catalog: resolver.Catalog{
		Workspace: "w", Project: "p", Platform: "linux",
		Sources:  []resolver.Source{{ID: "docs", ValidUntil: n + 600, Pins: pins}},
		Required: []compiler.Ref{rule},
		Grants:   []resolver.Grant{{Principal: "agent", Destination: "local", ValidUntil: n + 600, MaxBudget: 4096, Records: []compiler.Ref{rule, state}}},
	}}
	w.req.IssuedAt, w.req.ExpiresAt, w.req.Request.Budget = n-5, n+120, 4096
	w.manifests = []trust.AcquisitionPayload{{Audience: "context", Manifest: source.Manifest{Source: "docs", Workspace: "w", Project: "p", IssuedAt: n - 5, ExpiresAt: n + 120, Bindings: bindings}}}
	s := w.sign(nil)
	s.g.backends["docs"] = live
	p, e := s.run()
	if e != nil || len(p.Entries) != 2 || p.Entries[0].Ref != rule || !p.Entries[0].Required || resolver.Hash(p.Entries[0].Content) != c.Files["rule.md"] {
		t.Fatal("live pipeline did not return the expected package")
	}
	p, e = s.run()
	denied(t, p, e)
	// The live file no longer matches what was approved.
	w.req.Nonce = trust.Digest([]byte("stale"))
	w.manifests[0].Manifest.Bindings[0].Expected.ETag = `"stale"`
	s = w.sign(nil)
	s.g.backends["docs"] = live
	p, e = s.run()
	denied(t, p, e)
	t.Log("live package compiled; replay and stale revision refused")
}
