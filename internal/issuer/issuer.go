// Package issuer turns a signed instruction classification and a draft catalog
// into a signed catalog. It runs on the operator side, holds the catalog
// signing key only in memory, and is not a network service.
package issuer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/GoreeCloud/context/internal/authority"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/trust"
)

var ErrRefused = errors.New("catalog issuance refused")

// MaxAuthorityLifetime bounds how long one classification may be relied on.
const MaxAuthorityLifetime = 30 * 24 * 3600

// maxCatalogLifetime matches the limit enforced by trust.Verifier.
const maxCatalogLifetime = 3600

// AuthorityPayload is signed by whoever may classify instructions. That key is
// separate from the catalog key, so an issuer cannot invent founder authority.
type AuthorityPayload struct {
	Audience string             `json:"audience"`
	IssuedAt int64              `json:"issued_at"`
	Manifest authority.Manifest `json:"manifest"`
}

type Config struct {
	Audience     string
	AuthorityKey ed25519.PublicKey
	CatalogKey   ed25519.PrivateKey
}

// Issue verifies the classification, binds its mandatory instructions and
// platform into the draft, proves every grant is usable, then signs.
func Issue(c Config, classification trust.Envelope, q authority.Scope, draft trust.CatalogPayload, now time.Time) (trust.Envelope, error) {
	var empty trust.Envelope
	if len(c.AuthorityKey) != ed25519.PublicKeySize || len(c.CatalogKey) != ed25519.PrivateKeySize || c.AuthorityKey.Equal(c.CatalogKey.Public()) || c.Audience == "" || now.IsZero() {
		return empty, ErrRefused
	}
	var p AuthorityPayload
	n := now.Unix()
	if trust.VerifyAuthority(c.AuthorityKey, classification, &p) != nil || p.Audience != c.Audience || p.IssuedAt <= 0 || p.IssuedAt > n || p.Manifest.ExpiresAt-p.IssuedAt > MaxAuthorityLifetime {
		return empty, ErrRefused
	}
	if draft.Audience != c.Audience || draft.IssuedAt <= 0 || draft.IssuedAt > n || draft.ExpiresAt <= n || draft.ExpiresAt-draft.IssuedAt > maxCatalogLifetime || draft.ExpiresAt > p.Manifest.ExpiresAt {
		return empty, ErrRefused
	}
	// A catalog must not outlive the answer it encodes. If an applicable clause
	// takes effect sooner, the caller has to issue a shorter catalog.
	if next := authority.NextChange(p.Manifest, q, now); next != 0 && next < draft.ExpiresAt {
		return empty, ErrRefused
	}
	bound, err := authority.BindCatalog(p.Manifest, q, draft.Catalog, now)
	if err != nil || len(bound.Grants) == 0 {
		return empty, ErrRefused
	}
	// Fail here rather than at request time when a grant omits a mandatory
	// instruction, has expired or cannot receive it externally.
	for _, g := range bound.Grants {
		r := resolver.Request{Principal: g.Principal, Destination: g.Destination, Workspace: bound.Workspace, Project: bound.Project, Platform: bound.Platform, Budget: g.MaxBudget}
		if _, err := resolver.Permitted(bound, r, now); err != nil {
			return empty, ErrRefused
		}
	}
	draft.Catalog = bound
	raw, err := json.Marshal(draft)
	if err != nil {
		return empty, ErrRefused
	}
	out, err := trust.SignCatalog(c.CatalogKey, raw)
	if err != nil {
		return empty, ErrRefused
	}
	return out, nil
}
