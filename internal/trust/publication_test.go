package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
)

func TestCheckPublication(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n := now.Unix()
	key := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		p, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return p, k
	}
	cp, ck := key()
	ap, ak := key()
	_, other := key()
	encode := func(v any) []byte { b, _ := json.Marshal(v); return b }
	catalog := func(k ed25519.PrivateKey, edit func(*CatalogPayload)) Envelope {
		p := CatalogPayload{Audience: "a", IssuedAt: n, ExpiresAt: n + 600, Catalog: resolver.Catalog{Workspace: "w", Project: "p", Sources: []resolver.Source{{ID: "one"}, {ID: "two"}}}}
		if edit != nil {
			edit(&p)
		}
		e, err := SignCatalog(k, encode(p))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	good := catalog(ck, nil)
	list := func(k ed25519.PrivateKey, id string, edit func(*AcquisitionPayload), of ...Envelope) Envelope {
		p := AcquisitionPayload{Audience: "a", CatalogDigest: Digest(append(of, good)[0].Payload), Manifest: source.Manifest{Source: id, Workspace: "w", Project: "p", IssuedAt: n, ExpiresAt: n + 60}}
		if edit != nil {
			edit(&p)
		}
		e, err := SignAcquisition(k, encode(p))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	one, two := list(ak, "one", nil), list(ak, "two", nil)
	c := Config{Audience: "a", CatalogKey: cp, AcquisitionKey: ap, CurrentCatalogDigest: Digest(good.Payload)}
	for _, lists := range [][]Envelope{{one, two}, {two, one}} {
		if e := CheckPublication(c, good, lists, now); e != nil {
			t.Fatal(e)
		}
	}
	both := []Envelope{one, two}
	late, foreign := catalog(ck, func(p *CatalogPayload) { p.ExpiresAt = n + 3601 }), catalog(ck, func(p *CatalogPayload) { p.Audience = "b" })
	// These lists do match their catalogs, so only the catalog is at fault.
	lateLists := []Envelope{list(ak, "one", nil, late), list(ak, "two", nil, late)}
	foreignLists := []Envelope{list(ak, "one", nil, foreign), list(ak, "two", nil, foreign)}
	for name, x := range map[string]struct {
		c     Config
		cat   Envelope
		lists []Envelope
		now   time.Time
	}{
		"no lists":               {c, good, nil, now},
		"a list missing":         {c, good, []Envelope{one}, now},
		"an unknown source":      {c, good, []Envelope{one, two, list(ak, "three", nil)}, now},
		"unknown in place":       {c, good, []Envelope{one, list(ak, "three", nil)}, now},
		"one twice":              {c, good, []Envelope{one, one}, now},
		"list by another key":    {c, good, []Envelope{one, list(other, "two", nil)}, now},
		"list by the issuer":     {c, good, []Envelope{one, list(ck, "two", nil)}, now},
		"other catalog's list":   {c, good, []Envelope{one, list(ak, "two", func(p *AcquisitionPayload) { p.CatalogDigest = Digest(nil) })}, now},
		"other workspace's list": {c, good, []Envelope{one, list(ak, "two", func(p *AcquisitionPayload) { p.Manifest.Workspace = "x" })}, now},
		"other project's list":   {c, good, []Envelope{one, list(ak, "two", func(p *AcquisitionPayload) { p.Manifest.Project = "x" })}, now},
		"expired lists":          {c, good, both, now.Add(time.Minute)},
		"future catalog":         {c, good, both, now.Add(-time.Second)},
		"catalog by another key": {c, catalog(other, nil), both, now},
		"not the current one":    {Config{Audience: "a", CatalogKey: cp, AcquisitionKey: ap, CurrentCatalogDigest: Digest(nil)}, good, both, now},
		"catalog lasts too long": {Config{Audience: "a", CatalogKey: cp, AcquisitionKey: ap, CurrentCatalogDigest: Digest(late.Payload)}, late, lateLists, now},
		"another audience":       {Config{Audience: "a", CatalogKey: cp, AcquisitionKey: ap, CurrentCatalogDigest: Digest(foreign.Payload)}, foreign, foreignLists, now},
		"no catalog key":         {Config{Audience: "a", AcquisitionKey: ap, CurrentCatalogDigest: Digest(good.Payload)}, good, both, now},
		"no list key":            {Config{Audience: "a", CatalogKey: cp, CurrentCatalogDigest: Digest(good.Payload)}, good, both, now},
		"no clock":               {c, good, both, time.Time{}},
	} {
		if CheckPublication(x.c, x.cat, x.lists, x.now) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
