//go:build linux

// Package lab joins the Context parts on one machine for trying them out. It
// keeps every key, including the root key, in one encrypted store. A real
// deployment must keep the root key offline and separate the issuer, the
// source refresher, the service and the agents.
package lab

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GoreeCloud/context/internal/anchor"
	"github.com/GoreeCloud/context/internal/authority"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/issuer"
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
	audience   = "gc-context-lab"
	sourceID   = "local"
	configName = "config.json"
	bundleName = "published.json"
	maxBundle  = 4 * 1024 * 1024

	keySetLife  = 30 * 24 * 3600
	keyLife     = 365 * 24 * 3600
	catalogLife = 3600
	headLife    = 600
	// ManifestLife is how long a published bundle can be served before the
	// next Issue. It is the shortest of the lifetimes.
	ManifestLife = 300
)

// Config is written once by Init and holds no secret.
type Config struct {
	Version   int    `json:"version"`
	Workspace string `json:"workspace"`
	Project   string `json:"project"`
	Platform  string `json:"platform"`
	Principal string `json:"principal"`
	Source    string `json:"source"`
}

// Policy is written by the operator. It says what each file is and who may
// receive it. File content never decides this.
type Policy struct {
	Files          []File   `json:"files"`
	RequiredTopics []string `json:"required_topics"`
	Grants         []Grant  `json:"grants"`
}
type File struct {
	ID       string `json:"id"`
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	External bool   `json:"external_allowed,omitempty"`
	// Instructions only.
	Tier  string `json:"tier,omitempty"`
	Topic string `json:"topic,omitempty"`
	Value string `json:"value,omitempty"`
}
type Grant struct {
	Destination string   `json:"destination"`
	External    bool     `json:"external,omitempty"`
	MaxBudget   int      `json:"max_budget"`
	Files       []string `json:"files"`
}

// bundle is replaced as one file, so a reader never sees a mixed set.
type bundle struct {
	Catalog      trust.Envelope   `json:"catalog"`
	Head         trust.Envelope   `json:"head"`
	Acquisitions []trust.Envelope `json:"acquisitions"`
}

type Home struct {
	dir string
	cfg Config
}

var tiers = map[string]authority.Tier{"instructions": authority.Instructions, "policies": authority.Policies, "standards": authority.Standards, "rules": authority.Rules, "requirements": authority.Requirements, "preferences": authority.Preferences}

func (h *Home) sub(name string) string { return filepath.Join(h.dir, name) }
func (h *Home) scope() anchor.Scope {
	return anchor.Scope{Workspace: h.cfg.Workspace, Project: h.cfg.Project, Platform: h.cfg.Platform}
}

func readPrivate(path string, max int) ([]byte, error) {
	return statefile.Read(filepath.Dir(path), filepath.Base(path), max)
}

// store unlocks the key store with a wrapping key kept outside the home.
func (h *Home) store(wrapping string) (*keystore.Store, error) {
	raw, e := readPrivate(wrapping, 128)
	if e != nil {
		return nil, errors.New("the wrapping key file must be a private file in a private folder")
	}
	k, e := hex.DecodeString(strings.TrimSpace(string(raw)))
	if e != nil {
		return nil, errors.New("the wrapping key file is not valid")
	}
	s, e := keystore.Open(h.sub("keys"), k)
	if e != nil {
		return nil, errors.New("the key store cannot be opened")
	}
	return s, nil
}

func inside(dir, path string) bool {
	r, e := filepath.Rel(dir, path)
	return e != nil || r == "." || !strings.HasPrefix(r, ".."+string(filepath.Separator)) && r != ".."
}

// Init creates a new home and wrapping key. It refuses to reuse either path.
func Init(dir, wrapping string, c Config, now time.Time) (*Home, error) {
	var e error
	for _, p := range []*string{&dir, &wrapping, &c.Source} {
		if *p == "" {
			return nil, errors.New("home, wrapping key and source paths are required")
		}
		if *p, e = filepath.Abs(*p); e != nil {
			return nil, errors.New("invalid path")
		}
	}
	if c.Source, e = filepath.EvalSymlinks(c.Source); e != nil {
		return nil, errors.New("the source folder does not exist")
	}
	// Compare real locations, so an alias cannot hide one inside another.
	for _, p := range []*string{&dir, &wrapping} {
		parent, e := filepath.EvalSymlinks(filepath.Dir(*p))
		if e != nil {
			return nil, errors.New("the home and the wrapping key each need an existing parent folder")
		}
		*p = filepath.Join(parent, filepath.Base(*p))
	}
	c.Version = 1
	if inside(dir, wrapping) || inside(dir, c.Source) || inside(c.Source, dir) || inside(c.Source, wrapping) {
		return nil, errors.New("keep the home, the wrapping key and the source folder separate")
	}
	if st, e := os.Stat(c.Source); e != nil || !st.IsDir() {
		return nil, errors.New("the source folder does not exist")
	}
	if !statefile.Dir(filepath.Dir(wrapping)) {
		return nil, errors.New("the wrapping key's folder must be private to you (mode 0700)")
	}
	if e = os.Mkdir(dir, 0700); e != nil {
		return nil, errors.New("the home folder must not exist yet")
	}
	h := &Home{dir: dir, cfg: c}
	secret := make([]byte, 32)
	if _, e = rand.Read(secret); e != nil {
		return nil, errors.New("no random source")
	}
	if statefile.Write(filepath.Dir(wrapping), filepath.Base(wrapping), []byte(hex.EncodeToString(secret)+"\n"), true) != nil {
		_ = os.Remove(dir)
		return nil, errors.New("the wrapping key file already exists or cannot be written")
	}
	for _, d := range []string{"keys", "anchor", "replay"} {
		if e = os.Mkdir(h.sub(d), 0700); e != nil {
			return nil, errors.New("the home folder cannot be prepared")
		}
	}
	s, e := h.store(wrapping)
	if e != nil {
		return nil, e
	}
	n := now.Unix()
	root, e := s.Generate(keystore.Root)
	if e != nil {
		return nil, errors.New("key creation failed")
	}
	set := anchor.KeySet{Audience: audience, Version: 1, IssuedAt: n, ExpiresAt: n + keySetLife, Roots: [][]byte{root}}
	for _, r := range []keystore.Role{keystore.Catalog, keystore.Acquisition, keystore.Authority, keystore.Agent} {
		if set.Keys, e = h.addKey(s, set.Keys, r, n); e != nil {
			return nil, e
		}
	}
	key, e := s.Signer(keystore.Root, keystore.ID(root))
	if e != nil {
		return nil, errors.New("root key unavailable")
	}
	signed, e := anchor.SignKeySet(set, key)
	if e != nil {
		return nil, errors.New("invalid workspace, project, platform or principal name")
	}
	if _, e = anchor.Init(h.sub("anchor"), audience, root, signed, now); e != nil {
		return nil, errors.New("trust state cannot be created")
	}
	if _, e = replay.Init(h.sub("replay"), n); e != nil {
		return nil, errors.New("replay state cannot be created")
	}
	raw, e := json.Marshal(c)
	// Written last, so an interrupted Init cannot be opened.
	if e != nil || statefile.Write(dir, configName, raw, true) != nil {
		return nil, errors.New("configuration cannot be written")
	}
	return h, nil
}

func Open(dir string) (*Home, error) {
	dir, e := filepath.Abs(dir)
	if e != nil {
		return nil, errors.New("invalid path")
	}
	raw, e := statefile.Read(dir, configName, 16*1024)
	h := &Home{dir: dir}
	if e != nil || strictjson.Decode(raw, &h.cfg) != nil || h.cfg.Version != 1 || !filepath.IsAbs(h.cfg.Source) {
		return nil, errors.New("this is not a complete, private Context lab home")
	}
	return h, nil
}

func (h *Home) addKey(s *keystore.Store, keys []anchor.Entry, r keystore.Role, n int64) ([]anchor.Entry, error) {
	p, e := s.Generate(r)
	if e != nil {
		return nil, errors.New("key creation failed")
	}
	x := anchor.Entry{Role: r, Public: p, NotBefore: n, NotAfter: n + keyLife}
	if r == keystore.Agent {
		x.Principal = h.cfg.Principal
	}
	return append(keys, x), nil
}

// newest returns the last listed key for a role. Rotation appends.
func newest(k anchor.KeySet, r keystore.Role) (ed25519.PublicKey, error) {
	for i := len(k.Keys) - 1; i >= 0; i-- {
		if k.Keys[i].Role == r {
			return k.Keys[i].Public, nil
		}
	}
	return nil, fmt.Errorf("no %s key is listed", r)
}

func (h *Home) signer(s *keystore.Store, k anchor.KeySet, r keystore.Role) (ed25519.PrivateKey, error) {
	p, e := newest(k, r)
	if e != nil {
		return nil, e
	}
	key, e := s.Signer(r, keystore.ID(p))
	if e != nil {
		return nil, fmt.Errorf("the %s key cannot be unlocked", r)
	}
	return key, nil
}

func (h *Home) anchorState() (*anchor.Anchor, anchor.KeySet, error) {
	a, e := anchor.Open(h.sub("anchor"), audience)
	if e != nil {
		return nil, anchor.KeySet{}, errors.New("trust state is missing or damaged")
	}
	k, e := a.Current()
	if e != nil {
		return nil, anchor.KeySet{}, errors.New("trust state is missing or damaged")
	}
	return a, k, nil
}

func (h *Home) published() (bundle, anchor.Head, error) {
	var b bundle
	var d anchor.Head
	raw, e := statefile.Read(h.dir, bundleName, maxBundle)
	if e != nil || strictjson.Decode(raw, &b) != nil || strictjson.Decode(b.Head.Payload, &d) != nil {
		return bundle{}, anchor.Head{}, errors.New("nothing has been issued yet")
	}
	return b, d, nil
}

// LoadPolicy reads an operator policy file.
func LoadPolicy(path string) (Policy, error) {
	var p Policy
	st, e := os.Stat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 256*1024 {
		return p, errors.New("the policy file cannot be read")
	}
	raw, e := os.ReadFile(path)
	if e != nil || strictjson.Decode(raw, &p) != nil {
		return Policy{}, errors.New("the policy file is not valid")
	}
	return p, nil
}

// Issued describes a published bundle without naming any content.
type Issued struct {
	Files      int    `json:"files"`
	Grants     int    `json:"grants"`
	Sequence   int64  `json:"sequence"`
	Catalog    string `json:"catalog"`
	ServeUntil string `json:"serve_until"`
}

// Issue reads the source files, classifies them by policy, and publishes a
// signed catalog, head and source manifest together.
func (h *Home) Issue(ctx context.Context, wrapping string, p Policy, now time.Time) (Issued, error) {
	var none Issued
	unlock, e := statefile.Lock(h.dir, "issue.lock")
	if e != nil {
		return none, errors.New("the home folder is not usable")
	}
	defer unlock()
	s, e := h.store(wrapping)
	if e != nil {
		return none, e
	}
	a, set, e := h.anchorState()
	if e != nil {
		return none, e
	}
	src, e := localsource.New(h.cfg.Source)
	if e != nil {
		return none, errors.New("the source folder cannot be opened")
	}
	defer src.Close()
	n := now.Unix()
	refs := map[string]compiler.Ref{}
	var pins []resolver.Pin
	var binds []source.Binding
	var clauses []authority.Clause
	for _, f := range p.Files {
		m, _, e := src.Snapshot(ctx, f.Path, compiler.MaxContentBytes)
		if e != nil {
			return none, fmt.Errorf("file %q cannot be read", f.ID)
		}
		ref := compiler.Ref{Source: sourceID, ID: f.ID, Revision: "c-" + m.SHA256[:32]}
		if _, dup := refs[f.ID]; dup {
			return none, fmt.Errorf("file %q is listed twice", f.ID)
		}
		refs[f.ID] = ref
		pins = append(pins, resolver.Pin{Ref: ref, Kind: f.Kind, SHA256: m.SHA256, ExternalAllowed: f.External})
		binds = append(binds, source.Binding{Ref: ref, RelativePath: f.Path, Expected: m})
		if f.Kind != "instruction" {
			if f.Tier != "" || f.Topic != "" || f.Value != "" {
				return none, fmt.Errorf("file %q is not an instruction but has a tier, topic or value", f.ID)
			}
			continue
		}
		tier, ok := tiers[f.Tier]
		if !ok {
			return none, fmt.Errorf("instruction %q needs a known tier", f.ID)
		}
		clauses = append(clauses, authority.Clause{Ref: ref, Scope: authority.Scope{Workspace: h.cfg.Workspace, Project: h.cfg.Project}, Tier: tier, Topic: f.Topic, Value: f.Value, SHA256: m.SHA256, EffectiveAt: 1})
	}
	cat := resolver.Catalog{Workspace: h.cfg.Workspace, Project: h.cfg.Project, Sources: []resolver.Source{{ID: sourceID, ValidUntil: n + catalogLife, Pins: pins}}}
	for _, g := range p.Grants {
		x := resolver.Grant{Principal: h.cfg.Principal, Destination: g.Destination, External: g.External, ValidUntil: n + catalogLife, MaxBudget: g.MaxBudget}
		for _, id := range g.Files {
			r, ok := refs[id]
			if !ok {
				return none, fmt.Errorf("a grant names unknown file %q", id)
			}
			x.Records = append(x.Records, r)
		}
		cat.Grants = append(cat.Grants, x)
	}
	keys := map[keystore.Role]ed25519.PrivateKey{}
	for _, r := range []keystore.Role{keystore.Authority, keystore.Catalog, keystore.Acquisition} {
		if keys[r], e = h.signer(s, set, r); e != nil {
			return none, e
		}
	}
	raw, e := json.Marshal(issuer.AuthorityPayload{Audience: audience, IssuedAt: n, Manifest: authority.Manifest{Workspace: h.cfg.Workspace, ExpiresAt: n + catalogLife, RequiredTopics: p.RequiredTopics, Clauses: clauses}})
	if e != nil {
		return none, errors.New("the policy cannot be encoded")
	}
	class, e := trust.SignAuthority(keys[keystore.Authority], raw)
	if e != nil {
		return none, errors.New("the policy cannot be signed")
	}
	authPub, e := newest(set, keystore.Authority)
	if e != nil {
		return none, e
	}
	catalog, e := issuer.Issue(issuer.Config{Audience: audience, AuthorityKey: authPub, CatalogKey: keys[keystore.Catalog]}, class, authority.Scope(h.scope()), trust.CatalogPayload{Audience: audience, IssuedAt: n, ExpiresAt: n + catalogLife, Catalog: cat}, now)
	if e != nil {
		return none, errors.New("the policy was refused: check for conflicting instructions, a missing required topic, or a grant that leaves out a mandatory instruction")
	}
	digest := trust.Digest(catalog.Payload)
	// Time-based, so a deleted bundle cannot restart the sequence below the
	// value the trust state has already seen.
	seq := now.UnixMilli()
	if _, prev, e := h.published(); e == nil && prev.Sequence >= seq {
		seq = prev.Sequence + 1
	}
	head, e := anchor.SignHead(keys[keystore.Catalog], anchor.Head{Audience: audience, Scope: h.scope(), KeySetVersion: set.Version, Sequence: seq, CatalogDigest: digest, AcquisitionKeyID: keystore.ID(keys[keystore.Acquisition].Public().(ed25519.PublicKey)), IssuedAt: n, ExpiresAt: n + headLife})
	if e != nil {
		return none, errors.New("the catalog pointer cannot be signed")
	}
	if raw, e = json.Marshal(trust.AcquisitionPayload{Audience: audience, CatalogDigest: digest, Manifest: source.Manifest{Source: sourceID, Workspace: h.cfg.Workspace, Project: h.cfg.Project, IssuedAt: n, ExpiresAt: n + ManifestLife, Bindings: binds}}); e != nil {
		return none, errors.New("the source list cannot be encoded")
	}
	acq, e := trust.SignAcquisition(keys[keystore.Acquisition], raw)
	if e != nil {
		return none, errors.New("the source list cannot be signed")
	}
	// Refuse to publish what the service would reject.
	if e = a.Check(head, h.scope(), now); e != nil {
		return none, errors.New("the new catalog pointer is not acceptable to the trust state")
	}
	if raw, e = json.Marshal(bundle{Catalog: catalog, Head: head, Acquisitions: []trust.Envelope{acq}}); e != nil || len(raw) > maxBundle || statefile.Write(h.dir, bundleName, raw, false) != nil {
		return none, errors.New("the result cannot be published")
	}
	return Issued{Files: len(p.Files), Grants: len(p.Grants), Sequence: seq, Catalog: digest[:16], ServeUntil: time.Unix(n+ManifestLife, 0).UTC().Format(time.RFC3339)}, nil
}

// Rotate adds a new key for a role while the old one keeps working. For the
// root it replaces the key in one step, signed by both.
func (h *Home) Rotate(wrapping string, r keystore.Role, now time.Time) (int64, error) {
	return h.change(wrapping, now, func(s *keystore.Store, k *anchor.KeySet) ([]ed25519.PrivateKey, []retired, error) {
		if r == keystore.Root {
			p, e := s.Generate(keystore.Root)
			if e != nil {
				return nil, nil, errors.New("key creation failed")
			}
			key, e := s.Signer(keystore.Root, keystore.ID(p))
			if e != nil {
				return nil, nil, errors.New("the new root key cannot be unlocked")
			}
			old := retired{keystore.Root, keystore.ID(k.Roots[0])}
			k.Roots = [][]byte{p}
			return []ed25519.PrivateKey{key}, []retired{old}, nil
		}
		if !r.Valid() {
			return nil, nil, errors.New("unknown role: use catalog, acquisition, authority, agent or root")
		}
		var e error
		k.Keys, e = h.addKey(s, k.Keys, r, now.Unix())
		return nil, nil, e
	})
}

// Retire drops every key of a role except the newest and deletes the old
// private keys. It refuses while the published catalog still needs one.
func (h *Home) Retire(wrapping string, r keystore.Role, now time.Time) (int64, error) {
	return h.change(wrapping, now, func(_ *keystore.Store, k *anchor.KeySet) ([]ed25519.PrivateKey, []retired, error) {
		keep, e := newest(*k, r)
		if e != nil {
			return nil, nil, e
		}
		if b, d, e := h.published(); e == nil {
			var x anchor.Head
			if r == keystore.Catalog && trust.VerifyHead(keep, b.Head, &x) != nil || r == keystore.Acquisition && d.AcquisitionKeyID != keystore.ID(keep) {
				return nil, nil, errors.New("run issue first, so the published catalog uses the new key")
			}
		}
		var left []anchor.Entry
		var gone []retired
		for _, x := range k.Keys {
			if x.Role == r && string(x.Public) != string(keep) {
				gone = append(gone, retired{r, keystore.ID(x.Public)})
				continue
			}
			left = append(left, x)
		}
		if len(gone) == 0 {
			return nil, nil, fmt.Errorf("there is no older %s key to retire", r)
		}
		k.Keys = left
		return nil, gone, nil
	})
}

type retired struct {
	role keystore.Role
	id   string
}

func (h *Home) change(wrapping string, now time.Time, edit func(*keystore.Store, *anchor.KeySet) ([]ed25519.PrivateKey, []retired, error)) (int64, error) {
	unlock, e := statefile.Lock(h.dir, "issue.lock")
	if e != nil {
		return 0, errors.New("the home folder is not usable")
	}
	defer unlock()
	s, e := h.store(wrapping)
	if e != nil {
		return 0, e
	}
	a, set, e := h.anchorState()
	if e != nil {
		return 0, e
	}
	root, e := s.Signer(keystore.Root, keystore.ID(set.Roots[0]))
	if e != nil {
		return 0, errors.New("the root key cannot be unlocked")
	}
	extra, gone, e := edit(s, &set)
	if e != nil {
		return 0, e
	}
	set.Version++
	set.IssuedAt, set.ExpiresAt = now.Unix(), now.Unix()+keySetLife
	signed, e := anchor.SignKeySet(set, append([]ed25519.PrivateKey{root}, extra...)...)
	if e != nil || a.Update(signed, now) != nil {
		return 0, errors.New("the new key list was refused")
	}
	// Only after the new list is in force.
	for _, x := range gone {
		if s.Destroy(x.role, x.id) != nil {
			return set.Version, fmt.Errorf("the old %s key is revoked, but its file could not be deleted", x.role)
		}
	}
	return set.Version, nil
}

// Status contains no key material, content or file names.
type Status struct {
	KeyListVersion int64          `json:"key_list_version"`
	KeyListExpires string         `json:"key_list_expires"`
	Keys           map[string]int `json:"keys"`
	Sequence       int64          `json:"sequence,omitempty"`
	ServeUntil     string         `json:"serve_until,omitempty"`
	Servable       bool           `json:"servable"`
}

func (h *Home) Status(now time.Time) (Status, error) {
	a, k, e := h.anchorState()
	if e != nil {
		return Status{}, e
	}
	s := Status{KeyListVersion: k.Version, KeyListExpires: time.Unix(k.ExpiresAt, 0).UTC().Format(time.RFC3339), Keys: map[string]int{"root": len(k.Roots)}}
	for _, x := range k.Keys {
		s.Keys[string(x.Role)]++
	}
	if b, d, e := h.published(); e == nil {
		until := d.IssuedAt + ManifestLife
		s.Sequence, s.ServeUntil = d.Sequence, time.Unix(until, 0).UTC().Format(time.RFC3339)
		s.Servable = now.Unix() < until && a.Check(b.Head, h.scope(), now) == nil
	}
	return s, nil
}
