//go:build linux

// Package lab joins the Context parts on one machine for trying them out. The
// root, the issuer and the agent each have their own encrypted key store and
// their own unlock file. The service has only the key that signs its answers. All of it still belongs to
// one operating system account. A real deployment must also use separate
// accounts and keep the root key offline.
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
	// homeVersion 2 gave each duty its own key store.
	homeVersion = 2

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
	// Socket is set when other accounts must reach the service.
	Socket string `json:"socket,omitempty"`
	// Duty is set in a folder made by Split.
	Duty duty `json:"duty,omitempty"`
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
	// For a long document of rules. The named sections go along with every
	// answer. The others do when they match the question.
	BySection bool     `json:"by_section,omitempty"`
	Always    []string `json:"always,omitempty"`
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

// until is when the first of the source lists ends.
func (b bundle) until() int64 {
	var end int64
	for i, x := range b.Acquisitions {
		var p trust.AcquisitionPayload
		if strictjson.Decode(x.Payload, &p) != nil {
			return 0
		}
		if i == 0 || p.Manifest.ExpiresAt < end {
			end = p.Manifest.ExpiresAt
		}
	}
	return end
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

// duty is one job with its own key store and unlock file.
type duty string

const (
	rootDuty   duty = "root"   // Approves which keys are trusted.
	issuerDuty duty = "issuer" // Approves files and publishes the catalog.
	agentDuty  duty = "agent"  // Signs requests.
)

func dutyOf(r keystore.Role) (duty, error) {
	switch r {
	case keystore.Root:
		return rootDuty, nil
	case keystore.Authority, keystore.Catalog, keystore.Acquisition:
		return issuerDuty, nil
	case keystore.Agent:
		return agentDuty, nil
	}
	return "", errors.New("unknown role: use catalog, acquisition, authority, agent or root")
}

func (d duty) valid() bool { return d == rootDuty || d == issuerDuty || d == agentDuty }

// file is where Init puts a duty's unlock file.
func (d duty) file(keys string) string { return filepath.Join(keys, string(d)+".key") }

func (h *Home) storeDir(d duty) string { return filepath.Join(h.sub("keys"), string(d)) }

// store unlocks one duty's keys. No other duty's keys can be read with it.
func (h *Home) store(d duty, file string) (*keystore.Store, error) {
	if _, e := os.Lstat(h.storeDir(d)); os.IsNotExist(e) {
		return nil, fmt.Errorf("the %s keys are not in this folder; use the folder that holds them", d)
	}
	raw, e := readPrivate(file, 128)
	if e != nil {
		return nil, fmt.Errorf("the %s key file is missing, or it is not a private file in a private folder", d)
	}
	k, e := hex.DecodeString(strings.TrimSpace(string(raw)))
	if e != nil {
		return nil, fmt.Errorf("the %s key file is not valid", d)
	}
	s, e := keystore.Open(h.storeDir(d), k)
	if e != nil {
		return nil, fmt.Errorf("the %s key store cannot be opened", d)
	}
	return s, nil
}

func inside(dir, path string) bool {
	r, e := filepath.Rel(dir, path)
	return e != nil || r == "." || !strings.HasPrefix(r, ".."+string(filepath.Separator)) && r != ".."
}

// Init creates a new home and a new folder with one unlock file for each duty.
// It refuses to reuse either path.
func Init(dir, keys string, c Config, now time.Time) (*Home, error) {
	var e error
	for _, p := range []*string{&dir, &keys, &c.Source} {
		if *p == "" {
			return nil, errors.New("home, keys and source paths are required")
		}
		if *p, e = filepath.Abs(*p); e != nil {
			return nil, errors.New("invalid path")
		}
	}
	if c.Socket != "" {
		if c.Socket, e = filepath.Abs(c.Socket); e != nil {
			return nil, errors.New("invalid path")
		}
	}
	c.Duty = ""
	if c.Source, e = filepath.EvalSymlinks(c.Source); e != nil {
		return nil, errors.New("the source folder does not exist")
	}
	// Compare real locations, so an alias cannot hide one inside another.
	for _, p := range []*string{&dir, &keys} {
		parent, e := filepath.EvalSymlinks(filepath.Dir(*p))
		if e != nil {
			return nil, errors.New("the home and the keys folder each need an existing parent folder")
		}
		*p = filepath.Join(parent, filepath.Base(*p))
	}
	c.Version = homeVersion
	for _, p := range [][2]string{{dir, keys}, {dir, c.Source}, {keys, c.Source}} {
		if inside(p[0], p[1]) || inside(p[1], p[0]) {
			return nil, errors.New("keep the home, the keys folder and the source folder separate")
		}
	}
	if st, e := os.Stat(c.Source); e != nil || !st.IsDir() {
		return nil, errors.New("the source folder does not exist")
	}
	if e = os.Mkdir(dir, 0700); e != nil {
		return nil, errors.New("the home folder must not exist yet")
	}
	// Both folders are new. Remove what was made if a later step fails, so the
	// same command can be tried again.
	made, complete := []string{dir}, false
	defer func() {
		if !complete {
			for _, p := range made {
				_ = os.RemoveAll(p)
			}
		}
	}()
	h := &Home{dir: dir, cfg: c}
	if e = os.Mkdir(keys, 0700); e != nil {
		return nil, errors.New("the keys folder must not exist yet")
	}
	made = append(made, keys)
	for _, d := range []string{h.sub("keys"), h.sub("anchor"), h.sub("replay"), h.storeDir(rootDuty), h.storeDir(issuerDuty), h.storeDir(agentDuty)} {
		if e = os.Mkdir(d, 0700); e != nil {
			return nil, errors.New("the home folder cannot be prepared")
		}
	}
	stores := map[duty]*keystore.Store{}
	for _, d := range []duty{rootDuty, issuerDuty, agentDuty} {
		secret := make([]byte, 32)
		if _, e = rand.Read(secret); e != nil {
			return nil, errors.New("no random source")
		}
		if statefile.Write(keys, string(d)+".key", []byte(hex.EncodeToString(secret)+"\n"), true) != nil {
			return nil, errors.New("the key files cannot be written")
		}
		if stores[d], e = h.store(d, d.file(keys)); e != nil {
			return nil, e
		}
	}
	n := now.Unix()
	root, e := stores[rootDuty].Generate(keystore.Root)
	if e != nil {
		return nil, errors.New("key creation failed")
	}
	set := anchor.KeySet{Audience: audience, Version: 1, IssuedAt: n, ExpiresAt: n + keySetLife, Roots: [][]byte{root}}
	for _, r := range []keystore.Role{keystore.Catalog, keystore.Acquisition, keystore.Authority, keystore.Agent} {
		d, e := dutyOf(r)
		if e != nil {
			return nil, e
		}
		if set.Keys, e = h.addKey(stores[d], set.Keys, r, n); e != nil {
			return nil, e
		}
	}
	key, e := stores[rootDuty].Signer(keystore.Root, keystore.ID(root))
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
	complete = true
	return h, nil
}

func Open(dir string) (*Home, error) {
	dir, e := filepath.Abs(dir)
	if e != nil {
		return nil, errors.New("invalid path")
	}
	raw, e := statefile.Read(dir, configName, 16*1024)
	h := &Home{dir: dir}
	if e != nil || strictjson.Decode(raw, &h.cfg) != nil {
		return nil, errors.New("this is not a complete, private Context lab home")
	}
	if h.cfg.Version != homeVersion {
		return nil, errors.New("this lab home was made by a different version of gc-context; create a new one with init")
	}
	needsSource := h.cfg.Duty == "" || h.cfg.Duty == issuerDuty
	if needsSource != filepath.IsAbs(h.cfg.Source) || !needsSource && h.cfg.Source != "" || h.cfg.Socket != "" && !filepath.IsAbs(h.cfg.Socket) || h.cfg.Duty != "" && (!h.cfg.Duty.valid() || h.cfg.Socket == "") {
		return nil, errors.New("this is not a complete, private Context lab home")
	}
	return h, nil
}

func (h *Home) addKey(s *keystore.Store, keys []anchor.Entry, r keystore.Role, n int64) ([]anchor.Entry, error) {
	p, e := s.Generate(r)
	if e != nil {
		return nil, errors.New("key creation failed")
	}
	return append(keys, h.entry(r, p, n)), nil
}

func (h *Home) entry(r keystore.Role, public []byte, n int64) anchor.Entry {
	x := anchor.Entry{Role: r, Public: public, NotBefore: n, NotAfter: n + keyLife}
	if r == keystore.Agent {
		x.Principal = h.cfg.Principal
	}
	return x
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
	if e != nil {
		return p, errors.New("the policy file cannot be read")
	}
	if strictjson.Decode(raw, &p) != nil {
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

	approved *approval
}

// Issue publishes what was reviewed: a signed catalog, head and source
// manifest together. Call it only after a person said yes to the review. It
// refuses if the policy or a file is no longer what was shown. It needs only the
// issuer's unlock file from the keys folder.
func (h *Home) Issue(ctx context.Context, keys string, p Policy, now time.Time, r Review) (Issued, error) {
	if r.approval == nil {
		return Issued{}, errors.New("nothing was reviewed")
	}
	return h.issue(ctx, keys, p, now, *r.approval)
}

// Renew extends an approval without a person looking. It refuses if the policy
// or any file differs from what was approved, because whoever can edit a file
// could otherwise put words in front of the agent.
func (h *Home) Renew(ctx context.Context, keys string, p Policy, now time.Time, last Issued) (Issued, error) {
	if last.approved == nil {
		return Issued{}, errors.New("there is no approval to renew; run issue")
	}
	return h.issue(ctx, keys, p, now, *last.approved)
}

func (h *Home) issue(ctx context.Context, keys string, p Policy, now time.Time, was approval) (Issued, error) {
	var none Issued
	rules, e := json.Marshal(p)
	if e != nil {
		return none, errors.New("the policy cannot be encoded")
	}
	is := &approval{policy: trust.Digest(rules), files: map[string]string{}}
	if was.policy != is.policy {
		return none, errors.New("the policy changed since it was last looked at; look at it, then run issue again")
	}
	unlock, e := statefile.Lock(h.dir, "issue.lock")
	if e != nil {
		return none, errors.New("the home folder is not usable")
	}
	defer unlock()
	s, e := h.store(issuerDuty, issuerDuty.file(keys))
	if e != nil {
		return none, e
	}
	set, e := h.keySet(ctx)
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
	always, size := map[string]int{}, map[string]int{}
	var pins []resolver.Pin
	var binds []source.Binding
	var clauses []authority.Clause
	for _, f := range p.Files {
		m, text, e := src.Snapshot(ctx, f.Path, compiler.MaxContentBytes)
		if e != nil {
			return none, fmt.Errorf("file %q cannot be read", f.ID)
		}
		part, e := f.parts(string(text))
		if e != nil {
			return none, e
		}
		always[f.ID], size[f.ID] = part.Bytes, m.Size
		ref := compiler.Ref{Source: sourceID, ID: f.ID, Revision: "c-" + m.SHA256[:32]}
		if _, dup := refs[f.ID]; dup {
			return none, fmt.Errorf("file %q is listed twice", f.ID)
		}
		refs[f.ID] = ref
		is.files[f.ID] = m.SHA256
		if was.files[f.ID] != m.SHA256 {
			return none, fmt.Errorf("file %q changed since it was last looked at; look at it, then run issue again", f.ID)
		}
		pins = append(pins, resolver.Pin{Ref: ref, Kind: f.Kind, SHA256: m.SHA256, ExternalAllowed: f.External, BySection: f.BySection, Always: f.Always})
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
	until, e := h.current(p, is.files, now, n+ManifestLife)
	if e != nil {
		return none, e
	}
	private := map[keystore.Role]ed25519.PrivateKey{}
	for _, r := range []keystore.Role{keystore.Authority, keystore.Catalog, keystore.Acquisition} {
		if private[r], e = h.signer(s, set, r); e != nil {
			return none, e
		}
	}
	raw, e := json.Marshal(issuer.AuthorityPayload{Audience: audience, IssuedAt: n, Manifest: authority.Manifest{Workspace: h.cfg.Workspace, ExpiresAt: n + catalogLife, RequiredTopics: p.RequiredTopics, Clauses: clauses}})
	if e != nil {
		return none, errors.New("the policy cannot be encoded")
	}
	class, e := trust.SignAuthority(private[keystore.Authority], raw)
	if e != nil {
		return none, errors.New("the policy cannot be signed")
	}
	authPub, e := newest(set, keystore.Authority)
	if e != nil {
		return none, e
	}
	catalog, e := issuer.Issue(issuer.Config{Audience: audience, AuthorityKey: authPub, CatalogKey: private[keystore.Catalog]}, class, authority.Scope(h.scope()), trust.CatalogPayload{Audience: audience, IssuedAt: n, ExpiresAt: n + catalogLife, Catalog: cat}, now)
	if e != nil {
		return none, errors.New("the policy was refused: check for conflicting instructions, a missing required topic, or a grant that leaves out a mandatory instruction")
	}
	if e = fits(catalog.Payload, p, always, size); e != nil {
		return none, e
	}
	digest := trust.Digest(catalog.Payload)
	// Time-based, so a deleted bundle cannot restart the sequence below the
	// value the trust state has already seen.
	seq := now.UnixMilli()
	if _, prev, e := h.currentHead(ctx); e == nil && prev.Sequence >= seq {
		seq = prev.Sequence + 1
	}
	answers, e := h.answerPublic(ctx)
	if e != nil {
		return none, e
	}
	head, e := anchor.SignHead(private[keystore.Catalog], anchor.Head{Audience: audience, Scope: h.scope(), KeySetVersion: set.Version, Sequence: seq, CatalogDigest: digest, AcquisitionKeyID: keystore.ID(private[keystore.Acquisition].Public().(ed25519.PublicKey)), AnswerKey: answers, IssuedAt: n, ExpiresAt: n + headLife})
	if e != nil {
		return none, errors.New("the catalog pointer cannot be signed")
	}
	if raw, e = json.Marshal(trust.AcquisitionPayload{Audience: audience, CatalogDigest: digest, Manifest: source.Manifest{Source: sourceID, Workspace: h.cfg.Workspace, Project: h.cfg.Project, IssuedAt: n, ExpiresAt: until, Bindings: binds}}); e != nil {
		return none, errors.New("the source list cannot be encoded")
	}
	acq, e := trust.SignAcquisition(private[keystore.Acquisition], raw)
	if e != nil {
		return none, errors.New("the source list cannot be signed")
	}
	// Kept first: if publishing fails, the person still said yes to this.
	if was.record != nil {
		a := *was.record
		a.At = n
		if raw, e = json.Marshal(a); e != nil || statefile.Write(h.dir, approvedName, raw, false) != nil {
			return none, errors.New("the approval cannot be recorded")
		}
	}
	if e = h.publish(ctx, bundle{Catalog: catalog, Head: head, Acquisitions: []trust.Envelope{acq}}, now); e != nil {
		return none, e
	}
	return Issued{Files: len(p.Files), Grants: len(p.Grants), Sequence: seq, Catalog: digest[:16], ServeUntil: time.Unix(until, 0).UTC().Format(time.RFC3339), approved: is}, nil
}

// Rotate adds a new key for a role while the old one keeps working. For the
// root it replaces the key in one step, signed by both.
func (h *Home) Rotate(keys string, r keystore.Role, now time.Time) (Change, error) {
	if h.cfg.Duty == rootDuty && r != keystore.Root && r.Valid() {
		return Change{}, errors.New("that key belongs to another account: run newkey there, then approve here")
	}
	return h.change(keys, r, now, func(s *keystore.Store, k *anchor.KeySet) ([]ed25519.PrivateKey, []retired, error) {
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
		var e error
		k.Keys, e = h.addKey(s, k.Keys, r, now.Unix())
		return nil, nil, e
	})
}

// Retire drops every key of a role except the newest and deletes the old
// private keys. It refuses while the published catalog still needs one.
func (h *Home) Retire(keys string, r keystore.Role, now time.Time) (Change, error) {
	return h.change(keys, r, now, func(_ *keystore.Store, k *anchor.KeySet) ([]ed25519.PrivateKey, []retired, error) {
		if r == keystore.Root {
			return nil, nil, errors.New("rotate already replaces the root key in one step")
		}
		keep, e := newest(*k, r)
		if e != nil {
			return nil, nil, e
		}
		head, d, e := h.currentHead(context.Background())
		if e != nil && h.cfg.Duty == rootDuty && !errors.Is(e, ErrRefused) {
			return nil, nil, e // Unclear whether the old key is still in use.
		}
		if e == nil {
			var x anchor.Head
			if r == keystore.Catalog && trust.VerifyHead(keep, head, &x) != nil || r == keystore.Acquisition && d.AcquisitionKeyID != keystore.ID(keep) {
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

// Change describes a new key list. RetiredKeys names revoked public keys.
type Change struct {
	Version     int64    `json:"key_list_version"`
	RetiredKeys []string `json:"retired_keys,omitempty"`
}

// change edits the key list. It needs the root's unlock file and, where the keys
// of the duty that changes are in this folder, that duty's file too.
func (h *Home) change(keys string, r keystore.Role, now time.Time, edit func(*keystore.Store, *anchor.KeySet) ([]ed25519.PrivateKey, []retired, error)) (Change, error) {
	var none Change
	unlock, e := statefile.Lock(h.dir, "issue.lock")
	if e != nil {
		return none, errors.New("the home folder is not usable")
	}
	defer unlock()
	d, e := dutyOf(r)
	if e != nil {
		return none, e
	}
	top, e := h.store(rootDuty, rootDuty.file(keys))
	if e != nil {
		return none, e
	}
	s := top
	if h.cfg.Duty == rootDuty && d != rootDuty {
		s = nil // Those keys belong to another account.
	} else if d != rootDuty {
		if s, e = h.store(d, d.file(keys)); e != nil {
			return none, e
		}
	}
	a, set, e := h.anchorState()
	if e != nil {
		return none, e
	}
	root, e := top.Signer(keystore.Root, keystore.ID(set.Roots[0]))
	if e != nil {
		return none, errors.New("the root key cannot be unlocked")
	}
	// The service must have the current list first. A list signed by a root it
	// has never heard of would be refused.
	if e = h.deliverKeys(a); e != nil {
		return none, e
	}
	extra, gone, e := edit(s, &set)
	if e != nil {
		return none, e
	}
	set.Version++
	set.IssuedAt, set.ExpiresAt = now.Unix(), now.Unix()+keySetLife
	signed, e := anchor.SignKeySet(set, append([]ed25519.PrivateKey{root}, extra...)...)
	if e != nil || a.Update(signed, now) != nil {
		return none, errors.New("the new key list was refused")
	}
	out := Change{Version: set.Version}
	for _, x := range gone {
		out.RetiredKeys = append(out.RetiredKeys, x.id)
	}
	if h.deliverKeys(a) != nil {
		return out, errors.New("the new key list is saved here but did not reach the service; run deliver")
	}
	// Only after the new list is in force.
	for _, x := range gone {
		if s != nil && s.Destroy(x.role, x.id) != nil {
			return out, fmt.Errorf("the old %s key is revoked, but its file could not be deleted", x.role)
		}
	}
	return out, nil
}

// Status contains no key material, content or file names.
type Status struct {
	KeyListVersion int64          `json:"key_list_version"`
	KeyListExpires string         `json:"key_list_expires"`
	RootKey        string         `json:"root_key"`
	Keys           map[string]int `json:"keys"`
	Sequence       int64          `json:"sequence,omitempty"`
	ServeUntil     string         `json:"serve_until,omitempty"`
	Servable       bool           `json:"servable"`
}

func (h *Home) Status(now time.Time) (Status, error) {
	if h.cfg.Duty != "" {
		return Status{}, errors.New("status needs the service's folder")
	}
	a, k, e := h.anchorState()
	if e != nil {
		return Status{}, e
	}
	s := Status{KeyListVersion: k.Version, KeyListExpires: time.Unix(k.ExpiresAt, 0).UTC().Format(time.RFC3339), RootKey: keystore.ID(k.Roots[0]), Keys: map[string]int{"root": len(k.Roots)}}
	for _, x := range k.Keys {
		s.Keys[string(x.Role)]++
	}
	if b, d, e := h.published(); e == nil {
		until := b.until()
		s.Sequence, s.ServeUntil = d.Sequence, time.Unix(until, 0).UTC().Format(time.RFC3339)
		s.Servable = now.Unix() < until && a.Check(b.Head, h.scope(), now) == nil
	}
	return s, nil
}
