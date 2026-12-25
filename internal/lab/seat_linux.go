//go:build linux

package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/GoreeCloud/context/internal/anchor"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/statefile"
	"github.com/GoreeCloud/context/internal/strictjson"
	"github.com/GoreeCloud/context/internal/trust"
)

// This file lets each duty run under its own operating system account. Split
// moves a duty's keys into a folder of its own. From there the duty reaches the
// service only through its socket, and sends it signed documents. The service
// trusts the signatures, not the sender.

const (
	maxKeyList    = 1024 * 1024
	maxKeyRequest = 4096
)

var (
	errNoService = errors.New("the service is not running for this home")
	errPlace     = errors.New("the socket's folder must be inside folders that only an administrator or you can write to, for example under /run")
)

type current struct {
	Digest string         `json:"catalog_digest"`
	Head   trust.Envelope `json:"head"`
}
type accepted struct {
	OK bool `json:"ok"`
}

func owner(st os.FileInfo) int {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid)
	}
	return -1
}

func (h *Home) socket() string {
	if h.cfg.Socket != "" {
		return h.cfg.Socket
	}
	return h.sub(socketName)
}

// safePlace reports whether another account could have made the socket's folder,
// and so could pose as the service. The folder directly above must be writable
// by its owner only. Further up, a shared folder is acceptable if it is sticky,
// like /tmp, because others cannot then replace what is inside.
func (h *Home) safePlace() bool {
	if h.cfg.Socket == "" {
		return true // Inside the private home.
	}
	dir, e := filepath.EvalSymlinks(filepath.Dir(h.cfg.Socket))
	if e != nil || dir == "/" {
		return false
	}
	for up := filepath.Dir(dir); ; up = filepath.Dir(up) {
		st, e := os.Lstat(up)
		if e != nil || owner(st) != 0 && owner(st) != os.Geteuid() {
			return false
		}
		if st.Mode().Perm()&0022 != 0 && (up == filepath.Dir(dir) || st.Mode()&os.ModeSticky == 0) {
			return false
		}
		if up == "/" {
			return true
		}
	}
}

// genuineSocket refuses a socket that some other account could have put there.
// Only the folder's owner can create it, and that must be the socket's owner.
func (h *Home) genuineSocket() bool {
	d, e := os.Lstat(filepath.Dir(h.socket()))
	if e != nil || !d.IsDir() || d.Mode().Perm()&0022 != 0 {
		return false
	}
	s, e := os.Lstat(h.socket())
	return e == nil && s.Mode()&os.ModeSocket != 0 && owner(s) == owner(d)
}

// keySet returns the list of public keys. The issuer takes it from the service
// and uses it only to pick which of its own keys to sign with. The root and the
// agent keep a copy of their own: one signs the next list, the other checks what
// the service sends.
func (h *Home) keySet(ctx context.Context) (anchor.KeySet, error) {
	if h.cfg.Duty != issuerDuty {
		_, k, e := h.follow(ctx, time.Now())
		return k, e
	}
	var s anchor.SignedKeySet
	var k anchor.KeySet
	if e := h.call(ctx, http.MethodGet, "/v1/keys", nil, &s); e != nil {
		return k, e
	}
	if strictjson.Decode(s.Payload, &k) != nil {
		return anchor.KeySet{}, errors.New("the service sent an unusable key list")
	}
	return k, nil
}

func (h *Home) currentHead(ctx context.Context) (trust.Envelope, anchor.Head, error) {
	if h.cfg.Duty == "" {
		b, d, e := h.published()
		return b.Head, d, e
	}
	var c current
	var d anchor.Head
	if e := h.call(ctx, http.MethodGet, "/v1/current", nil, &c); e != nil {
		return trust.Envelope{}, d, e
	}
	if strictjson.Decode(c.Head.Payload, &d) != nil {
		return trust.Envelope{}, anchor.Head{}, errors.New("the service sent an unusable catalog pointer")
	}
	return c.Head, d, nil
}

func (h *Home) publish(ctx context.Context, b bundle, now time.Time) error {
	if h.cfg.Duty == "" {
		if h.save(b, now) != nil {
			return errors.New("the result was not accepted by the trust state")
		}
		return nil
	}
	return h.post(ctx, "/v1/publish", b, "the service did not accept the catalog")
}

func (h *Home) post(ctx context.Context, path string, v any, refusal string) error {
	raw, e := json.Marshal(v)
	if e != nil {
		return errors.New("the document cannot be encoded")
	}
	var ok accepted
	if e = h.call(ctx, http.MethodPost, path, raw, &ok); errors.Is(e, ErrRefused) {
		return errors.New(refusal)
	}
	return e
}

// save stores a published set after checking all of it. The caller holds the
// issue lock. Only a newer pointer replaces the one in place, so no one can
// swap its catalog or source list for another.
func (h *Home) save(b bundle, now time.Time) error {
	a, _, e := h.anchorState()
	if e != nil || a.CheckPublication(b.Head, h.scope(), b.Catalog, b.Acquisitions, now) != nil {
		return ErrRefused
	}
	var next anchor.Head
	if strictjson.Decode(b.Head.Payload, &next) != nil {
		return ErrRefused
	}
	// Answers signed with any other key would be refused by everyone.
	if k, e := h.answerKey(); e != nil || !bytes.Equal(next.AnswerKey, public(k)) {
		return ErrRefused
	}
	if _, old, e := h.published(); e == nil && (next.KeySetVersion < old.KeySetVersion || next.KeySetVersion == old.KeySetVersion && next.Sequence <= old.Sequence) {
		return ErrRefused
	}
	raw, e := json.Marshal(b)
	if e != nil || len(raw) > maxBundle || statefile.Write(h.dir, bundleName, raw, false) != nil {
		return ErrRefused
	}
	return nil
}

func sameKeys(a, b anchor.SignedKeySet) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && bytes.Equal(x, y)
}

// deliverKeys sends the root's current list to the service. In the service's own
// folder there is nothing to send.
func (h *Home) deliverKeys(a *anchor.Anchor) error {
	if h.cfg.Duty != rootDuty {
		return nil
	}
	s, e := a.Signed()
	if e != nil {
		return errors.New("trust state is missing or damaged")
	}
	return h.post(context.Background(), "/v1/keys", s, "the service did not accept the key list")
}

// Deliver repeats a delivery that failed.
func (h *Home) Deliver() error {
	if h.cfg.Duty != rootDuty {
		return errors.New("only the root's own folder delivers a key list")
	}
	a, _, e := h.anchorState()
	if e != nil {
		return e
	}
	return h.deliverKeys(a)
}

// Split moves one duty's keys out of the service's folder into a new one, which
// can then be given to another account.
func (h *Home) Split(name, to string) (err error) {
	d := duty(name)
	if !d.valid() {
		return errors.New("choose root, issuer or agent")
	}
	if h.cfg.Duty != "" {
		return errors.New("only the service's folder can be split")
	}
	if h.cfg.Socket == "" {
		return errors.New("this home keeps its socket private; create one with init -socket, in a folder the other accounts can enter")
	}
	unlock, e := statefile.Lock(h.dir, "issue.lock")
	if e != nil {
		return errors.New("the home folder is not usable")
	}
	defer unlock()
	if to == "" {
		return errors.New("a new folder is required")
	}
	if to, e = filepath.Abs(to); e != nil {
		return errors.New("invalid path")
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(to))
	if e != nil {
		return errors.New("the new folder needs an existing parent folder")
	}
	to = filepath.Join(parent, filepath.Base(to))
	for _, p := range []string{h.dir, h.cfg.Source} {
		if inside(p, to) || inside(to, p) {
			return errors.New("keep the new folder apart from the home and the source folder")
		}
	}
	files, e := os.ReadDir(h.storeDir(d))
	if e != nil || len(files) == 0 {
		return fmt.Errorf("the %s keys are not in this folder", d)
	}
	if e = os.Mkdir(to, 0700); e != nil {
		return errors.New("the new folder must not exist yet")
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(to)
		}
	}()
	n := &Home{dir: to, cfg: h.cfg}
	n.cfg.Duty = d
	if d != issuerDuty {
		n.cfg.Source = "" // Only the issuer and the service read the files.
	}
	bad := errors.New("the new folder cannot be prepared")
	if os.Mkdir(n.sub("keys"), 0700) != nil || os.Mkdir(n.storeDir(d), 0700) != nil {
		return bad
	}
	move := func(from, into, name string, max int) bool {
		raw, e := statefile.Read(from, name, max)
		return e == nil && statefile.Write(into, name, raw, true) == nil
	}
	for _, f := range files {
		if !move(h.storeDir(d), n.storeDir(d), f.Name(), 4096) {
			return bad
		}
	}
	if d == rootDuty || d == agentDuty {
		a, _, e := h.anchorState()
		if e != nil {
			return e
		}
		if os.Mkdir(n.sub("anchor"), 0700) != nil || a.CopyTo(n.sub("anchor")) != nil {
			return bad
		}
	}
	raw, e := json.Marshal(n.cfg)
	if e != nil || statefile.Write(to, configName, raw, true) != nil {
		return bad
	}
	// What was approved before goes along, so the next review can compare.
	if d == issuerDuty && statefile.Exists(h.dir, approvedName) && !move(h.dir, to, approvedName, maxApproved) {
		return bad
	}
	complete = true
	if d == issuerDuty {
		_ = os.Remove(h.sub(approvedName))
	}
	if os.RemoveAll(h.storeDir(d)) != nil {
		return fmt.Errorf("the new folder is ready, but the old copy of the %s keys could not be deleted", d)
	}
	return nil
}

type keyRequest struct {
	Audience string        `json:"audience"`
	Role     keystore.Role `json:"role"`
	Public   []byte        `json:"public"`
}

// NewKey creates a key in this duty's own folder and returns a request for the
// root to approve. The private key never leaves the folder.
func (h *Home) NewKey(keys string, r keystore.Role) (trust.Envelope, error) {
	var none trust.Envelope
	d, e := dutyOf(r)
	if e != nil {
		return none, e
	}
	if d == rootDuty || h.cfg.Duty != d {
		return none, errors.New("newkey is for the issuer's or the agent's own folder; elsewhere use rotate")
	}
	s, e := h.store(d, d.file(keys))
	if e != nil {
		return none, e
	}
	p, e := s.Generate(r)
	if e != nil {
		return none, errors.New("key creation failed")
	}
	k, e := s.Signer(r, keystore.ID(p))
	if e != nil {
		return none, errors.New("the new key cannot be unlocked")
	}
	raw, e := json.Marshal(keyRequest{Audience: audience, Role: r, Public: p})
	if e != nil {
		return none, errors.New("the request cannot be encoded")
	}
	return trust.SignKeyRequest(k, raw)
}

// LoadKeyRequest reads a request made by NewKey.
func LoadKeyRequest(path string) (trust.Envelope, error) {
	var q trust.Envelope
	st, e := os.Stat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > maxKeyRequest {
		return q, errors.New("the request file cannot be read")
	}
	raw, e := os.ReadFile(path)
	if e != nil || strictjson.Decode(raw, &q) != nil {
		return trust.Envelope{}, errors.New("the request file is not valid")
	}
	return q, nil
}

// Approve adds a requested key. The approver names the role, so a request cannot
// choose more than the approver meant to give.
func (h *Home) Approve(keys string, r keystore.Role, q trust.Envelope, now time.Time) (Change, error) {
	if h.cfg.Duty != rootDuty {
		return Change{}, errors.New("only the root's own folder can approve a key")
	}
	if r == keystore.Root {
		return Change{}, errors.New("replace the root key with rotate")
	}
	return h.change(keys, r, now, func(_ *keystore.Store, k *anchor.KeySet) ([]ed25519.PrivateKey, []retired, error) {
		var x keyRequest
		if strictjson.Decode(q.Payload, &x) != nil || trust.VerifyKeyRequest(x.Public, q, &x) != nil || x.Audience != audience {
			return nil, nil, errors.New("the request is not valid")
		}
		if x.Role != r {
			return nil, nil, fmt.Errorf("the request is for a different role than %s", r)
		}
		k.Keys = append(k.Keys, h.entry(r, x.Public, now.Unix()))
		return nil, nil, nil
	})
}

// Forget deletes one of this duty's own private keys. It refuses while the key is
// still trusted.
func (h *Home) Forget(ctx context.Context, keys string, r keystore.Role, id string) error {
	d, e := dutyOf(r)
	if e != nil {
		return e
	}
	if d == rootDuty || h.cfg.Duty != d {
		return errors.New("forget is for the issuer's or the agent's own folder; elsewhere retire deletes the file")
	}
	s, e := h.store(d, d.file(keys))
	if e != nil {
		return e
	}
	set, e := h.keySet(ctx)
	if e != nil {
		return e
	}
	for _, x := range set.Keys {
		if keystore.ID(x.Public) == id {
			return errors.New("that key is still trusted; retire it first")
		}
	}
	if s.Destroy(r, id) != nil {
		return errors.New("there is no such key in this folder")
	}
	return nil
}
