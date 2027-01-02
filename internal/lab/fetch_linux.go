//go:build linux

package lab

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/opencloud"
	"github.com/GoreeCloud/context/internal/source"
	"github.com/GoreeCloud/context/internal/strictjson"
)

// This file brings approved files from GoreeCloud Drive. One job does that, under
// an account of its own: only it has the secret, and only it may use the network.
// It copies the files that the policy lists into the folder Drive below the
// source folder, and writes down when it last saw all of them in Drive. Nothing
// is served for longer than ManifestLife after that moment. So a copy is never
// passed off as current when Drive cannot be asked.
//
// The copies are no more trusted than any other file: a person approves their
// exact content, and a changed one is not served.

const (
	// Drive is the folder for files that come from GoreeCloud Drive. A path in
	// the policy that starts with it means such a file.
	Drive       = "drive"
	checkedName = ".checked.json"
	comingName  = ".coming"
	maxChecked  = 1024 * 1024
	// maxFetched keeps one round well below the minute until the next one.
	maxFetched = 200
	// maxTogether is far more than one question can be about.
	maxTogether = 8 * 1024 * 1024
	fetchTime   = 45 * time.Second
)

// Remote says where the files are. It holds no secret.
type Remote struct {
	Version int    `json:"version"`
	Drive   string `json:"drive"`   // https://host
	SignIn  string `json:"sign_in"` // The token address of the identity provider.
	Client  string `json:"client"`
	Issuer  string `json:"issuer,omitempty"` // The name of the provider. Only with a key.
	Space   string `json:"space"`
	Folder  string `json:"folder,omitempty"` // A folder's ID. Empty means the whole space.
	CA      string `json:"ca,omitempty"`     // A private authority, as PEM.
}

// IsKey reports whether this is a key and not a secret.
func IsKey(secret string) bool { return strings.HasPrefix(secret, "-----BEGIN ") }

// Account is how the account signs in, with a secret or a key.
func (r Remote) Account(secret string) opencloud.SignIn {
	s := opencloud.SignIn{TokenURL: r.SignIn, ClientID: r.Client, Issuer: r.Issuer}
	if IsKey(secret) {
		s.Key = secret
	} else {
		s.Secret = secret
	}
	return s
}

// Open checks everything that can be checked without the network.
func (r Remote) Open(secret string) (*opencloud.Backend, error) {
	s := r.Account(secret)
	c := opencloud.Config{Origin: r.Drive, SpaceID: r.Space, FolderID: r.Folder, Whole: r.Folder == "", SignIn: &s}
	if r.CA != "" {
		if c.RootCAs = x509.NewCertPool(); !c.RootCAs.AppendCertsFromPEM([]byte(r.CA)) {
			return nil, errors.New("the private authority is not a certificate in PEM form")
		}
	}
	b, e := opencloud.New(c)
	if e != nil || r.Version != 1 {
		return nil, errors.New("an address, an ID, the secret or the key does not have the right form. Addresses start with https://, a secret has at least 32 characters, and a key is a P-256 key in PEM form")
	}
	return b, nil
}

// LoadRemote reads what Connect wrote.
func LoadRemote(file, secretFile string) (*opencloud.Backend, error) {
	var r Remote
	raw, e := readFile(file, 64*1024)
	if e != nil || strictjson.Decode(raw, &r) != nil {
		return nil, errors.New("the description of the Drive cannot be read")
	}
	secret, e := readFile(secretFile, 4096)
	if e != nil {
		return nil, errors.New("the secret for the Drive cannot be read")
	}
	return r.Open(strings.TrimSuffix(string(secret), "\n"))
}

// readFile reads an ordinary file of at most max bytes, without following a link
// at its end or waiting for a pipe.
func readFile(name string, max int) ([]byte, error) {
	f, e := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if st, e := f.Stat(); e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not an ordinary file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e == nil && len(raw) > max {
		e = errors.New("too long")
	}
	return raw, e
}

// What came of the last round.
const (
	FetchOK       = "ok"
	FetchAway     = "away"     // No usable answer. Later may be better.
	FetchSignIn   = "sign-in"  // The account cannot sign in.
	FetchDenied   = "denied"   // Drive does not give this account a file, or the folder.
	FetchUnusable = "unusable" // A file is empty, too long or not text.
	FetchTooMuch  = "too-much" // All files together are too long.
)

// Checked is what the last round found. It names files, never their content.
type Checked struct {
	Version int               `json:"version"`
	At      int64             `json:"checked_at"` // When all files were last seen in Drive.
	Tried   int64             `json:"tried_at"`
	State   string            `json:"state"`
	File    string            `json:"file,omitempty"` // The first one that made trouble.
	Files   map[string]Origin `json:"files"`
}

// Origin says which version of a file in Drive a copy is.
type Origin struct {
	SHA256 string `json:"sha256"`
	ETag   string `json:"etag"`
	FileID string `json:"file_id"`
}

// ReadChecked reads what the last round wrote. files is the source folder.
func ReadChecked(files string) (Checked, error) { return readChecked(filepath.Join(files, Drive)) }

func readChecked(dir string) (Checked, error) {
	var c Checked
	raw, e := readFile(filepath.Join(dir, checkedName), maxChecked)
	if e != nil || strictjson.Decode(raw, &c) != nil || c.Version != 1 {
		return Checked{}, errors.New("nothing is known yet about the files in GoreeCloud Drive")
	}
	return c, nil
}

// until is the moment when these copies stop counting as current.
func (c Checked) until() int64 { return c.At + ManifestLife }

// fetched returns the path in Drive, if a file comes from there.
func fetched(p string) (string, bool) { return strings.CutPrefix(p, Drive+"/") }

func (p Policy) fetched() ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range p.Files {
		x, ok := fetched(f.Path)
		if !ok {
			continue
		}
		if !source.ValidPath(x) || strings.HasPrefix(x, checkedName) || strings.HasPrefix(x, comingName) {
			return nil, fmt.Errorf("file %q has a path that cannot be used", f.ID)
		}
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	if len(out) > maxFetched {
		return nil, fmt.Errorf("the policy lists %d files from GoreeCloud Drive; at most %d are possible", len(out), maxFetched)
	}
	return out, nil
}

// Remotely reads files and says whether their folder can be opened at all.
type Remotely interface {
	source.Backend
	Reach(context.Context) error
}

// Fetch does one round. to is the folder for the copies, which belongs to this
// job alone. A file that Drive refuses is deleted here at once, and so is
// everything that the policy no longer lists. If Drive cannot be asked, the
// copies stay, but they stop counting a few minutes after the last good round.
func Fetch(ctx context.Context, from Remotely, p Policy, to string, clock func() time.Time) (Checked, error) {
	now := clock().Unix()
	was, e := readChecked(to)
	if e != nil || was.At > now {
		was = Checked{}
	}
	c := Checked{Version: 1, At: was.At, Tried: now, State: FetchOK, Files: map[string]Origin{}}
	want, e := p.fetched()
	if e != nil {
		return c, e
	}
	keep := map[string]bool{}
	for _, x := range want {
		keep[x] = true
	}
	if e = sweep(to, keep); e != nil {
		return c, errors.New("the folder for the copies cannot be tidied")
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTime)
	defer cancel()
	trouble := func(state, file string) {
		if c.State == FetchOK || state == FetchSignIn {
			c.State, c.File = state, file
		}
	}
	// folder finds out whether the folder is the trouble, and not a file.
	folder := func() bool {
		s := reason(from.Reach(ctx))
		if s != FetchOK {
			trouble(s, "")
		}
		return s != FetchOK
	}
	if len(want) == 0 {
		folder()
	}
	together := 0
	for _, x := range want {
		m, body, e := from.Snapshot(ctx, x, compiler.MaxContentBytes)
		s := reason(e)
		if together += len(body); together > maxTogether {
			trouble(FetchTooMuch, x)
			break
		}
		if s == FetchOK && !utf8.Valid(body) {
			s = FetchUnusable
		}
		if s == FetchOK {
			if e = place(to, x, body); e != nil {
				return c, errors.New("a copy cannot be written")
			}
			c.Files[x] = Origin{SHA256: m.SHA256, ETag: m.ETag, FileID: m.FileID}
			continue
		}
		if s != FetchDenied || c.State != FetchOK || !folder() {
			trouble(s, x)
		}
		if s == FetchAway {
			break // The others would only take as long.
		}
		if s == FetchSignIn {
			keep = map[string]bool{} // It may read nothing any more.
			if e = sweep(to, keep); e != nil {
				return c, errors.New("a copy cannot be deleted")
			}
			c.Files = map[string]Origin{}
			break
		}
		// What is a folder here belongs to another path in the policy.
		if st, e := os.Lstat(filepath.Join(to, x)); e == nil && !st.IsDir() && os.Remove(filepath.Join(to, x)) != nil {
			return c, errors.New("a copy cannot be deleted")
		}
	}
	if c.State == FetchOK {
		c.At = now // From before the first question, so it is never too late.
	}
	raw, e := json.Marshal(c)
	if e != nil || len(raw) > maxChecked || place(to, checkedName, raw) != nil {
		return c, errors.New("the result cannot be written down")
	}
	return c, nil
}

func reason(e error) string {
	switch {
	case e == nil:
		return FetchOK
	case errors.Is(e, opencloud.ErrSignIn):
		return FetchSignIn
	case errors.Is(e, opencloud.ErrDenied):
		return FetchDenied
	case errors.Is(e, opencloud.ErrUnusable):
		return FetchUnusable
	}
	return FetchAway
}

// sweep deletes everything except the files to keep, their folders and the
// result of the last round.
func sweep(to string, keep map[string]bool) error {
	var dirs []string
	e := filepath.WalkDir(to, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		x, e := filepath.Rel(to, p)
		if e != nil || x == "." || x == checkedName {
			return e
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		if keep[filepath.ToSlash(x)] && d.Type().IsRegular() {
			return nil
		}
		return os.Remove(p)
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Remove(dirs[i]) // Works only when it is empty.
	}
	return e
}

// place writes one file in one step. A power cut can at worst leave a file with
// the wrong content, which is not served and is replaced in the next round.
func place(to, name string, data []byte) error {
	target := filepath.Join(to, name)
	if old, e := readFile(target, len(data)); e == nil && string(old) == string(data) && name != checkedName {
		return nil
	}
	// The folder passes its group on, so that the other jobs can read this. The
	// caller has set a umask that lets it.
	for i, r := range name {
		if r == '/' {
			// In Drive, a file can have become a folder.
			up := filepath.Join(to, name[:i])
			if st, e := os.Lstat(up); e == nil && !st.IsDir() {
				_ = os.Remove(up)
			}
			if e := os.Mkdir(up, 0750); e != nil && !errors.Is(e, fs.ErrExist) {
				return e
			}
		}
	}
	// Or a folder a file.
	if st, e := os.Lstat(target); e == nil && st.IsDir() {
		if e = os.RemoveAll(target); e != nil {
			return e
		}
	}
	coming := filepath.Join(to, comingName)
	if e := os.Remove(coming); e != nil && !errors.Is(e, fs.ErrNotExist) {
		return e
	}
	f, e := os.OpenFile(coming, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	if e = errors.Join(e, f.Close()); e == nil {
		e = os.Rename(coming, target)
	}
	if e != nil {
		_ = os.Remove(coming)
	}
	return e
}

// current checks that the copies a policy uses are the ones last seen in Drive,
// and returns until when they count. Without files from Drive it returns limit.
func (h *Home) current(p Policy, sums map[string]string, now time.Time, limit int64) (int64, error) {
	want, e := p.fetched()
	if e != nil || len(want) == 0 {
		return limit, e
	}
	c, e := ReadChecked(h.cfg.Source)
	if e != nil {
		return 0, fmt.Errorf("%w. Is Context connected to it", e)
	}
	if c.At > now.Unix()+5 || c.until() <= now.Unix() {
		return 0, fmt.Errorf("the files in GoreeCloud Drive could not be checked since %s", time.Unix(c.At, 0).UTC().Format("2006-01-02 15:04 MST"))
	}
	for _, f := range p.Files {
		if x, ok := fetched(f.Path); ok && c.Files[x].SHA256 != sums[f.ID] {
			if c.State != FetchOK {
				return 0, fmt.Errorf("the last look into GoreeCloud Drive did not find everything well: %s", c.State)
			}
			return 0, fmt.Errorf("file %q is not the one that was last seen in GoreeCloud Drive; try again in a minute", f.ID)
		}
	}
	return min(limit, c.until()), nil
}

// ErrAway and ErrShut are refusals with a reason. They say nothing about the
// question or the files.
var (
	ErrAway = errors.New("context cannot check your files in GoreeCloud Drive at the moment, and its copies could be out of date, so it gives none of them")
	ErrShut = errors.New("context cannot read one of your approved files in GoreeCloud Drive any more, so it gives none of them")
)

// origin is what the service tells anyone on this machine about Drive.
type origin struct {
	State string `json:"state"` // Empty when no files come from Drive.
	Until int64  `json:"until"`
}

func (h *Home) origin() origin {
	c, e := ReadChecked(h.cfg.Source)
	if e != nil {
		return origin{}
	}
	o := origin{State: c.State, Until: c.until()}
	if c.State == FetchAway {
		// The approval in force can rest on an earlier look and end sooner.
		b, _, _ := h.published()
		o.Until = min(o.Until, b.until())
	}
	return o
}

// why replaces a refusal by the reason, if Drive is the reason.
func (h *Home) why(ctx context.Context, e error, now time.Time) error {
	var o origin
	if !errors.Is(e, ErrRefused) || h.call(ctx, "GET", "/v1/origin", nil, &o) != nil || o.State == "" {
		return e
	}
	switch o.State {
	case FetchSignIn, FetchDenied, FetchUnusable, FetchTooMuch:
		return ErrShut
	}
	if o.Until <= now.Unix() {
		return ErrAway
	}
	return e
}
