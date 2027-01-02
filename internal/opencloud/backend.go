// Package opencloud is a read-only WebDAV snapshot backend for OpenCloud, and
// for GoreeCloud Drive, which is built on it. To the file server it issues only
// GET requests below one configured folder. It has no default server, follows
// no redirects, uses no proxy and never lists directories. Only FindSignIn and
// Shares, which help a person to connect, ask a Drive for something else.
package opencloud

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
)

// Every failure is ErrUnavailable. The others say more about it. None of them
// carries a URL, status or credential.
var (
	ErrUnavailable = errors.New("opencloud snapshot unavailable")
	// ErrDenied: the server answered, and it does not let this account read the
	// file. It says the same when the file is not there.
	ErrDenied = fmt.Errorf("%w: access denied", ErrUnavailable)
	// ErrSignIn: this account cannot sign in, so it can read nothing at all.
	ErrSignIn = fmt.Errorf("%w: sign-in refused", ErrDenied)
	// ErrUnusable: the file is there, but it is empty, too long or not described
	// as it has to be.
	ErrUnusable = fmt.Errorf("%w: file cannot be used", ErrUnavailable)
)

// Config is operator-supplied. Use a dedicated credential: Folder is enforced
// here by the client, and does not narrow what the credential itself can read.
type Config struct {
	Origin  string // Exactly https://host or https://host:port.
	SpaceID string
	// Set exactly one. Folder is a path inside the space, for example
	// "GoreeCloud/Projects/Example". FolderID is the stable ID of a folder in
	// that space, for an account that was only given a share of it. Whole
	// opens the entire space, for one that holds nothing else.
	Folder   string
	FolderID string
	Whole    bool
	// Set either Username and Token, which OpenCloud accepts as an app token,
	// or SignIn, the only way into Drive.
	Username string
	Token    string
	SignIn   *SignIn
	RootCAs  *x509.CertPool // Optional private CA. Nil uses system roots.
}

// Backend implements source.Backend.
type Backend struct {
	client *http.Client
	base   url.URL
	prefix string
	space  string
	// Exactly one is set. A closure keeps the credential out of formatted or
	// logged values.
	authorize func(*http.Request)
	tokens    *tokens
}

var _ source.Backend = (*Backend)(nil)

func spaceOK(s string) bool {
	if len(s) == 0 || len(s) > 256 || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_$.:-", r)) {
			return false
		}
	}
	return true
}

// Tokens may be several words and may contain a colon. User names may not.
func credentialOK(s string, token bool) bool {
	if len(s) == 0 || len(s) > 1024 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 32 || r > 126 || (!token && (r == ' ' || r == ':')) {
			return false
		}
	}
	return true
}

func New(c Config) (*Backend, error) {
	u, err := url.Parse(c.Origin)
	if err != nil || u.Hostname() == "" || c.Origin != "https://"+u.Host || !spaceOK(c.SpaceID) {
		return nil, ErrUnavailable
	}
	root := ""
	switch {
	case c.Folder != "" && c.FolderID == "" && !c.Whole && source.ValidPath(c.Folder):
		root = c.SpaceID + "/" + c.Folder
	case c.FolderID != "" && c.Folder == "" && !c.Whole && nodeOK(c.SpaceID, c.FolderID):
		root = c.FolderID
	case c.Whole && c.Folder == "" && c.FolderID == "":
		root = c.SpaceID
	default:
		return nil, ErrUnavailable
	}
	b := &Backend{
		base:   url.URL{Scheme: "https", Host: u.Host},
		prefix: "/dav/spaces/" + root + "/",
		space:  c.SpaceID,
		client: newClient(c.RootCAs),
	}
	if c.SignIn != nil {
		if c.Username != "" || c.Token != "" {
			return nil, ErrUnavailable
		}
		if b.tokens, err = newTokens(*c.SignIn, newClient(c.RootCAs), time.Now); err != nil {
			return nil, ErrUnavailable
		}
		return b, nil
	}
	if !credentialOK(c.Username, false) || !credentialOK(c.Token, true) {
		return nil, ErrUnavailable
	}
	user, token := c.Username, c.Token
	b.authorize = func(r *http.Request) { r.SetBasicAuth(user, token) }
	return b, nil
}

func newClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		// A redirect could carry the request to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  10 * time.Second,
			MaxResponseHeaderBytes: 64 * 1024,
			DisableCompression:     true,
			ForceAttemptHTTP2:      true,
			MaxIdleConns:           4,
			IdleConnTimeout:        30 * time.Second,
		},
	}
}

// single returns a header only when the server sent it exactly once.
func single(h http.Header, name string) string {
	if v := h.Values(name); len(v) == 1 {
		return v[0]
	}
	return ""
}

// nodeOK requires an ID of the form space!node with the configured space.
func nodeOK(space, id string) bool {
	rest, ok := strings.CutPrefix(id, space+"!")
	if !ok || len(rest) == 0 || len(rest) > 128 {
		return false
	}
	for _, r := range rest {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// Snapshot reads one file of at most maxBytes. The digest is computed from the
// received bytes; the revision and identity come from the same response.
func (b *Backend) Snapshot(ctx context.Context, relativePath string, maxBytes int) (source.Metadata, []byte, error) {
	because := func(e error) (source.Metadata, []byte, error) { return source.Metadata{}, nil, e }
	fail := func() (source.Metadata, []byte, error) { return because(ErrUnavailable) }
	if b == nil || b.client == nil || ctx == nil || !source.ValidPath(relativePath) || maxBytes < 1 || maxBytes > compiler.MaxContentBytes {
		return fail()
	}
	resp, err := b.open(ctx, b.prefix+relativePath)
	if err != nil {
		return because(err)
	}
	defer resp.Body.Close()
	encoding := resp.Header.Get("Content-Encoding")
	if (encoding != "" && encoding != "identity") || resp.ContentLength > int64(maxBytes) {
		return because(ErrUnusable)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return fail()
	}
	if len(body) > maxBytes {
		return because(ErrUnusable)
	}
	m := source.Metadata{ETag: single(resp.Header, "ETag"), FileID: single(resp.Header, "OC-FileId"), SHA256: resolver.Hash(string(body)), Size: len(body)}
	if !nodeOK(b.space, m.FileID) || !source.ValidMetadata(m) {
		return because(ErrUnusable)
	}
	return m, body, nil
}

// Reach finds out whether the configured folder can be opened, and reads
// nothing from it.
func (b *Backend) Reach(ctx context.Context) error {
	if b == nil || b.client == nil || ctx == nil {
		return ErrUnavailable
	}
	resp, err := b.open(ctx, strings.TrimSuffix(b.prefix, "/"))
	if err == nil {
		resp.Body.Close()
	}
	return err
}

// open sends one GET request. Only an answer with status 200 is returned.
func (b *Backend) open(ctx context.Context, path string) (*http.Response, error) {
	u := b.base
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "gc-context")
	resp, err := b.send(req)
	if err != nil {
		if errors.Is(err, ErrSignIn) {
			return nil, ErrSignIn
		}
		return nil, ErrUnavailable
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp, nil
	case http.StatusUnauthorized:
		err = ErrSignIn
	case http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		err = ErrDenied
	default:
		err = ErrUnavailable
	}
	resp.Body.Close()
	return nil, err
}

// send signs one GET request and sends it. A server can stop accepting a token
// before its time, for example after its keys changed. Then a new token is
// fetched once. A token that was new already is not replaced.
func (b *Backend) send(req *http.Request) (*http.Response, error) {
	if b.tokens == nil {
		b.authorize(req)
		return b.client.Do(req)
	}
	refused := ""
	for {
		token, fresh, err := b.tokens.get(req.Context(), refused)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := b.client.Do(req)
		if err != nil || resp.StatusCode != http.StatusUnauthorized || fresh || refused != "" {
			return resp, err
		}
		resp.Body.Close()
		refused = token
	}
}
