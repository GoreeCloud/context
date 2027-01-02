package opencloud

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Finding is for a person who connects Context to a Drive, so that nobody has to
// copy an ID. The service itself never does it.

const (
	maxFindAnswer = 1024 * 1024
	maxShares     = 99
	issuerLink    = "http://openid.net/specs/connect/1.0/issuer"
	sharedWithMe  = "/graph/v1beta1/me/drive/sharedWithMe"
)

// The roles of Drive that allow looking and nothing else. Any other role, also
// one that this version does not know, counts as more than viewing.
var viewRoles = map[string]bool{
	"b1e2218d-eef8-4d4c-b82d-0f1a1b48f3b5": true, // Can view, for files and folders.
	"a8d5fe5e-96e3-418d-825b-534dbdf22b99": true, // Can view, for a whole space.
}

// Share is a folder that somebody shared with the account.
type Share struct {
	Space    string
	ID       string
	Name     string // As its owner wrote it. Not checked; print it with care.
	From     string // The same.
	ViewOnly bool
}

// address accepts https://host and https://host/path, in plain ASCII, so that a
// person who reads it sees the real name.
func address(s string, path bool) (*url.URL, bool) {
	u, e := url.Parse(s)
	if e != nil || u.Hostname() == "" || !plain(u.Host, 1, 255, ".-:[]") || s != "https://"+u.Host+u.EscapedPath() || !path && u.Path != "" {
		return nil, false
	}
	return u, true
}

// fetchJSON sends one GET request without any credential.
func fetchJSON(ctx context.Context, client *http.Client, address string, into any) error {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if e != nil {
		return ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "gc-context")
	resp, e := client.Do(req)
	if e != nil {
		return ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return ErrUnavailable
	}
	if resp.StatusCode != http.StatusOK {
		return ErrUnusable
	}
	return decode(resp.Body, into)
}

func decode(r io.Reader, into any) error {
	raw, e := io.ReadAll(io.LimitReader(r, maxFindAnswer+1))
	if e != nil {
		return ErrUnavailable
	}
	if len(raw) > maxFindAnswer || json.Unmarshal(raw, into) != nil {
		return ErrUnusable
	}
	return nil
}

// FindSignIn asks a Drive which identity provider it trusts, and that provider
// for the address where a program signs in. No credential is sent. The provider
// has to confirm its own name, and the address has to be on the same host.
// ErrUnusable means that something answered, but not as a Drive does.
func FindSignIn(ctx context.Context, origin string, roots *x509.CertPool) (string, error) {
	if _, ok := address(origin, false); !ok {
		return "", ErrUnusable
	}
	client := newClient(roots)
	var finger struct {
		Links []struct {
			Rel  string `json:"rel"`
			Href string `json:"href"`
		} `json:"links"`
	}
	if e := fetchJSON(ctx, client, origin+"/.well-known/webfinger?resource="+url.QueryEscape(origin), &finger); e != nil {
		return "", e
	}
	issuer := ""
	for _, l := range finger.Links {
		if l.Rel != issuerLink {
			continue
		}
		if issuer != "" && issuer != l.Href {
			return "", ErrUnusable
		}
		issuer = l.Href
	}
	at, ok := address(issuer, true)
	if !ok {
		return "", ErrUnusable
	}
	var about struct {
		Issuer string `json:"issuer"`
		Token  string `json:"token_endpoint"`
	}
	if e := fetchJSON(ctx, client, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", &about); e != nil {
		return "", e
	}
	token, ok := address(about.Token, true)
	if !ok || about.Issuer != issuer || token.Host != at.Host || len(token.Path) < 2 {
		return "", ErrUnusable
	}
	return about.Token, nil
}

// Shares lists the folders that were shared with an account, and nothing in
// them. ErrSignIn means that the account or its secret is refused.
func Shares(ctx context.Context, origin string, s SignIn, roots *x509.CertPool) ([]Share, error) {
	// The space is not known yet. This reader opens one fixed address only.
	b, e := New(Config{Origin: origin, SpaceID: "none", Whole: true, SignIn: &s, RootCAs: roots})
	if e != nil {
		return nil, ErrUnusable
	}
	resp, e := b.open(ctx, sharedWithMe)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	type who struct {
		User struct {
			Name string `json:"displayName"`
		} `json:"user"`
	}
	var list struct {
		Value []struct {
			Item struct {
				ID     string           `json:"id"`
				Name   string           `json:"name"`
				Folder *json.RawMessage `json:"folder"`
				Parent struct {
					Space string `json:"driveId"`
				} `json:"parentReference"`
				Permissions []struct {
					Roles      []string        `json:"roles"`
					Actions    json.RawMessage `json:"@libre.graph.permissions.actions"`
					Invitation struct {
						By who `json:"invitedBy"`
					} `json:"invitation"`
				} `json:"permissions"`
			} `json:"remoteItem"`
		} `json:"value"`
	}
	if e = decode(resp.Body, &list); e != nil {
		return nil, e
	}
	var out []Share
	for _, v := range list.Value {
		x := v.Item
		if x.Folder == nil || !spaceOK(x.Parent.Space) || !nodeOK(x.Parent.Space, x.ID) {
			continue
		}
		f := Share{Space: x.Parent.Space, ID: x.ID, Name: x.Name, ViewOnly: len(x.Permissions) > 0}
		for _, p := range x.Permissions {
			if f.From == "" {
				f.From = p.Invitation.By.User.Name
			}
			f.ViewOnly = f.ViewOnly && len(p.Roles) > 0 && p.Actions == nil
			for _, r := range p.Roles {
				f.ViewOnly = f.ViewOnly && viewRoles[r]
			}
		}
		if out = append(out, f); len(out) > maxShares {
			return nil, ErrUnusable
		}
	}
	return out, nil
}
