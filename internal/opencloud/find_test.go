package opencloud

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// home is a made-up Drive and its identity provider, on two addresses.
type home struct {
	drive, id *httptest.Server
	roots     *x509.CertPool
	asked     []string
	finger    string // What Drive says about the sign-in. ISSUER is replaced.
	about     string // What the provider says about itself.
	list      string
	me        string
	status    int // Of the first answer of Drive, if it is not 200.
}

func newHome(t *testing.T) *home {
	t.Helper()
	h := &home{roots: x509.NewCertPool(), finger: `{"subject":"x","links":[{"rel":"other","href":"https://elsewhere.test"},{"rel":"` + issuerLink + `","href":"ISSUER"}]}`, about: `{"issuer":"ISSUER","token_endpoint":"ISSUER/token","more":1}`, list: `{"value":[]}`, me: `{"displayName":"Made-up reader","id":"1"}`}
	serve := func(name string, do func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.asked = append(h.asked, name+" "+r.Method+" "+r.URL.RequestURI()+" "+strings.SplitN(r.Header.Get("Authorization")+" ", " ", 2)[0])
			do(w, r)
		}))
		t.Cleanup(s.Close)
		h.roots.AddCert(s.Certificate())
		return s
	}
	fill := func(s string) string { return strings.ReplaceAll(s, "ISSUER", h.issuer()) }
	h.id = serve("id", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/x/.well-known/openid-configuration":
			fmt.Fprint(w, fill(h.about))
		case "/realms/x/token":
			if _, s, _ := r.BasicAuth(); s != "synthetic%2Bsecret%2Fof%25a-program-account%3D1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `{"access_token":%q,"expires_in":300,"token_type":"Bearer"}`, tokenName(1))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	h.drive = serve("drive", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case h.status != 0:
			w.Header().Set("Location", h.id.URL+"/realms/x/.well-known/openid-configuration")
			w.WriteHeader(h.status)
			fmt.Fprint(w, fill(h.finger)) // A good answer does not make up for it.
		case r.URL.Path == "/.well-known/webfinger" && r.URL.Query().Get("resource") == h.drive.URL:
			fmt.Fprint(w, fill(h.finger))
		case r.URL.Path == aboutMe && r.Header.Get("Authorization") == "Bearer "+tokenName(1):
			fmt.Fprint(w, h.me)
		case r.URL.Path == sharedWithMe && r.Header.Get("Authorization") == "Bearer "+tokenName(1):
			fmt.Fprint(w, h.list)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	return h
}

func (h *home) issuer() string { return h.id.URL + "/realms/x" }
func (h *home) find() (string, error) {
	issuer, token, e := FindSignIn(context.Background(), h.drive.URL, h.roots)
	if (issuer == h.issuer()) != (e == nil) {
		return "wrong issuer " + issuer, e
	}
	return token, e
}
func (h *home) shares(secret string) ([]Share, error) {
	called, out, e := Shares(context.Background(), h.drive.URL, SignIn{TokenURL: h.issuer() + "/token", ClientID: "context-reader", Secret: secret}, h.roots)
	if (called == "Made-up reader") != (e == nil) {
		return nil, fmt.Errorf("wrong name %q, %w", called, e)
	}
	return out, e
}

func TestFindSignIn(t *testing.T) {
	h := newHome(t)
	if got, e := h.find(); e != nil || got != h.issuer()+"/token" {
		t.Fatal(got, e)
	}
	// Two requests, and no credential in either.
	if len(h.asked) != 2 || !strings.HasPrefix(h.asked[0], "drive GET /.well-known/webfinger?resource=https%3A%2F%2F") || h.asked[1] != "id GET /realms/x/.well-known/openid-configuration " || !strings.HasSuffix(h.asked[0], " ") {
		t.Fatalf("%q", h.asked)
	}
	link := func(s string) string { return `{"links":[{"rel":"` + issuerLink + `","href":"` + s + `"}]}` }
	for name, change := range map[string]func(*home){
		"not JSON":    func(h *home) { h.finger = "<html>" },
		"no provider": func(h *home) { h.finger = `{"links":[{"rel":"other","href":"ISSUER"}]}` },
		"two providers": func(h *home) {
			h.finger = strings.Replace(link("https://elsewhere.test/x"), "]", `,{"rel":"`+issuerLink+`","href":"ISSUER"}]`, 1)
		},
		"not encrypted":         func(h *home) { h.finger = link("http://id.example.test/realms/x") },
		"a question in it":      func(h *home) { h.finger = link("ISSUER?a=b") },
		"a name in it":          func(h *home) { h.finger = link("https://drive@id.example.test/x") },
		"letters that look so":  func(h *home) { h.finger = link("https://іd.example.test/x") },
		"another name":          func(h *home) { h.about = `{"issuer":"ISSUER/","token_endpoint":"ISSUER/token"}` },
		"no name":               func(h *home) { h.about = `{"token_endpoint":"ISSUER/token"}` },
		"only a server":         func(h *home) { h.about = `{"issuer":"ISSUER","token_endpoint":"` + h.id.URL + `/"}` },
		"no address":            func(h *home) { h.about = `{"issuer":"ISSUER"}` },
		"sign-in elsewhere":     func(h *home) { h.about = `{"issuer":"ISSUER","token_endpoint":"https://elsewhere.test/token"}` },
		"sign-in not encrypted": func(h *home) { h.about = strings.Replace(h.about, "ISSUER/token", "http://id.example.test/token", 1) },
		"far too long": func(h *home) {
			h.about = strings.TrimSuffix(h.about, "}") + `,"x":"` + strings.Repeat("x", maxFindAnswer) + `"}`
		},
		"good, but endless": func(h *home) { h.about += strings.Repeat(" ", maxFindAnswer) },
		"not found":         func(h *home) { h.status = http.StatusNotFound },
		"somewhere else":    func(h *home) { h.status = http.StatusFound },
	} {
		h := newHome(t)
		change(h)
		if got, e := h.find(); !errors.Is(e, ErrUnusable) || got != "" {
			t.Errorf("%s: %q %v", name, got, e)
		}
		if h.status != 0 && len(h.asked) != 1 {
			t.Errorf("%s: %q", name, h.asked)
		}
	}
	h.status = http.StatusBadGateway
	if _, e := h.find(); !errors.Is(e, ErrUnavailable) || errors.Is(e, ErrUnusable) {
		t.Error("broken server:", e)
	}
	h.status = 0
	if _, _, e := FindSignIn(context.Background(), h.drive.URL, nil); !errors.Is(e, ErrUnavailable) || errors.Is(e, ErrUnusable) {
		t.Error("unknown certificate:", e)
	}
	n := len(h.asked)
	for _, bad := range []string{"", "drive.example.test", "http://drive.example.test", h.drive.URL + "/", h.drive.URL + "/x", h.drive.URL + "?x", "https://a@drive.example.test", "https://dríve.example.test"} {
		if _, _, e := FindSignIn(context.Background(), bad, h.roots); !errors.Is(e, ErrUnusable) || len(h.asked) != n {
			t.Errorf("%q: %v", bad, e)
		}
	}
}

// entry is one folder as Drive describes it.
func entry(space, id, name, kind, permissions string) string {
	return fmt.Sprintf(`{"id":"virtual$virtual!x","name":"other","remoteItem":{"id":%q,"name":%q,%s"parentReference":{"driveId":%q},"permissions":[%s]}}`, id, name, kind, space, permissions)
}

func role(ids ...string) string {
	return `{"roles":["` + strings.Join(ids, `","`) + `"],"invitation":{"invitedBy":{"user":{"displayName":"Made-up owner"}}}}`
}

func TestShares(t *testing.T) {
	const view, edit, isFolder = "b1e2218d-eef8-4d4c-b82d-0f1a1b48f3b5", "fb6c3e19-e378-47e5-b277-9732f9de6e21", `"folder":{},`
	h := newHome(t)
	if got, e := h.shares(programSecret); e != nil || len(got) != 0 {
		t.Fatal(got, e)
	}
	if want := []string{"id POST /realms/x/token Basic", "drive GET " + aboutMe + " Bearer", "drive GET " + sharedWithMe + " Bearer"}; !slices.Equal(h.asked, want) {
		t.Fatalf("%q", h.asked)
	}
	h.list = `{"value":[` + strings.Join([]string{
		entry("a$b", "a$b!1", "Trips", isFolder, role(view)),
		entry("a$b", "a$b!2", "Shared for more", isFolder, role(edit)),
		entry("a$b", "a$b!3", "Two roles", isFolder, role(view, edit)),
		entry("a$b", "a$b!4", "Two shares", isFolder, role(view)+","+role(edit)),
		entry("a$b", "a$b!5", "Unknown role", isFolder, role("00000000-0000-0000-0000-000000000000")),
		entry("a$b", "a$b!6", "Single rights", isFolder, `{"roles":["`+view+`"],"@libre.graph.permissions.actions":["libre.graph/driveItem/upload/create"]}`),
		entry("a$b", "a$b!7", "Nothing said", isFolder, ""),
		entry("a$b", "a$b!8", "No role", isFolder, `{"roles":[]}`),
		entry("a$b", "a$b!10", "Two shares, the other way round", isFolder, role(edit)+","+role(view)),
		entry("a$b", "a$b!9", "A file", "", role(view)),
		entry("a$b", "c$d!1", "Another space", isFolder, role(view)),
		entry("a$b", "a$b!../x", "A way out", isFolder, role(view)),
		entry("../a", "../a!1", "Another way out", isFolder, role(view)),
	}, ",") + `]}`
	got, e := h.shares(programSecret)
	if e != nil || len(got) != 9 {
		t.Fatal(got, e)
	}
	if got[0] != (Share{Space: "a$b", ID: "a$b!1", Name: "Trips", From: "Made-up owner", ViewOnly: true}) {
		t.Errorf("%+v", got[0])
	}
	for _, x := range got[1:] {
		if x.ViewOnly {
			t.Errorf("taken for viewing only: %+v", x)
		}
	}
	if _, e = h.shares(strings.Repeat("x", 40)); !errors.Is(e, ErrSignIn) {
		t.Error("wrong secret:", e)
	}
	n := len(h.asked)
	if _, e = h.shares("short"); !errors.Is(e, ErrUnusable) || len(h.asked) != n {
		t.Error("short secret:", e)
	}
	h.list = `{"value":[` + strings.TrimSuffix(strings.Repeat(entry("a$b", "a$b!1", "x", isFolder, role(view))+",", maxShares+1), ",") + `]}`
	if _, e = h.shares(programSecret); !errors.Is(e, ErrUnusable) {
		t.Error("too many:", e)
	}
	h.me = "<html>"
	if _, e = h.shares(programSecret); !errors.Is(e, ErrUnusable) {
		t.Error("no name:", e)
	}
	h.me, h.list = `{"displayName":"Made-up reader"}`, "<html>"
	if _, e = h.shares(programSecret); !errors.Is(e, ErrUnusable) {
		t.Error("not JSON:", e)
	}
}
