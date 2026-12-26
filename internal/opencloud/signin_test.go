package opencloud

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const programSecret = "synthetic+secret/of%a-program-account=1"

// provider is a made-up identity provider. Each answer carries a new token.
type provider struct {
	*httptest.Server
	mu     sync.Mutex
	issued int
	answer func(w http.ResponseWriter, token string) // Nil gives a good answer.
	bad    []string
}

func tokenName(n int) string { return fmt.Sprintf("token-number-%06d", n) }

func (p *provider) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.issued }

func startProvider(t *testing.T) *provider {
	t.Helper()
	p := &provider{}
	p.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		defer p.mu.Unlock()
		// RFC 6749, 2.3.1: both parts are form-encoded before they are joined.
		if id, s, ok := r.BasicAuth(); r.Method != "POST" || r.URL.Path != "/realms/x/token" || r.URL.RawQuery != "" || !ok || id != "context-reader" || s != "synthetic%2Bsecret%2Fof%25a-program-account%3D1" || string(body) != "grant_type=client_credentials&scope=openid" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			p.bad = append(p.bad, r.Method+" "+r.URL.String())
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		p.issued++
		if p.answer != nil {
			p.answer(w, tokenName(p.issued))
			return
		}
		fmt.Fprintf(w, `{"access_token":%q,"expires_in":300,"refresh_expires_in":0,"token_type":"Bearer","not-before-policy":0,"scope":""}`, tokenName(p.issued))
	}))
	t.Cleanup(func() {
		p.Close()
		if len(p.bad) > 0 {
			t.Errorf("wrong sign-in requests: %v", p.bad)
		}
	})
	return p
}

// signedIn starts a file server that accepts the tokens accept names.
func signedIn(t *testing.T, p *provider, accept func(token string) bool) (*server, *Backend) {
	t.Helper()
	s, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if strings.Contains(fmt.Sprint(r.Header, r.URL), "secret") {
			t.Error("the secret reached the file server")
		}
		if !ok || !accept(token) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		good(w, "synthetic")
	})
	b, e := New(signInConfig(s, p))
	if e != nil {
		t.Fatal(e)
	}
	return s, b
}

func signInConfig(s *server, p *provider) Config {
	c := config(s)
	c.RootCAs = x509.NewCertPool()
	c.RootCAs.AddCert(s.Certificate())
	c.RootCAs.AddCert(p.Certificate())
	c.Username, c.Token = "", ""
	c.SignIn = &SignIn{TokenURL: p.URL + "/realms/x/token", ClientID: "context-reader", Secret: programSecret}
	return c
}

func read(b *Backend) error {
	_, body, e := b.Snapshot(context.Background(), "a.md", 10)
	if e == nil && string(body) != "synthetic" {
		return fmt.Errorf("wrong content %q", body)
	}
	return e
}

func TestSignInIsReusedUntilShortlyBeforeItsEnd(t *testing.T) {
	p := startProvider(t)
	_, b := signedIn(t, p, func(string) bool { return true })
	now := time.Unix(1000, 0)
	b.tokens.now = func() time.Time { return now }
	for _, step := range []struct {
		after time.Duration
		want  int
	}{{0, 1}, {time.Minute, 1}, {209 * time.Second, 1}, {time.Second, 2}, {269 * time.Second, 2}, {time.Hour, 3}} {
		now = now.Add(step.after)
		if e := read(b); e != nil || p.count() != step.want {
			t.Fatalf("after %v: %v, %d sign-ins, want %d", step.after, e, p.count(), step.want)
		}
	}
}

func TestRefusedTokenIsReplacedOnce(t *testing.T) {
	p := startProvider(t)
	accepted := tokenName(1)
	s, b := signedIn(t, p, func(token string) bool { return token == accepted })
	if e := read(b); e != nil {
		t.Fatal(e)
	}
	accepted = tokenName(2) // The server stops accepting the first one early.
	if e := read(b); e != nil || p.count() != 2 || len(s.requests) != 3 {
		t.Fatalf("not replaced: %v, %d sign-ins, %v", e, p.count(), s.requests)
	}
	accepted = "none"
	if e := read(b); !errors.Is(e, ErrUnavailable) || p.count() != 3 || len(s.requests) != 5 {
		t.Fatalf("access that ended: %v, %d sign-ins, %d requests", e, p.count(), len(s.requests))
	}
	// A token that was new already is not replaced.
	_, b = signedIn(t, p, func(string) bool { return false })
	if e := read(b); !errors.Is(e, ErrUnavailable) || p.count() != 4 {
		t.Fatalf("new token: %v, %d sign-ins", e, p.count())
	}
}

// Another reader can fetch the new token first. A server that refuses that one
// too must not start an endless exchange.
func TestRefusalWhileOthersSignIn(t *testing.T) {
	p := startProvider(t)
	var b *Backend
	ends := false
	s, b := signedIn(t, p, func(token string) bool {
		if ends && p.count() < 20 {
			_, _, _ = b.tokens.get(context.Background(), token)
		}
		return !ends
	})
	if e := read(b); e != nil {
		t.Fatal(e)
	}
	ends = true
	if e := read(b); !errors.Is(e, ErrUnavailable) || len(s.requests) != 3 {
		t.Fatalf("%v, %d requests", e, len(s.requests))
	}
}

func TestOnlyUnauthorizedAsksAgain(t *testing.T) {
	p := startProvider(t)
	code := 0
	s, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
		if code == 0 {
			good(w, "synthetic")
		} else {
			w.WriteHeader(code)
		}
	})
	b, _ := New(signInConfig(s, p))
	if e := read(b); e != nil {
		t.Fatal(e)
	}
	for i, c := range []int{403, 404, 429, 500, 503} {
		code = c
		if e := read(b); !errors.Is(e, ErrUnavailable) || p.count() != 1 || len(s.requests) != i+2 {
			t.Fatalf("%d: %v, %d sign-ins, %d requests", c, e, p.count(), len(s.requests))
		}
	}
}

func TestHostileSignInAnswers(t *testing.T) {
	const tail = `,"token_type":"Bearer","expires_in":300}`
	text := func(s string) func(http.ResponseWriter, string) {
		return func(w http.ResponseWriter, _ string) { fmt.Fprint(w, s) }
	}
	for name, answer := range map[string]func(http.ResponseWriter, string){
		"refused": func(w http.ResponseWriter, _ string) {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"access_token":"long-enough-token"`+tail)
		},
		"created": func(w http.ResponseWriter, _ string) {
			w.WriteHeader(201)
			fmt.Fprint(w, `{"access_token":"long-enough-token"`+tail)
		},
		"redirect": func(w http.ResponseWriter, _ string) {
			w.Header().Set("Location", "https://example.test/")
			w.WriteHeader(307)
		},
		"not json":        text("<html>"),
		"nothing":         text(""),
		"no token":        text(`{"token_type":"Bearer","expires_in":300}`),
		"short token":     text(`{"access_token":"short"` + tail),
		"second header":   text(`{"access_token":"long-enough-token\r\nX: y"` + tail),
		"space in token":  text(`{"access_token":"long-enough token"` + tail),
		"huge token":      text(`{"access_token":"` + strings.Repeat("a", 16385) + `"` + tail),
		"huge answer":     text(`{"pad":"` + strings.Repeat("a", maxTokenAnswer) + `","access_token":"long-enough-token"` + tail),
		"padded answer":   text(`{"access_token":"long-enough-token"` + tail + strings.Repeat(" ", maxTokenAnswer)),
		"other type":      text(`{"access_token":"long-enough-token","token_type":"mac","expires_in":300}`),
		"no type":         text(`{"access_token":"long-enough-token","expires_in":300}`),
		"no end":          text(`{"access_token":"long-enough-token","token_type":"Bearer"}`),
		"already over":    text(`{"access_token":"long-enough-token","token_type":"Bearer","expires_in":0}`),
		"negative":        text(`{"access_token":"long-enough-token","token_type":"Bearer","expires_in":-5}`),
		"longer than set": text(`{"access_token":"long-enough-token","token_type":"Bearer","expires_in":3601}`),
		"refresh token":   text(`{"access_token":"long-enough-token","refresh_token":"x"` + tail),
	} {
		t.Run(name, func(t *testing.T) {
			p := startProvider(t)
			p.answer = answer
			s, b := signedIn(t, p, func(string) bool { return true })
			if e := read(b); !errors.Is(e, ErrUnavailable) || len(s.requests) != 0 {
				t.Fatalf("%v, %d requests to the file server", e, len(s.requests))
			}
			p.mu.Lock()
			p.answer = nil
			p.mu.Unlock()
			if e := read(b); e != nil {
				t.Fatalf("does not recover: %v", e)
			}
		})
	}
	// The longest allowed answer and token pass.
	p := startProvider(t)
	p.answer = text(`{"access_token":"` + strings.Repeat("a", 16384) + `","token_type":"bearer","expires_in":3600}`)
	if _, b := signedIn(t, p, func(s string) bool { return len(s) == 16384 }); read(b) != nil {
		t.Fatal("control case failed")
	}
}

func TestManyReadersSignInOnce(t *testing.T) {
	p := startProvider(t)
	_, b := signedIn(t, p, func(string) bool { return true })
	b.tokens.client.Timeout = 5 * time.Second
	p.answer = func(w http.ResponseWriter, token string) {
		time.Sleep(50 * time.Millisecond)
		fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":300}`, token)
	}
	var wg sync.WaitGroup
	got := make([]string, 20)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], _, _ = b.tokens.get(context.Background(), "")
		}()
	}
	wg.Wait()
	for _, g := range got {
		if g != tokenName(1) {
			t.Fatalf("%q", got)
		}
	}
	// One who waits for another's sign-in can still give up.
	<-b.tokens.turn
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, e := b.tokens.get(ctx, ""); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	b.tokens.turn <- struct{}{}
}

func TestSignInUntrustedCertificate(t *testing.T) {
	p := startProvider(t)
	s, _ := start(t, func(w http.ResponseWriter, r *http.Request) { good(w, "synthetic") })
	c := signInConfig(s, p)
	c.RootCAs = x509.NewCertPool()
	b, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	if e := read(b); !errors.Is(e, ErrUnavailable) || p.count() != 0 || len(s.requests) != 0 {
		t.Fatalf("%v, %d sign-ins, %v", e, p.count(), s.requests)
	}
	if b.tokens.client.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("proxy configured")
	}
}

func TestSignInConfig(t *testing.T) {
	valid := func() Config {
		return Config{Origin: "https://drive.example.test", SpaceID: space, FolderID: space + "!node", SignIn: &SignIn{TokenURL: "https://id.example.test/realms/x/token", ClientID: "context-reader", Secret: programSecret}}
	}
	if _, e := New(valid()); e != nil {
		t.Fatal(e)
	}
	for name, edit := range map[string]func(*Config){
		"both ways in": func(c *Config) { c.Username, c.Token = "reader", secret }, "a user as well": func(c *Config) { c.Username = "reader" }, "a token as well": func(c *Config) { c.Token = secret },
		"no address": func(c *Config) { c.SignIn.TokenURL = "" }, "http": func(c *Config) { c.SignIn.TokenURL = "http://id.example.test/token" },
		"only a host": func(c *Config) { c.SignIn.TokenURL = "https://id.example.test/" }, "query": func(c *Config) { c.SignIn.TokenURL += "?x=1" }, "fragment": func(c *Config) { c.SignIn.TokenURL += "#x" },
		"user in address": func(c *Config) { c.SignIn.TokenURL = "https://u:p@id.example.test/token" },
		"no client":       func(c *Config) { c.SignIn.ClientID = "" }, "client colon": func(c *Config) { c.SignIn.ClientID = "a:b" }, "client newline": func(c *Config) { c.SignIn.ClientID = "a\nb" },
		"no secret": func(c *Config) { c.SignIn.Secret = "" }, "short secret": func(c *Config) { c.SignIn.Secret = programSecret[:31] }, "secret newline": func(c *Config) { c.SignIn.Secret = programSecret + "\n" },
		"whole and folder": func(c *Config) { c.Whole = true }, "whole and path": func(c *Config) { c.Whole, c.FolderID, c.Folder = true, "", folder }, "nothing to open": func(c *Config) { c.FolderID = "" },
	} {
		c := valid()
		edit(&c)
		if b, e := New(c); e != ErrUnavailable || b != nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSignInIsNotPrintable(t *testing.T) {
	p := startProvider(t)
	_, b := signedIn(t, p, func(string) bool { return true })
	if e := read(b); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{fmt.Sprintf("%v %+v %#v", b, b, b), fmt.Sprintf("%+v", *b), fmt.Sprintf("%v %+v %#v", b.tokens, b.tokens, b.tokens), fmt.Sprintf("%+v", *b.tokens)} {
		if strings.Contains(v, "synthetic") || strings.Contains(v, tokenName(1)) {
			t.Fatal("the secret or the token can be printed")
		}
	}
}

func TestWholeSpace(t *testing.T) {
	s, _ := start(t, func(w http.ResponseWriter, r *http.Request) { good(w, "synthetic") })
	c := config(s)
	c.Folder, c.Whole = "", true
	b, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	if e := read(b); e != nil || s.requests[0] != "GET /dav/spaces/"+space+"/a.md" {
		t.Fatalf("%v %v", e, s.requests)
	}
}

func TestRefusedSignInIsSaid(t *testing.T) {
	for code, want := range map[int]bool{400: true, 401: true, 403: true, 404: false, 429: false, 500: false, 503: false} {
		p := startProvider(t)
		p.answer = func(w http.ResponseWriter, _ string) { w.WriteHeader(code) }
		_, b := signedIn(t, p, func(string) bool { return true })
		if e := read(b); errors.Is(e, ErrSignIn) != want || !errors.Is(e, ErrUnavailable) {
			t.Errorf("%d: %v", code, e)
		}
	}
}
