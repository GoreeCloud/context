//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/lab"
)

const typedSecret = "made-up-secret-of-an-account-for-programs"

// person answers one question at a time, as a terminal hands over lines.
type person struct {
	lines []string
	next  func(asked int) // Something that happens before an answer.
	asked int
}

func (p *person) Read(b []byte) (int, error) {
	if p.asked++; p.next != nil {
		p.next(p.asked)
	}
	if len(p.lines) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.lines[0]+"\n")
	p.lines = p.lines[1:]
	return n, nil
}

// desk stands for the machine on which Context is set up.
type desk struct {
	no     error
	got    *lab.Remote
	secret string
}

func (d *desk) CanConnect() error { return d.no }
func (d *desk) PlanConnect(r lab.Remote, name string) (string, error) {
	return fmt.Sprintf("PLAN %q\n", name), nil
}
func (d *desk) Connect(_ context.Context, r lab.Remote, secret string) (string, error) {
	d.got, d.secret = &r, secret
	return "CONNECTED\n", nil
}

const tripsOnly = `{"remoteItem":{"id":"a$b!1","name":"Trips","folder":{},"parentReference":{"driveId":"a$b"},"permissions":[{"roles":["b1e2218d-eef8-4d4c-b82d-0f1a1b48f3b5"],"invitation":{"invitedBy":{"user":{"displayName":"Ada"}}}}]}}`

func startDrive(t *testing.T) (s *httptest.Server, ca string, list *string) {
	t.Helper()
	list = new(string)
	*list = tripsOnly
	s = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/webfinger":
			fmt.Fprintf(w, `{"links":[{"rel":"http://openid.net/specs/connect/1.0/issuer","href":"%s/x"}]}`, s.URL)
		case "/x/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"issuer":"%s/x","token_endpoint":"%s/x/token"}`, s.URL, s.URL)
		case "/x/token":
			_ = r.ParseForm()
			if u, p, basic := r.BasicAuth(); !(u == "context-reader" && p == typedSecret) && (basic || r.Form.Get("client_id") != "key-reader" || strings.Count(r.Form.Get("client_assertion"), ".") != 2) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `{"access_token":"a-made-up-token-of-a-minute","expires_in":60,"token_type":"Bearer"}`)
		case "/graph/v1.0/me":
			fmt.Fprint(w, `{"displayName":"Con\u001btext"}`)
		case "/graph/v1beta1/me/drive/sharedWithMe":
			fmt.Fprintf(w, `{"value":[%s]}`, *list)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	ca = filepath.Join(t.TempDir(), "ca.pem")
	if e := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	return s, ca, list
}

func TestGuidedConnection(t *testing.T) {
	drive, ca, list := startDrive(t)
	at := drive.URL
	var notes bytes.Buffer
	d := &desk{}
	call := func(p *person) error {
		notes.Reset()
		d.got, d.secret = nil, ""
		e := connect(context.Background(), d, p, &notes, ca)
		if strings.Contains(notes.String(), typedSecret) || e != nil && strings.Contains(e.Error(), typedSecret) {
			t.Fatal("the secret is on the screen")
		}
		return e
	}
	says := func(want ...string) {
		t.Helper()
		rest := notes.String()
		for _, w := range want {
			i := strings.Index(rest, w)
			if i < 0 {
				t.Fatalf("not there, or not in this order: %q\n%s", w, notes.String())
			}
			rest = rest[i+len(w):]
		}
	}
	// The address as a browser shows it, with a page behind it.
	if e := call(&person{lines: []string{"  " + at + "/files/spaces?x=1 ", "context-reader", "", typedSecret, "1", "yes"}}); e != nil {
		t.Fatal(e, notes.String())
	}
	says("never writes", "signs in with "+strings.TrimPrefix(at, "https://")+". If you do not know", "A secret goes there and nowhere else. A key never leaves this machine", "Name of the account", `shared with "Con<U+001B>text"`, " 1  Trips, from Ada\n", `PLAN "Trips"`, "Type yes to connect it", "CONNECTED")
	if d.got == nil || d.secret != typedSecret || d.got.Drive != at || d.got.SignIn != at+"/x/token" || d.got.Client != "context-reader" || d.got.Space != "a$b" || d.got.Folder != "a$b!1" || d.got.Version != 1 || d.got.CA == "" {
		t.Fatalf("%+v", d.got)
	}
	if _, e := d.got.Open(d.secret); e != nil {
		t.Fatal(e)
	}
	stops := func(name string, want string, lines ...string) {
		t.Helper()
		if e := call(&person{lines: lines}); e == nil || !strings.Contains(e.Error(), want) || d.got != nil {
			t.Fatalf("%s: %v\n%s", name, e, notes.String())
		}
	}
	// Without a clear yes, nothing happens.
	for _, answer := range []string{"", "y", "no", "yes please"} {
		stops(answer, "nothing was changed", at, "context-reader", "", typedSecret, "1", answer)
	}
	for n := range 5 {
		stops("the terminal closed", "nothing was changed", []string{at, "context-reader", "", typedSecret, "1"}[:n]...)
	}
	// Three wrong answers end it. One is forgiven.
	stops("nobody there", "nothing usable answers there", "", "http://drive.example.test", "https://127.0.0.1:1", at)
	other := httptest.NewUnstartedServer(http.NotFoundHandler())
	other.TLS = drive.TLS.Clone()
	other.StartTLS()
	defer other.Close()
	stops("no Drive", "it is not a GoreeCloud Drive", other.URL, other.URL, other.URL, at)
	stops("wrong secret", "this account is refused", at, "context-reader", "", strings.Repeat("x", 40), "someone-else", "", typedSecret, "context-reader", "", "x"+typedSecret, "context-reader", "", typedSecret, "1", "yes")
	stops("wrong form", "does not have the right form", at, "a b", "", typedSecret, "context-reader", "", "short", "", "", typedSecret)
	if e := call(&person{lines: []string{"not an address", at, "context-reader", "", "short", "context-reader", "", typedSecret, "0", "2", "x", "1", "yes"}}); e != nil || d.got == nil {
		t.Fatal(e, notes.String())
	}
	says("Try again", "signs in with", "Try again", "not a number from the list", "not a number from the list", "not a number from the list", "CONNECTED")

	// A share that allows more is refused, until its owner changes it.
	*list = strings.Replace(tripsOnly, "b1e2218d", "fb6c3e19", 1)
	stops("more than viewing", "nothing was changed", at, "context-reader", "", typedSecret, "1", "", "1", "")
	says("(allows more than viewing)", "could also change your files", "(allows more than viewing)", "could also change your files")
	// The sixth question is asked after the owner changed the share.
	if e := call(&person{lines: []string{at, "context-reader", "", typedSecret, "1", "", "1", "yes"}, next: func(n int) {
		if n == 6 {
			*list = tripsOnly
		}
	}}); e != nil || d.got == nil {
		t.Fatal(e, notes.String())
	}
	// Nothing is shared yet.
	*list = ""
	if e := call(&person{lines: []string{at, "context-reader", "", typedSecret, "", "1", "yes"}, next: func(n int) {
		if n == 5 {
			*list = tripsOnly
		}
	}}); e != nil || d.got == nil {
		t.Fatal(e, notes.String())
	}
	says("no folder is shared with this account yet", `called "Con<U+001B>text"`, "Press Enter to look again", " 1  Trips", "CONNECTED")
	// Names cannot control the terminal.
	*list = strings.Replace(strings.Replace(tripsOnly, "Trips", `Tr\u001b[2Jips`, 1), "Ada", `A\u202eda`, 1)
	if e := call(&person{lines: []string{at, "context-reader", "", typedSecret, "1", "no"}}); e == nil {
		t.Fatal("went on")
	}
	says("Tr<U+001B>[2Jips, from A<U+202E>da")

	good := ca
	for _, bad := range []string{good + "-none", filepath.Join(t.TempDir(), "x.pem")} {
		if strings.HasSuffix(bad, "x.pem") {
			if e := os.WriteFile(bad, []byte("not a certificate"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		ca = bad
		p := &person{lines: []string{at}}
		if e := call(p); e == nil || !strings.Contains(e.Error(), "certificate authority cannot be read") || p.asked != 0 {
			t.Fatal(bad, e)
		}
	}
	ca = good

	d.no = errors.New("Context is not set up")
	p := &person{lines: []string{at}}
	if e := call(p); e == nil || p.asked != 0 || notes.Len() != 0 {
		t.Fatal("asked although it cannot connect:", e)
	}
}

// keyFile writes a made-up key that only this account can read.
func keyFile(t *testing.T) (name, key string) {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	key = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
	name = filepath.Join(t.TempDir(), "context.key")
	if e = os.WriteFile(name, []byte(key), 0600); e != nil {
		t.Fatal(e)
	}
	return name, strings.TrimSpace(key)
}

func TestGuidedConnectionWithAKey(t *testing.T) {
	drive, ca, _ := startDrive(t)
	name, key := keyFile(t)
	var notes bytes.Buffer
	d := &desk{}
	if e := connect(context.Background(), d, &person{lines: []string{drive.URL, "key-reader", name + "-none", "key-reader", " " + name + " ", "1", "yes"}}, &notes, ca); e != nil {
		t.Fatal(e, notes.String())
	}
	if d.got == nil || d.got.Issuer != drive.URL+"/x" || d.secret != key || strings.Contains(notes.String(), key[40:80]) {
		t.Fatalf("%+v", d.got)
	}
	if _, e := d.got.Open(d.secret); e != nil {
		t.Fatal(e)
	}
	for _, want := range []string{"The key file cannot be opened", "CONNECTED", "Delete " + name} {
		if !strings.Contains(notes.String(), want) {
			t.Fatal(want, notes.String())
		}
	}
	// After a key that is refused, a secret is asked for and used alone.
	d.got = nil
	notes.Reset()
	if e := connect(context.Background(), d, &person{lines: []string{drive.URL, "somebody", name, "context-reader", "", typedSecret, "1", "yes"}}, &notes, ca); e != nil || d.got.Issuer != "" || d.secret != typedSecret || strings.Contains(notes.String(), "Delete") {
		t.Fatal(e, notes.String())
	}
}

func TestReadKey(t *testing.T) {
	name, key := keyFile(t)
	if got, e := readKey(name); e != nil || got != key {
		t.Fatal(e)
	}
	for _, mode := range []os.FileMode{0640, 0604, 0620} {
		if e := os.Chmod(name, mode); e != nil {
			t.Fatal(e)
		}
		if _, e := readKey(name); e == nil || !strings.Contains(e.Error(), "other people") {
			t.Error(mode, e)
		}
	}
	for what, text := range map[string]string{"empty": "", "a secret": typedSecret, "far too long": key + strings.Repeat("\n", 5000)} {
		f := filepath.Join(t.TempDir(), "x")
		if e := os.WriteFile(f, []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := readKey(f); e == nil || !strings.Contains(e.Error(), "not a key") {
			t.Error(what, e)
		}
	}
	if _, e := readKey(t.TempDir()); e == nil {
		t.Error("read a folder")
	}
}

// The whole way on a real terminal. What a person types as the secret must not
// come back, and the other answers must.
func TestGuidedConnectionHidesTheSecret(t *testing.T) {
	drive, ca, _ := startDrive(t)
	m, s := pty(t)
	defer s.Close()
	// If a question never comes, this ends the test.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer context.AfterFunc(ctx, func() { _, _ = m.WriteString("\n") })()
	lines := []string{drive.URL, "context-reader", "", typedSecret, "1", "yes"}
	var screen strings.Builder
	read := make(chan struct{})
	go func() {
		defer close(read)
		b := make([]byte, 4096)
		for shown := 0; ; {
			n, e := m.Read(b)
			if e != nil {
				return
			}
			screen.Write(b[:n])
			// Every question ends like this, and nothing else does.
			if now := screen.String()[shown:]; strings.HasSuffix(now, ": ") && len(lines) > 0 {
				shown = screen.Len()
				if _, e = m.WriteString(lines[0] + "\n"); e != nil {
					return
				}
				lines = lines[1:]
			}
			if strings.Contains(screen.String(), "CONNECTED") {
				return
			}
		}
	}()
	d := &desk{}
	if e := connect(ctx, d, s, s, ca); e != nil || d.secret != typedSecret {
		t.Fatal(e, d.secret == typedSecret)
	}
	<-read
	if text := screen.String(); strings.Contains(text, typedSecret) || !strings.Contains(text, ": context-reader") {
		t.Fatal("the secret was shown, or an answer was not")
	}
}

func TestDriveAddress(t *testing.T) {
	for in, want := range map[string]string{
		"drive.example.org": "https://drive.example.org", " https://Drive.Example.org/ ": "https://drive.example.org", "HTTPS://drive.example.org:8443/files?a=b#c": "https://drive.example.org:8443",
		"": "", "http://drive.example.org": "", "ftp://x": "", "https://": "", "https://me@drive.example.org": "", "a b": "", "https://[::1": "",
	} {
		if got, e := driveAddress(in); got != want || (e == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, e)
		}
	}
}
