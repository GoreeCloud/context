package opencloud

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
)

const (
	space  = "11111111-aaaa$22222222-bbbb"
	folder = "GoreeCloud/Projects/Example"
	secret = "synthetic-token"
)

type server struct {
	*httptest.Server
	requests []string
	handler  func(w http.ResponseWriter, r *http.Request)
}

func good(w http.ResponseWriter, body string) {
	w.Header().Set("ETag", `"rev1"`)
	w.Header().Set("OC-FileId", space+"!file-1")
	fmt.Fprint(w, body)
}

func start(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) (*server, *Backend) {
	t.Helper()
	s := &server{handler: h}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests = append(s.requests, r.Method+" "+r.URL.Path)
		s.handler(w, r)
	}))
	t.Cleanup(s.Close)
	b, e := New(config(s))
	if e != nil {
		t.Fatal(e)
	}
	return s, b
}

func config(s *server) Config {
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return Config{Origin: s.URL, SpaceID: space, Folder: folder, Username: "reader", Token: secret, RootCAs: pool}
}

func refused(t *testing.T, m source.Metadata, b []byte, e error) {
	t.Helper()
	if !errors.Is(e, ErrUnavailable) || b != nil || m != (source.Metadata{}) {
		t.Fatalf("not refused cleanly: %+v %q %v", m, b, e)
	}
}

func TestSnapshot(t *testing.T) {
	s, b := start(t, func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "reader" || p != secret || r.Header.Get("Accept-Encoding") != "identity" || r.ContentLength > 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		good(w, "synthetic")
	})
	m, body, e := b.Snapshot(context.Background(), "Work State (1).md", 9)
	want := source.Metadata{ETag: `"rev1"`, FileID: space + "!file-1", SHA256: resolver.Hash("synthetic"), Size: 9}
	if e != nil || string(body) != "synthetic" || m != want {
		t.Fatalf("%+v %q %v", m, body, e)
	}
	if len(s.requests) != 1 || s.requests[0] != "GET /dav/spaces/"+space+"/"+folder+"/Work State (1).md" {
		t.Fatalf("%v", s.requests)
	}
}

func TestInvalidInputSendsNothing(t *testing.T) {
	s, b := start(t, func(w http.ResponseWriter, r *http.Request) { good(w, "x") })
	for _, p := range []string{"", "/a", "../a", "a/../../b", "a//b", "a/./b", "a%2fb", "a?b", "a#b", `a\b`, " a", "a/", "a\n"} {
		m, body, e := b.Snapshot(context.Background(), p, 10)
		refused(t, m, body, e)
	}
	for _, n := range []int{0, -1, compiler.MaxContentBytes + 1} {
		m, body, e := b.Snapshot(context.Background(), "a.md", n)
		refused(t, m, body, e)
	}
	var zero *Backend
	m, body, e := zero.Snapshot(context.Background(), "a.md", 1)
	refused(t, m, body, e)
	if len(s.requests) != 0 {
		t.Fatalf("request sent: %v", s.requests)
	}
}

func TestHostileResponses(t *testing.T) {
	set := func(name, value string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("ETag", `"rev1"`)
			w.Header().Set("OC-FileId", space+"!file-1")
			if value == "" {
				w.Header().Del(name)
			} else {
				w.Header().Set(name, value)
			}
			fmt.Fprint(w, "0123456789")
		}
	}
	status := func(code int) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("ETag", `"rev1"`)
			w.Header().Set("OC-FileId", space+"!file-1")
			w.WriteHeader(code)
			if code != http.StatusNoContent && code != http.StatusNotModified {
				fmt.Fprint(w, "0123456789")
			}
		}
	}
	cases := map[string]func(http.ResponseWriter, *http.Request){
		"no etag":       set("ETag", ""),
		"weak etag":     set("ETag", `W/"rev1"`),
		"unquoted etag": set("ETag", "rev1"),
		"no file id":    set("OC-FileId", ""),
		"other space":   set("OC-FileId", "99999999-aaaa$22222222-bbbb!file-1"),
		"space only":    set("OC-FileId", space+"!"),
		"file id junk":  set("OC-FileId", space+"!a/b"),
		"compressed":    set("Content-Encoding", "gzip"),
		"declared size": set("Content-Length", "11"),
		"two etags": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("ETag", `"rev0"`)
			good2(w)
		},
		"two file ids": func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Etag"] = []string{`"rev1"`}
			w.Header()["Oc-Fileid"] = []string{space + "!file-1", space + "!file-2"}
			fmt.Fprint(w, "0123456789")
		},
		"streamed oversize": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("ETag", `"rev1"`)
			w.Header().Set("OC-FileId", space+"!file-1")
			w.(http.Flusher).Flush()
			fmt.Fprint(w, "01234567890")
		},
		"empty":           func(w http.ResponseWriter, r *http.Request) { good(w, "") },
		"partial content": status(http.StatusPartialContent), "created": status(http.StatusCreated), "no content": status(http.StatusNoContent),
		"not modified": status(http.StatusNotModified), "unauthorized": status(http.StatusUnauthorized), "forbidden": status(http.StatusForbidden),
		"missing": status(http.StatusNotFound), "server error": status(http.StatusInternalServerError),
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			_, b := start(t, h)
			m, body, e := b.Snapshot(context.Background(), "a.md", 10)
			refused(t, m, body, e)
		})
	}
	// The same body and limit pass when the response is well formed.
	_, b := start(t, set("X-Test", "1"))
	if _, body, e := b.Snapshot(context.Background(), "a.md", 10); e != nil || len(body) != 10 {
		t.Fatal("control case failed", e)
	}
}

func good2(w http.ResponseWriter) {
	w.Header().Add("ETag", `"rev1"`)
	w.Header().Set("OC-FileId", space+"!file-1")
	fmt.Fprint(w, "0123456789")
}

func TestRedirectIsNotFollowed(t *testing.T) {
	other, _ := start(t, func(w http.ResponseWriter, r *http.Request) { good(w, "stolen") })
	for _, code := range []int{301, 302, 303, 307, 308} {
		s, b := start(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/dav/elsewhere", code)
		})
		m, body, e := b.Snapshot(context.Background(), "a.md", 10)
		refused(t, m, body, e)
		if len(s.requests) != 1 {
			t.Fatalf("%d: %v", code, s.requests)
		}
	}
	if len(other.requests) != 0 {
		t.Fatal("credentialed request reached another host")
	}
}

func TestUntrustedCertificate(t *testing.T) {
	s, _ := start(t, func(w http.ResponseWriter, r *http.Request) { good(w, "x") })
	c := config(s)
	c.RootCAs = x509.NewCertPool()
	b, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	m, body, e := b.Snapshot(context.Background(), "a.md", 10)
	refused(t, m, body, e)
	if len(s.requests) != 0 {
		t.Fatal("request sent over an untrusted connection")
	}
}

func TestEnvironmentProxyIsIgnored(t *testing.T) {
	_, b := start(t, func(w http.ResponseWriter, r *http.Request) { good(w, "x") })
	if tr := b.client.Transport.(*http.Transport); tr.Proxy != nil {
		t.Fatal("proxy configured")
	}
}

func TestCancellation(t *testing.T) {
	release := make(chan struct{})
	_, b := start(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	begin := time.Now()
	m, body, e := b.Snapshot(ctx, "a.md", 10)
	refused(t, m, body, e)
	if time.Since(begin) > 5*time.Second {
		t.Fatal("cancellation ignored")
	}
}

func TestConfigValidation(t *testing.T) {
	valid := Config{Origin: "https://cloud.example.test", SpaceID: space, Folder: folder, Username: "reader", Token: secret}
	if _, e := New(valid); e != nil {
		t.Fatal(e)
	}
	for name, edit := range map[string]func(*Config){
		"empty origin": func(c *Config) { c.Origin = "" }, "http": func(c *Config) { c.Origin = "http://cloud.example.test" },
		"origin path": func(c *Config) { c.Origin += "/x" }, "origin slash": func(c *Config) { c.Origin += "/" }, "origin query": func(c *Config) { c.Origin += "?x" },
		"origin user": func(c *Config) { c.Origin = "https://u:p@cloud.example.test" }, "no host": func(c *Config) { c.Origin = "https://:443" },
		"space traversal": func(c *Config) { c.SpaceID = ".." }, "space slash": func(c *Config) { c.SpaceID = "a/b" }, "no space": func(c *Config) { c.SpaceID = "" },
		"whole space": func(c *Config) { c.Folder = "" }, "folder traversal": func(c *Config) { c.Folder = "GoreeCloud/../Private" },
		"both folders": func(c *Config) { c.FolderID = space + "!node" }, "folder id other space": func(c *Config) { c.Folder, c.FolderID = "", "other!node" },
		"folder id traversal": func(c *Config) { c.Folder, c.FolderID = "", space+"!../x" }, "folder id only space": func(c *Config) { c.Folder, c.FolderID = "", space+"!" },
		"token padded": func(c *Config) { c.Token = secret + " " }, "user space": func(c *Config) { c.Username = "a b" },
		"no user": func(c *Config) { c.Username = "" }, "user colon": func(c *Config) { c.Username = "a:b" },
		"no token": func(c *Config) { c.Token = "" }, "token newline": func(c *Config) { c.Token = "a\r\nX: y" },
	} {
		c := valid
		edit(&c)
		if b, e := New(c); e != ErrUnavailable || b != nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCredentialIsNotPrintable(t *testing.T) {
	s, b := start(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	_, _, e := b.Snapshot(context.Background(), "a.md", 10)
	for _, v := range []string{fmt.Sprintf("%v %+v %#v", b, b, b), fmt.Sprintf("%+v", *b), e.Error()} {
		if strings.Contains(v, secret) || (v == e.Error() && strings.Contains(v, s.URL)) {
			t.Fatal("credential or server exposed")
		}
	}
}

func TestFolderIDAndWordToken(t *testing.T) {
	s, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
		if _, p, _ := r.BasicAuth(); p != "several plain words" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		good(w, "shared")
	})
	c := config(s)
	c.Folder, c.FolderID, c.Token = "", space+"!folder-1", "several plain words"
	b, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	if _, body, e := b.Snapshot(context.Background(), "a/b.md", 10); e != nil || string(body) != "shared" {
		t.Fatalf("%q %v", body, e)
	}
	if len(s.requests) != 1 || s.requests[0] != "GET /dav/spaces/"+space+"!folder-1/a/b.md" {
		t.Fatalf("%v", s.requests)
	}
}

func TestReasons(t *testing.T) {
	head := func(code int) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			if code == http.StatusOK {
				good(w, "0123456789")
			}
			w.WriteHeader(code)
		}
	}
	all := []error{ErrDenied, ErrSignIn, ErrUnusable}
	for _, x := range []struct {
		name string
		h    func(http.ResponseWriter, *http.Request)
		want []error
	}{
		{"unauthorized", head(401), []error{ErrDenied, ErrSignIn}},
		{"forbidden", head(403), []error{ErrDenied}}, {"not there", head(404), []error{ErrDenied}}, {"gone", head(410), []error{ErrDenied}},
		{"too many", head(429), nil}, {"broken", head(500), nil}, {"bad gateway", head(502), nil}, {"down", head(503), nil}, {"moved", head(302), nil}, {"part", head(206), nil},
		{"empty", func(w http.ResponseWriter, r *http.Request) { good(w, "") }, []error{ErrUnusable}},
		{"too long", func(w http.ResponseWriter, r *http.Request) { good(w, "01234567890") }, []error{ErrUnusable}},
		{"compressed", func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Encoding", "gzip"); good(w, "0") }, []error{ErrUnusable}},
		{"no etag", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "0") }, []error{ErrUnusable}},
		{"cut off", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "9")
			good(w, "0")
			panic(http.ErrAbortHandler)
		}, nil},
	} {
		s, b := start(t, x.h)
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		_, _, e := b.Snapshot(context.Background(), "a.md", 10)
		for _, k := range all {
			if !errors.Is(e, ErrUnavailable) || errors.Is(e, k) != slices.Contains(x.want, k) {
				t.Errorf("%s: %v", x.name, e)
			}
		}
	}
	s, b := start(t, head(200))
	s.Close()
	if _, _, e := b.Snapshot(context.Background(), "a.md", 10); e != ErrUnavailable {
		t.Errorf("no server: %v", e)
	}
}

func TestReach(t *testing.T) {
	code := 200
	s, b := start(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
	if e := b.Reach(context.Background()); e != nil || len(s.requests) != 1 || s.requests[0] != "GET /dav/spaces/"+space+"/"+folder {
		t.Fatalf("%v %v", e, s.requests)
	}
	for c, want := range map[int]error{401: ErrSignIn, 403: ErrDenied, 404: ErrDenied, 500: ErrUnavailable} {
		if code = c; b.Reach(context.Background()) != want {
			t.Errorf("%d", c)
		}
	}
	var none *Backend
	if none.Reach(context.Background()) != ErrUnavailable {
		t.Error("no backend")
	}
}
