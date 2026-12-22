package opencloud

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/resolver"
)

// liveConfig is a private file outside the repository. Point
// GC_CONTEXT_LIVE_CONFIG at it to run TestLive. It must describe synthetic
// files only, and a dedicated account that was given just SharedID to read.
type liveConfig struct {
	Origin     string            `json:"origin"`
	SpaceID    string            `json:"space_id"`
	SharedID   string            `json:"shared_id"`
	Shared     string            `json:"shared"`
	UnsharedID string            `json:"unshared_id"`
	Unshared   string            `json:"unshared"`
	Private    string            `json:"private"`
	Files      map[string]string `json:"files"`  // Name to SHA-256.
	Denied     []string          `json:"denied"` // Paths in the space, checked by status only.
	Credential string            `json:"credential"`
}

type liveCredential struct {
	Username string `json:"username"`
	Token    string `json:"token"`
}

func loadPrivate(t *testing.T, path string, out any) {
	t.Helper()
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		t.Fatal("live configuration must be a private regular file")
	}
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, out) != nil {
		t.Fatal("live configuration is not readable")
	}
}

// TestLive proves two separate things: the backend can read the shared folder,
// and the server itself refuses the same credential everywhere else. It logs
// status codes only, never names, addresses, content or credentials.
func TestLive(t *testing.T) {
	path := os.Getenv("GC_CONTEXT_LIVE_CONFIG")
	if path == "" {
		t.Skip("GC_CONTEXT_LIVE_CONFIG is not set")
	}
	var c liveConfig
	var k liveCredential
	loadPrivate(t, path, &c)
	loadPrivate(t, c.Credential, &k)
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	status := func(method, dav, body string, auth bool) int {
		t.Helper()
		r, e := http.NewRequest(method, c.Origin, strings.NewReader(body))
		if e != nil {
			t.Fatal("request")
		}
		r.URL.Path = "/dav/spaces/" + dav
		if auth {
			r.SetBasicAuth(k.Username, k.Token)
		}
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal("transport failed")
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode
	}
	refused := func(name string, code int) {
		t.Helper()
		t.Logf("%s: HTTP %d", name, code)
		if code != 401 && code != 403 && code != 404 && code != 405 {
			t.Errorf("%s was not refused by the server", name)
		}
	}

	reads := 0
	for name, cfg := range map[string]Config{"by path": {Folder: c.Shared}, "by folder id": {FolderID: c.SharedID}} {
		cfg.Origin, cfg.SpaceID, cfg.Username, cfg.Token = c.Origin, c.SpaceID, k.Username, k.Token
		b, e := New(cfg)
		if e != nil {
			t.Fatal("backend configuration refused")
		}
		ok := true
		for file, digest := range c.Files {
			m, body, e := b.Snapshot(context.Background(), file, 4096)
			if e != nil {
				ok = false
				continue
			}
			if m.SHA256 != digest || resolver.Hash(string(body)) != digest {
				t.Errorf("%s: content differs", name)
			}
		}
		t.Logf("read %s: %v", name, ok)
		if ok {
			reads++
		}
	}
	if reads == 0 {
		t.Error("shared folder is not readable, so the refusals below prove nothing")
	}
	for file := range c.Files {
		refused("no credential", status("GET", c.SharedID+"/"+file, "", false))
		refused("overwrite shared file", status("PUT", c.SharedID+"/"+file, "SYNTHETIC OVERWRITE", true))
		break
	}
	refused("create in shared folder", status("PUT", c.SharedID+"/created-by-reader.md", "SYNTHETIC", true))
	refused("create folder", status("MKCOL", c.SharedID+"/created-by-reader", "", true))
	refused("sibling by path", status("GET", c.SpaceID+"/"+c.Unshared+"/"+c.Private, "", true))
	refused("sibling by folder id", status("GET", c.UnsharedID+"/"+c.Private, "", true))
	for _, p := range c.Denied {
		refused("other file", status("GET", c.SpaceID+"/"+p, "", true))
	}
	// Still intact after the refused writes.
	for name, cfg := range map[string]Config{"by path": {Folder: c.Shared}, "by folder id": {FolderID: c.SharedID}} {
		cfg.Origin, cfg.SpaceID, cfg.Username, cfg.Token = c.Origin, c.SpaceID, k.Username, k.Token
		b, _ := New(cfg)
		for file, digest := range c.Files {
			if m, _, e := b.Snapshot(context.Background(), file, 4096); e == nil && m.SHA256 != digest {
				t.Errorf("%s: shared file changed", name)
			}
		}
	}
}
