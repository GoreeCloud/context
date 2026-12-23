//go:build linux

package lab

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/keystore"
)

var duties = []duty{rootDuty, issuerDuty, agentDuty}

// only returns a private folder holding nothing but these unlock files.
func (r *rig) only(ds ...duty) string {
	r.t.Helper()
	dir, e := os.MkdirTemp(r.base, "only")
	if e != nil {
		r.t.Fatal(e)
	}
	for _, d := range ds {
		raw, e := os.ReadFile(d.file(r.keys))
		if e == nil {
			e = os.WriteFile(d.file(dir), raw, 0600)
		}
		if e != nil {
			r.t.Fatal(e)
		}
	}
	return dir
}

// Every unlock file is tried against every store.
func TestUnlockFilesOpenOneStoreEach(t *testing.T) {
	r := setup(t)
	_, set, e := r.h.anchorState()
	if e != nil {
		t.Fatal(e)
	}
	keys := map[string]keystore.Role{keystore.ID(set.Roots[0]): keystore.Root}
	for _, x := range set.Keys {
		keys[keystore.ID(x.Public)] = x.Role
	}
	if len(keys) != 5 {
		t.Fatal(len(keys))
	}
	opened := 0
	for _, holder := range duties {
		for _, target := range duties {
			s, e := r.h.store(target, holder.file(r.keys))
			if e != nil {
				t.Fatal(e)
			}
			for id, role := range keys {
				owner, e := dutyOf(role)
				if e != nil {
					t.Fatal(e)
				}
				k, e := s.Signer(role, id)
				if want := holder == target && owner == target; (e == nil) != want || (k != nil) != want {
					t.Errorf("%s.key against the %s store, %s key: %v", holder, target, role, e)
				}
				if e == nil {
					opened++
				}
			}
		}
	}
	if opened != 5 {
		t.Fatalf("%d keys opened", opened)
	}
}

func TestUnlockSecretsStayOutsideTheHome(t *testing.T) {
	r := setup(t)
	r.issue()
	seen := map[string]bool{}
	for _, d := range duties {
		raw, e := os.ReadFile(d.file(r.keys))
		st, e2 := os.Stat(d.file(r.keys))
		if e != nil || e2 != nil || st.Mode().Perm() != 0600 {
			t.Fatal(e, e2)
		}
		secret := bytes.TrimSpace(raw)
		if len(secret) != 64 || seen[string(secret)] {
			t.Fatal("weak or repeated unlock secret")
		}
		seen[string(secret)] = true
		if e = filepath.WalkDir(r.h.dir, func(p string, x fs.DirEntry, e error) error {
			if e != nil || x.IsDir() {
				return e
			}
			b, e := os.ReadFile(p)
			if bytes.Contains(b, secret) {
				t.Errorf("%s holds the %s unlock secret", p, d)
			}
			return e
		}); e != nil {
			t.Fatal(e)
		}
	}
	if st, e := os.Stat(r.keys); e != nil || st.Mode().Perm() != 0700 {
		t.Fatal("the keys folder is not private")
	}
}

func TestEachDutyWorksAlone(t *testing.T) {
	r := setup(t)
	r.issue()
	r.serve(time.Now)
	refused := func(what, missing string, e error) {
		t.Helper()
		if e == nil || !strings.Contains(e.Error(), "the "+missing+" key") {
			t.Errorf("%s: %v", what, e)
		}
	}
	issue := func(dir string) error { _, e := unseen(ctx, r.h, dir, r.policy, time.Now()); return e }
	rotate := func(dir string, k keystore.Role) error { _, e := r.h.Rotate(dir, k, time.Now()); return e }
	retire := func(dir string, k keystore.Role) error { _, e := r.h.Retire(dir, k, time.Now()); return e }
	root, iss, agent := r.only(rootDuty), r.only(issuerDuty), r.only(agentDuty)

	if e := issue(iss); e != nil {
		t.Fatal("the issuer needs more than its own file", e)
	}
	refused("agent issues", "issuer", issue(agent))
	refused("root issues", "issuer", issue(root))
	for _, k := range []keystore.Role{keystore.Agent, keystore.Catalog, keystore.Root} {
		refused("agent rotates", "root", rotate(agent, k))
		refused("issuer rotates", "root", rotate(iss, k))
	}
	refused("agent retires", "root", retire(agent, keystore.Agent))
	refused("root alone rotates the agent", "agent", rotate(root, keystore.Agent))
	refused("root alone rotates the catalog", "issuer", rotate(root, keystore.Catalog))
	if e := rotate(root, keystore.Root); e != nil {
		t.Fatal(e)
	}
	r.issue()
	if e := rotate(r.only(rootDuty, agentDuty), keystore.Agent); e != nil {
		t.Fatal(e)
	}
	// With every other key gone, the agent can still ask, directly and by MCP.
	if e := os.RemoveAll(r.h.storeDir(rootDuty)); e != nil {
		t.Fatal(e)
	}
	if e := os.RemoveAll(r.h.storeDir(issuerDuty)); e != nil {
		t.Fatal(e)
	}
	if e := os.RemoveAll(r.keys); e != nil {
		t.Fatal(e)
	}
	r.agent = agentDuty.file(agent)
	if e := r.ask(); e != nil {
		t.Fatal(e)
	}
	if a := r.tool("local", 100, "{}"); a.Error != nil || a.Result.IsError {
		t.Fatalf("%+v", a)
	}
}

func TestRetireRootExplains(t *testing.T) {
	r := setup(t)
	if _, e := r.h.Retire(r.keys, keystore.Root, time.Now()); e == nil || !strings.Contains(e.Error(), "one step") {
		t.Fatal(e)
	}
	if _, e := r.h.Rotate(r.keys, "admin", time.Now()); e == nil || !strings.Contains(e.Error(), "unknown role") {
		t.Fatal(e)
	}
}
