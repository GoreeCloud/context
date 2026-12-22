//go:build linux

package statefile

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func dir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}

func TestReadWrite(t *testing.T) {
	d := dir(t)
	if e := Write(d, "a", []byte("one"), true); e != nil {
		t.Fatal(e)
	}
	if Write(d, "a", []byte("two"), true) == nil {
		t.Fatal("create replaced a file")
	}
	if b, e := Read(d, "a", 3); e != nil || string(b) != "one" {
		t.Fatalf("%q %v", b, e)
	}
	if Write(d, "a", []byte("two"), false) != nil || !Exists(d, "a") || Exists(d, "b") {
		t.Fatal("replace")
	}
	if _, e := Read(d, "a", 2); e == nil {
		t.Fatal("bound ignored")
	}
	st, e := os.Stat(filepath.Join(d, "a"))
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("mode")
	}
	left, _ := filepath.Glob(filepath.Join(d, ".state-*"))
	if len(left) != 0 {
		t.Fatal("temporary files left behind")
	}
	if Remove(d, "a") != nil || Exists(d, "a") || Remove(d, "a") == nil {
		t.Fatal("remove")
	}
}

func TestRefusals(t *testing.T) {
	d := dir(t)
	for _, n := range []string{"", ".", "..", "a/b", "../a", "/a"} {
		if Write(d, n, []byte("x"), false) == nil {
			t.Errorf("wrote %q", n)
		}
		if _, e := Read(d, n, 9); e == nil {
			t.Errorf("read %q", n)
		}
		if _, e := Lock(d, n); e == nil {
			t.Errorf("locked %q", n)
		}
		if Remove(d, n) == nil {
			t.Errorf("removed %q", n)
		}
	}
	real := filepath.Join(d, "real")
	if e := os.WriteFile(real, []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(real, filepath.Join(d, "link")); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(d, "open"), []byte("x"), 0644); e != nil {
		t.Fatal(e)
	}
	// Explicit, because the process umask may already have made it private.
	if e := os.Chmod(filepath.Join(d, "open"), 0644); e != nil {
		t.Fatal(e)
	}
	if e := syscall.Mkfifo(filepath.Join(d, "fifo"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(d, "folder"), 0700); e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"link", "open", "fifo", "folder", "missing"} {
		if _, e := Read(d, n, 9); e == nil {
			t.Errorf("read %s", n)
		}
	}
	for _, n := range []string{"link", "open"} {
		if _, e := Lock(d, n); e == nil {
			t.Errorf("locked %s", n)
		}
	}
	if e := os.Chmod(d, 0750); e != nil {
		t.Fatal(e)
	}
	if _, e := Read(d, "real", 9); e == nil || Write(d, "new", nil, false) == nil || Dir(d) {
		t.Fatal("shared directory accepted")
	}
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(dir(t), "alias")
	if e := os.Symlink(d, alias); e != nil {
		t.Fatal(e)
	}
	if Dir(alias) {
		t.Fatal("symlinked directory accepted")
	}
}

func TestLockIsExclusive(t *testing.T) {
	d := dir(t)
	if e := Write(d, "log", nil, true); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, e := Lock(d, "lock")
			if e != nil {
				t.Error(e)
				return
			}
			defer release()
			b, e := Read(d, "log", 99)
			if e != nil || Write(d, "log", append(b, 'x'), false) != nil {
				t.Error("update failed")
			}
		}()
	}
	wg.Wait()
	if b, _ := Read(d, "log", 99); string(b) != strings.Repeat("x", 20) {
		t.Fatalf("lost updates: %d", len(b))
	}
}
