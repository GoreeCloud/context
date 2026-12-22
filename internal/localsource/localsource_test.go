//go:build linux

package localsource

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
)

func TestSnapshot(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "files")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "sub"), 0700))
	must(os.WriteFile(filepath.Join(base, "secret.md"), []byte("outside"), 0600))
	must(os.WriteFile(filepath.Join(dir, "sub", "a.md"), []byte("inside"), 0600))
	must(os.WriteFile(filepath.Join(dir, "empty.md"), nil, 0600))
	must(os.Symlink("../secret.md", filepath.Join(dir, "escape.md")))
	must(os.Symlink(base, filepath.Join(dir, "updir")))
	must(syscall.Mkfifo(filepath.Join(dir, "pipe.md"), 0600))
	must(syscall.Mkfifo(filepath.Join(dir, "idle.md"), 0600)) // No writer: opening it could block.
	// Holding data, so only the file type can refuse it.
	pipe, e := os.OpenFile(filepath.Join(dir, "pipe.md"), os.O_RDWR, 0)
	must(e)
	defer pipe.Close()
	_, e = pipe.WriteString("from a pipe")
	must(e)
	b, e := New(dir)
	must(e)
	defer b.Close()
	ctx := context.Background()
	m, body, e := b.Snapshot(ctx, "sub/a.md", 6)
	if e != nil || string(body) != "inside" || m.SHA256 != resolver.Hash("inside") || m.Size != 6 || !source.ValidMetadata(m) {
		t.Fatalf("%+v %q %v", m, body, e)
	}
	must(os.WriteFile(filepath.Join(dir, "sub", "a.md"), []byte("INSIDE"), 0600))
	if n, _, e := b.Snapshot(ctx, "sub/a.md", 6); e != nil || n.ETag == m.ETag || n.FileID != m.FileID {
		t.Fatal("edit did not change the revision")
	}
	for _, p := range []string{"escape.md", "updir/secret.md", "../secret.md", "/etc/hostname", "pipe.md", "idle.md", "sub", "empty.md", "missing.md", "", "./sub/a.md", "sub//a.md", "sub/./a.md"} {
		if m, body, e := b.Snapshot(ctx, p, 100); e == nil || body != nil || m != (source.Metadata{}) {
			t.Errorf("read %q", p)
		}
	}
	for _, n := range []int{5, 0, -1, compiler.MaxContentBytes + 1} {
		if _, _, e := b.Snapshot(ctx, "sub/a.md", n); e == nil {
			t.Errorf("limit %d", n)
		}
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, e := b.Snapshot(done, "sub/a.md", 6); e == nil {
		t.Fatal("cancelled")
	}
	if _, e := New(filepath.Join(base, "none")); e == nil {
		t.Fatal("missing folder")
	}
}
