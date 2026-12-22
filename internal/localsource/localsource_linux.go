//go:build linux

// Package localsource is a read-only source.Backend for one local folder. The
// revision it reports is derived from content, so any edit changes it.
package localsource

import (
	"context"
	"io"
	"os"
	"syscall"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
)

// Backend holds an open folder handle. Paths, including symlinks, cannot
// resolve outside it.
type Backend struct{ root *os.Root }

var _ source.Backend = (*Backend)(nil)

func New(dir string) (*Backend, error) {
	r, e := os.OpenRoot(dir)
	if e != nil {
		return nil, source.ErrUnavailable
	}
	return &Backend{root: r}, nil
}

func (b *Backend) Close() error { return b.root.Close() }

func (b *Backend) Snapshot(ctx context.Context, path string, max int) (source.Metadata, []byte, error) {
	fail := func() (source.Metadata, []byte, error) { return source.Metadata{}, nil, source.ErrUnavailable }
	if b == nil || b.root == nil || ctx == nil || ctx.Err() != nil || !source.ValidPath(path) || max < 1 || max > compiler.MaxContentBytes {
		return fail()
	}
	// O_NONBLOCK keeps a FIFO from blocking before the type check.
	f, e := b.root.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return fail()
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		return fail()
	}
	body, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil || len(body) > max {
		return fail()
	}
	digest := resolver.Hash(string(body))
	m := source.Metadata{ETag: `"sha256-` + digest + `"`, FileID: "local-" + resolver.Hash(path), SHA256: digest, Size: len(body)}
	if !source.ValidMetadata(m) {
		return fail()
	}
	return m, body, nil
}
