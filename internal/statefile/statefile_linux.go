//go:build linux

// Package statefile holds small private files with locking, atomic replacement
// and bounded reads. It assumes an operator-owned directory on one host. It
// cannot detect a restored older copy.
package statefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

var ErrState = errors.New("private state unavailable")

func private(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == os.Geteuid() && st.Mode().Perm()&0077 == 0
}

// Dir reports whether dir is a real directory owned by and private to this user.
func Dir(dir string) bool {
	st, e := os.Lstat(dir)
	return e == nil && st.IsDir() && private(st)
}

func plain(name string) bool { return name != "" && name != "." && filepath.Base(name) == name }

// Lock takes an exclusive lock and returns its release function.
func Lock(dir, name string) (func(), error) {
	if !Dir(dir) || !plain(name) {
		return nil, ErrState
	}
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, ErrState
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || !private(st) || syscall.Flock(int(f.Fd()), syscall.LOCK_EX) != nil {
		_ = f.Close()
		return nil, ErrState
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func Exists(dir, name string) bool {
	_, e := os.Lstat(filepath.Join(dir, name))
	return !os.IsNotExist(e)
}

// Read returns at most max bytes of a private regular file.
func Read(dir, name string, max int) ([]byte, error) {
	if !Dir(dir) || !plain(name) {
		return nil, ErrState
	}
	// O_NONBLOCK keeps a planted FIFO from blocking before the type check.
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrState
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || !private(st) {
		return nil, ErrState
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil || len(b) > max {
		return nil, ErrState
	}
	return b, nil
}

// Write replaces a file atomically and flushes it and its directory. With
// create set it refuses to replace an existing file.
func Write(dir, name string, data []byte, create bool) error {
	if !Dir(dir) || !plain(name) {
		return ErrState
	}
	f, e := os.CreateTemp(dir, ".state-")
	if e != nil {
		return ErrState
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, we := f.Write(data)
	se := f.Sync()
	if ce := f.Close(); we != nil || se != nil || ce != nil {
		return ErrState
	}
	target := filepath.Join(dir, name)
	if create {
		e = os.Link(tmp, target)
	} else {
		e = os.Rename(tmp, target)
	}
	if e != nil {
		return ErrState
	}
	return flush(dir)
}

// Remove unlinks a file. It does not erase the underlying storage.
func Remove(dir, name string) error {
	if !Dir(dir) || !plain(name) || os.Remove(filepath.Join(dir, name)) != nil {
		return ErrState
	}
	return flush(dir)
}

func flush(dir string) error {
	d, e := os.Open(dir)
	if e != nil {
		return ErrState
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrState
	}
	return nil
}
