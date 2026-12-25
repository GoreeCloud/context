//go:build linux

package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

var someDay = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

func write(t *testing.T, path, text string) {
	t.Helper()
	if e := errors.Join(os.MkdirAll(filepath.Dir(path), 0755), os.WriteFile(path, []byte(text), 0600)); e != nil {
		t.Fatal(e)
	}
}

// saved returns a machine with some files and a backup of it.
func saved(t *testing.T) (f *fake, to, key, said string) {
	t.Helper()
	// Nothing may depend on what the caller's umask takes away.
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })
	f = newFake(t)
	f.install()
	write(t, f.at(files+"/trips/2026/lake.md"), "Two tents.\n")
	write(t, f.at(files+"/empty.md"), "")
	write(t, f.at(files+"/.rule.md"+unfinished), "half")
	write(t, f.at(policy), `{"files":[]}`)
	write(t, f.at(base+"/issuer/approved.json"), `{"version":1,"approved_at":1790000000,"policy":{"files":[{"id":"r","path":"rule.md"},{"id":"s","path":"status.md"}]},"files":{"r":{"sha256":"`+sum([]byte("Store family files locally.\n"))+`"},"s":{"sha256":"`+sum([]byte("Backup FAILED.\n"))+`"}}}`)
	to, key = t.TempDir()+"/context.backup", t.TempDir()+"/backup.key"
	said, e := f.Save(to, key, someDay)
	if e != nil {
		t.Fatal(e)
	}
	return f, to, key, said
}

func TestBackupAndRestore(t *testing.T) {
	old, to, key, said := saved(t)
	for _, want := range []string{"Saved and read back", "December 25, 2026 12:00 UTC", "the policy and 4 files", `"trips/2026/lake.md"`, "A new backup key was made", "NOT covered by it", "same drive"} {
		if !strings.Contains(said, want) {
			t.Errorf("not said: %q in\n%s", want, said)
		}
	}
	if strings.Contains(said, "same folder") {
		t.Error("a wrong warning")
	}
	not := said[strings.Index(said, "NOT covered"):]
	if strings.Contains(not, `"rule.md"`) || !strings.Contains(not, `"status.md"`) || !strings.Contains(not, `"trips/2026/lake.md"`) {
		t.Error("the wrong files count as approved:", not)
	}
	for _, p := range []string{to, key} {
		if st, e := os.Stat(p); e != nil || st.Mode().Perm() != 0600 {
			t.Error(p, st, e)
		}
	}
	b, warn, e := ReadBackup(to, key)
	if e != nil || warn != "" {
		t.Fatal(e, warn)
	}

	f := newFake(t)
	what, e := f.PlanRestore(b, someDay.Add(49*time.Hour))
	if e != nil || !strings.Contains(what, "2 days ago") || !strings.Contains(what, "NOTHING is approved") || !strings.Contains(what, "gc-context-root") || !f.empty() {
		t.Fatal(what, e)
	}
	if e = f.Restore(context.Background(), b, someDay); e != nil {
		t.Fatal(e)
	}
	for p, want := range map[string]string{policy: `{"files":[]}`, files + "/trips/2026/lake.md": "Two tents.\n", files + "/empty.md": "", files + "/status.md": "Backup finished.\n"} {
		raw, e := os.ReadFile(f.at(p))
		st, _ := os.Stat(f.at(p))
		if e != nil || string(raw) != want || st.Mode().Perm() != 0640 {
			t.Error(p, string(raw), e)
		}
	}
	for _, d := range []string{files, files + "/trips", files + "/trips/2026"} {
		if st, e := os.Stat(f.at(d)); e != nil || st.Mode()&(os.ModePerm|os.ModeSetgid) != 0750|os.ModeSetgid {
			t.Error(d, st, e)
		}
	}
	// Nothing that gives power comes back.
	if f.exists(base + "/issuer/approved.json") {
		t.Error("an approval came back")
	}
	for _, p := range []string{"root-keys/root.key", "agent-keys/agent.key", "issuer-keys/issuer.key"} {
		was, a := os.ReadFile(old.at(base + "/" + p))
		is, b := os.ReadFile(f.at(base + "/" + p))
		if a != nil || b != nil || bytes.Equal(was, is) {
			t.Error("the key is missing or came back:", p)
		}
	}
	// They are a person's files now, so removing keeps them.
	kept, e := f.Remove(context.Background(), false)
	if e != nil || !slices.Contains(kept, files+"/rule.md") || !slices.Contains(kept, policy) || len(kept) != 5 {
		t.Fatal(kept, e)
	}
}

// Whatever is in the folders of Context, only files and the policy are saved.
func TestNoSecretIsSaved(t *testing.T) {
	f, to, key, _ := saved(t)
	b, _, e := ReadBackup(to, key)
	if e != nil {
		t.Fatal(e)
	}
	text, _ := json.Marshal(b)
	n := 0
	_ = filepath.WalkDir(f.at(base), func(p string, d fs.DirEntry, _ error) error {
		if d.IsDir() || !strings.HasSuffix(p, ".key") {
			return nil
		}
		n++
		raw, _ := os.ReadFile(p)
		all := append(slices.Clone(text), b.Policy...)
		for _, x := range b.Files {
			all = append(all, x.Data...)
		}
		if len(raw) < 16 || bytes.Contains(all, bytes.TrimSpace(raw)) {
			t.Error("saved a key:", p)
		}
		return nil
	})
	if n < 6 {
		t.Fatal("too few keys to look for:", n)
	}
	got := []string{}
	for _, x := range b.Files {
		got = append(got, x.Path)
	}
	if !slices.Equal(got, []string{"empty.md", "rule.md", "status.md", "trips/2026/lake.md"}) {
		t.Fatal(got)
	}
	// Without the key, the file shows nothing.
	raw, _ := os.ReadFile(to)
	secret, _ := os.ReadFile(key)
	for _, x := range []string{"tents", "lake", "rule", strings.TrimSpace(string(secret))} {
		if bytes.Contains(raw, []byte(x)) {
			t.Error("readable without the key:", x)
		}
	}
	// The same content never looks the same twice.
	if _, e = f.Save(to+"2", key, someDay); e != nil {
		t.Fatal(e)
	}
	if again, _ := os.ReadFile(to + "2"); bytes.Equal(raw, again) {
		t.Error("two equal backups")
	}
}

func TestDamagedBackups(t *testing.T) {
	_, to, key, _ := saved(t)
	raw, e := os.ReadFile(to)
	if e != nil {
		t.Fatal(e)
	}
	k, _, e := backupKey(key)
	if e != nil {
		t.Fatal(e)
	}
	for i := range raw {
		x := slices.Clone(raw)
		x[i] ^= 1
		if b, e := unseal(x, k); e == nil || b != nil {
			t.Fatalf("a changed byte at %d was not noticed", i)
		}
	}
	for n := range raw {
		if b, e := unseal(raw[:n], k); e == nil || b != nil {
			t.Fatalf("cut off after %d bytes and not noticed", n)
		}
	}
	if _, e := unseal(append(slices.Clone(raw), 0), k); !errors.Is(e, errDamaged) {
		t.Error(e)
	}
	if _, e := unseal([]byte("GoreeCloud Context backup 2\n and more than enough of whatever comes next"), k); e == nil || !strings.Contains(e.Error(), "this version of Context") {
		t.Error(e)
	}
	other := bytes.Repeat([]byte{7}, backupKeyBytes)
	if _, e := unseal(raw, other); e == nil || !strings.Contains(e.Error(), "does not belong") {
		t.Error(e)
	}
	// Naming the other key does not help.
	x := slices.Clone(raw)
	copy(x[len(backupMark):], keyName(other))
	if _, e := unseal(x, other); !errors.Is(e, errDamaged) {
		t.Error(e)
	}
	// Well sealed, but not something that Save writes.
	for name, b := range map[string]*Backup{
		"above":   {Version: 1, Files: []savedFile{{Path: "../x"}}},
		"root":    {Version: 1, Files: []savedFile{{Path: "/etc/passwd"}}},
		"dot":     {Version: 1, Files: []savedFile{{Path: "."}}},
		"empty":   {Version: 1, Files: []savedFile{{Path: ""}}},
		"middle":  {Version: 1, Files: []savedFile{{Path: "a/../../x"}}},
		"zero":    {Version: 1, Files: []savedFile{{Path: "a\x00b"}}},
		"draft":   {Version: 1, Files: []savedFile{{Path: ".a" + unfinished}}},
		"twice":   {Version: 1, Files: []savedFile{{Path: "a"}, {Path: "a"}}},
		"version": {Version: 2},
	} {
		raw, e := seal(b, k)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := unseal(raw, k); e == nil {
			t.Error("accepted:", name)
		}
	}
}

func FuzzUnseal(f *testing.F) {
	key := bytes.Repeat([]byte{7}, backupKeyBytes)
	good, _ := seal(&Backup{Version: 1, Policy: []byte("{}")}, key)
	f.Add(good)
	f.Add([]byte(backupMark))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if b, e := unseal(raw, key); e == nil && (bytes.HasPrefix(raw, []byte(backupMark)) == false || b.Version != 1) {
			t.Fatal("accepted")
		}
	})
}

func TestKeyFiles(t *testing.T) {
	f, to, key, _ := saved(t)
	was, _ := os.ReadFile(key)
	said, e := f.Save(to+"2", key, someDay)
	if is, _ := os.ReadFile(key); e != nil || strings.Contains(said, "new backup key") || !bytes.Equal(was, is) {
		t.Fatal(said, e)
	}
	if e := os.Chmod(key, 0644); e != nil {
		t.Fatal(e)
	}
	if _, warn, e := ReadBackup(to, key); e != nil || !strings.Contains(warn, "can read the backup key") {
		t.Error(warn, e)
	}
	if said, e = f.Save(to+"3", key, someDay); e != nil || !strings.Contains(said, "can read the backup key") {
		t.Error(said, e)
	}
	dir := filepath.Dir(to)
	for name, text := range map[string]string{"short": strings.Repeat("a", 62), "long": strings.Repeat("a", 66), "words": strings.Repeat("x", 64), "none": ""} {
		write(t, dir+"/"+name, text)
		if _, e := f.Save(to+"4", dir+"/"+name, someDay); e == nil || !strings.Contains(e.Error(), "is not a backup key") {
			t.Error(name, e)
		}
		if raw, _ := os.ReadFile(dir + "/" + name); string(raw) != text {
			t.Error("replaced", name)
		}
	}
	// Neither may be something that only looks like a file.
	if e := syscall.Mkfifo(dir+"/pipe", 0600); e != nil {
		t.Fatal(e)
	}
	for _, p := range [][2]string{{to, dir + "/pipe"}, {dir + "/pipe", key}, {to, dir}, {dir, key}} {
		if _, _, e := ReadBackup(p[0], p[1]); !errors.Is(e, errOdd) {
			t.Error(p, e)
		}
	}
	if said, e = f.Save(dir+"/x", dir+"/x.key", someDay); e != nil || !strings.Contains(said, "in the same folder") {
		t.Error(said, e)
	}
	// Each new key is random.
	one, _, a := backupKey(key)
	two, _, b := backupKey(dir + "/x.key")
	if zero := make([]byte, backupKeyBytes); a != nil || b != nil || bytes.Equal(one, two) || bytes.Equal(one, zero) || bytes.Equal(two, zero) {
		t.Error("a key that can be guessed", a, b)
	}
	// A key that was just made does not stay behind alone.
	if _, e = f.Save(dir+"/y", dir+"/y", someDay); e == nil {
		t.Error("one file for both")
	}
	if _, e := os.Lstat(dir + "/y"); !errors.Is(e, fs.ErrNotExist) {
		t.Error("left behind", e)
	}
}

func TestSaveIsCareful(t *testing.T) {
	f, to, key, _ := saved(t)
	raw, _ := os.ReadFile(to)
	refuse := func(name, words, to, key string) {
		t.Helper()
		if _, e := f.Save(to, key, someDay); e == nil || !strings.Contains(e.Error(), words) {
			t.Errorf("%s: %v", name, e)
		}
	}
	refuse("there already", "something is there already", to, key)
	if is, _ := os.ReadFile(to); !bytes.Equal(raw, is) {
		t.Error("an earlier backup was changed")
	}
	refuse("no key", "both needed", to+"9", "")
	refuse("no file", "both needed", "", key)
	refuse("no folder", "cannot be used", to+"/none/x", key)
	refuse("inside", "outside the folders", f.at(base)+"/x", key)
	refuse("inside below", "outside the folders", f.at(files)+"/x", key)
	refuse("key inside", "outside the folders", to+"9", f.at(conf)+"/x")
	link := t.TempDir() + "/link"
	if e := os.Symlink(f.at(files), link); e != nil {
		t.Fatal(e)
	}
	refuse("inside by a link", "outside the folders", link+"/x", key)
	// A dangling link is something too.
	if e := os.Symlink("/nowhere/x", filepath.Dir(to)+"/dangling"); e != nil {
		t.Fatal(e)
	}
	refuse("dangling", "something is there already", filepath.Dir(to)+"/dangling", key)

	for name, x := range map[string]struct {
		words string
		plant func(p string) error
	}{
		"link out": {"not an ordinary file", func(p string) error { return os.Symlink("/etc/hostname", p) }},
		"link":     {"not an ordinary file", func(p string) error { return os.Symlink("rule.md", p) }},
		"folder":   {"not an ordinary file", func(p string) error { return os.Symlink("trips", p) }},
		"pipe":     {"not an ordinary file", func(p string) error { return syscall.Mkfifo(p, 0600) }},
		"odd name": {"a name that cannot be saved", func(string) error { return os.WriteFile(f.at(files+"/\xff"), nil, 0600) }},
	} {
		p := f.at(files + "/odd.md")
		if e := x.plant(p); e != nil {
			t.Fatal(e)
		}
		refuse(name, x.words, to+"9", key)
		_ = os.Remove(p)
		_ = os.Remove(f.at(files + "/\xff"))
	}
	// A policy that is a link is not followed either.
	if e := errors.Join(os.Rename(f.at(policy), f.at(conf+"/real")), os.Symlink("real", f.at(policy))); e != nil {
		t.Fatal(e)
	}
	refuse("policy link", "the policy cannot be saved", to+"9", key)
	if e := os.Rename(f.at(conf+"/real"), f.at(policy)); e != nil {
		t.Fatal(e)
	}
	f.looked = func() { write(t, f.at(files+"/status.md"), "changed meanwhile") }
	refuse("changed", "Try again", to+"9", key)
	f.looked = nil
	// Another of these commands is at work.
	free, e := f.lock()
	if e != nil {
		t.Fatal(e)
	}
	refuse("at the same time", "is running", to+"9", key)
	free()
	if e := os.Remove(f.at(policy)); e != nil {
		t.Fatal(e)
	}
	refuse("no policy", "the policy cannot be saved", to+"9", key)
	if _, e := os.Lstat(to + "9"); !errors.Is(e, fs.ErrNotExist) {
		t.Error("a refused backup left a file")
	}
	empty := newFake(t)
	if _, e := empty.Save(to+"9", key, someDay); e == nil || !strings.Contains(e.Error(), "not set up here") {
		t.Error(e)
	}
	// The folders are there, but the record that they are ours is not.
	f, to, key, _ = saved(t)
	if e := os.Remove(f.at(record)); e != nil {
		t.Fatal(e)
	}
	refuse("no record", "not set up here", to+"9", key)
}

func TestTooMuch(t *testing.T) {
	f := newFake(t)
	f.install()
	big, e := os.Create(f.at(files + "/big"))
	if e == nil {
		e = errors.Join(big.Truncate(maxSaved+1), big.Close())
	}
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if _, e := f.Save(dir+"/b", dir+"/k", someDay); e == nil || !strings.Contains(e.Error(), "too large") {
		t.Fatal(e)
	}
	if e := os.Truncate(f.at(files+"/big"), maxSaved-10); e != nil {
		t.Fatal(e)
	}
	if _, e := f.Save(dir+"/b", dir+"/k", someDay); e == nil || !strings.Contains(e.Error(), "too much to save") {
		t.Fatal(e)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Error("left behind", left)
	}
}

func TestRestoreReplacesNothing(t *testing.T) {
	f, to, key, _ := saved(t)
	b, _, e := ReadBackup(to, key)
	if e != nil {
		t.Fatal(e)
	}
	before, n := f.list(), len(f.commands)
	_, a := f.PlanRestore(b, someDay)
	c := f.Restore(context.Background(), b, someDay)
	if a == nil || c == nil || !strings.Contains(c.Error(), "restoring never replaces it") || !slices.Equal(before, f.list()) || n != len(f.commands) {
		t.Fatal(a, c)
	}
	f = newFake(t)
	write(t, f.at(files+"/kept.md"), "mine")
	before = f.list()
	if e := f.Restore(context.Background(), b, someDay); e == nil || !strings.Contains(e.Error(), "nothing was changed") || !slices.Equal(before, f.list()) {
		t.Fatal(e)
	}
}

// Whatever fails while restoring, nothing may stay behind.
func TestEveryFailedRestoreIsUndone(t *testing.T) {
	_, to, key, _ := saved(t)
	b, _, e := ReadBackup(to, key)
	if e != nil {
		t.Fatal(e)
	}
	good := newFake(t)
	if e := good.Restore(context.Background(), b, someDay); e != nil || good.calls < 30 {
		t.Fatal(e, good.calls)
	}
	for i := 1; i <= good.calls; i++ {
		f := newFake(t)
		f.failAt = i
		e := f.Restore(context.Background(), b, someDay)
		if !errors.Is(e, errFake) || !strings.Contains(e.Error(), "Everything was undone") || !f.empty() {
			t.Errorf("step %d: %v\n%v %v", i, e, f.users, f.list())
		}
	}
	// A drive that gives back something else.
	f := newFake(t)
	f.ping = func() error { return os.WriteFile(f.at(files+"/status.md"), []byte("other"), 0600) }
	if e := f.Restore(context.Background(), b, someDay); e == nil || !strings.Contains(e.Error(), "did not arrive whole") || len(f.users) != 0 {
		t.Error(e)
	}
	f = newFake(t)
	f.ping = func() error { return os.WriteFile(f.at(policy), []byte("other"), 0600) }
	if e := f.Restore(context.Background(), b, someDay); e == nil || !strings.Contains(e.Error(), "did not arrive whole") {
		t.Error(e)
	}
	f = newFake(t)
	f.ping = func() error { return os.Rename(f.at(files+"/status.md"), f.at(files+"/statuz.md")) }
	if e := f.Restore(context.Background(), b, someDay); e == nil || !strings.Contains(e.Error(), "did not arrive whole") {
		t.Error(e)
	}
	// Afterwards, a file from the backup is a person's file again.
	if good.brought != nil {
		t.Error("still counted as made here")
	}
}

func TestBackupAbout(t *testing.T) {
	b := &Backup{Version: 1, Saved: someDay.Unix()}
	for days, want := range map[int]string{0: "UTC\n", 1: ", 1 day ago", 400: ", 400 days ago", -1: "in the future"} {
		if s := b.About(someDay.Add(time.Duration(days) * 24 * time.Hour)); !strings.Contains(s, want) || !strings.Contains(s, "Nothing was approved") || days == 0 && strings.Contains(s, "ago") {
			t.Errorf("%d: %s", days, s)
		}
	}
	b.Approved = 1
	b.Files = []savedFile{{Path: "a\x1b[2J", Approved: true}}
	if s := b.About(someDay); !strings.Contains(s, "exactly as approved") || strings.Contains(s, "\x1b") {
		t.Error(s)
	}
	for range 100 {
		b.Files = append(b.Files, savedFile{Path: "x"})
	}
	if s := b.About(someDay); strings.Count(s, "\n") > 95 || !strings.Contains(s, "61 more") || !strings.Contains(s, "60 more") {
		t.Error(s)
	}
	k := bytes.Repeat([]byte{7}, backupKeyBytes)
	raw, e := seal(b, k)
	if e != nil {
		t.Fatal(e)
	}
	b.Files = b.Files[:1]
	if raw, e = seal(b, k); e != nil {
		t.Fatal(e)
	}
	if back, e := unseal(raw, k); e != nil || !reflect.DeepEqual(back.Files[0].Path, "a\x1b[2J") {
		t.Error(back, e)
	}
}
