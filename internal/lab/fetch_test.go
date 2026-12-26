//go:build linux

package lab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/opencloud"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
)

// remote is a made-up Drive.
type remote struct {
	files map[string]string
	bad   map[string]error // By path. "" stands for the folder itself.
	asked []string
}

func (r *remote) Snapshot(ctx context.Context, p string, max int) (source.Metadata, []byte, error) {
	r.asked = append(r.asked, p)
	if e := r.bad[p]; e != nil {
		return source.Metadata{}, nil, e
	}
	text, ok := r.files[p]
	if !ok {
		return source.Metadata{}, nil, opencloud.ErrDenied
	}
	return source.Metadata{ETag: `"` + resolver.Hash(text)[:8] + `"`, FileID: "id-" + p, SHA256: resolver.Hash(text), Size: len(text)}, []byte(text), nil
}
func (r *remote) Reach(ctx context.Context) error { r.asked = append(r.asked, ""); return r.bad[""] }

func from(paths ...string) Policy {
	var p Policy
	for i, x := range paths {
		p.Files = append(p.Files, File{ID: fmt.Sprint("f", i), Path: x, Kind: "knowledge"})
	}
	return p
}

func tree(t *testing.T, dir string) string {
	t.Helper()
	var out []string
	if e := filepath.WalkDir(dir, func(p string, d fs.DirEntry, e error) error {
		if x, _ := filepath.Rel(dir, p); e == nil && x != "." && x != checkedName {
			if d.IsDir() {
				x += "/"
			} else {
				raw, _ := os.ReadFile(p)
				x += "=" + string(raw)
			}
			out = append(out, x)
		}
		return e
	}); e != nil {
		t.Fatal(e)
	}
	return strings.Join(out, " ")
}

func TestFetch(t *testing.T) {
	files := t.TempDir()
	to := filepath.Join(files, Drive)
	if e := os.Mkdir(to, 0700); e != nil {
		t.Fatal(e)
	}
	now := time.Unix(5000, 0)
	r := &remote{files: map[string]string{"a.md": "A", "sub/deep/b (1).md": "B", "other.md": "not listed"}, bad: map[string]error{}}
	p := from("local.md", "drive/a.md", "drive/sub/deep/b (1).md", "drive/a.md")
	round := func(state, file string, at int64, want string) Checked {
		t.Helper()
		r.asked = nil
		c, e := Fetch(context.Background(), r, p, to, func() time.Time { return now })
		if e != nil || c.State != state || c.File != file || c.At != at || c.Tried != now.Unix() {
			t.Fatalf("%+v %v", c, e)
		}
		if got := tree(t, to); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		if back, e := ReadChecked(files); e != nil || fmt.Sprint(back) != fmt.Sprint(c) {
			t.Fatalf("written down as %+v, %v", back, e)
		}
		return c
	}
	const both = "a.md=A sub/ sub/deep/ sub/deep/b (1).md=B"
	c := round(FetchOK, "", 5000, both)
	if len(c.Files) != 2 || c.Files["a.md"] != (Origin{SHA256: resolver.Hash("A"), ETag: `"` + resolver.Hash("A")[:8] + `"`, FileID: "id-a.md"}) || !slices.Equal(r.asked, []string{"a.md", "sub/deep/b (1).md"}) {
		t.Fatalf("%+v %q", c, r.asked)
	}
	st, e := os.Stat(filepath.Join(to, "a.md"))
	if e != nil {
		t.Fatal(e)
	}
	// Unchanged files are not written again.
	now = now.Add(time.Minute)
	round(FetchOK, "", 5060, both)
	if again, e := os.Stat(filepath.Join(to, "a.md")); e != nil || !os.SameFile(st, again) {
		t.Fatal("an unchanged copy was replaced")
	}
	// Changed in Drive.
	r.files["a.md"] = "AAAA"
	now = now.Add(time.Minute)
	round(FetchOK, "", 5120, "a.md=AAAA sub/ sub/deep/ sub/deep/b (1).md=B")
	r.files["a.md"] = "A"
	now = now.Add(time.Minute)
	round(FetchOK, "", 5180, both)
	// No answer: the copies stay, the time does not move, and nobody waits for the rest.
	r.bad["a.md"] = opencloud.ErrUnavailable
	now = now.Add(time.Minute)
	if round(FetchAway, "a.md", 5180, both); len(r.asked) != 1 {
		t.Fatalf("%q", r.asked)
	}
	// Taken away or too long: that copy goes at once, the others stay.
	for _, x := range []struct {
		e     error
		state string
	}{{opencloud.ErrDenied, FetchDenied}, {opencloud.ErrUnusable, FetchUnusable}} {
		r.bad["a.md"] = x.e
		now = now.Add(time.Minute)
		round(x.state, "a.md", 5180, "sub/ sub/deep/ sub/deep/b (1).md=B")
	}
	delete(r.bad, "a.md")
	r.files["a.md"] = "\xff\xfe"
	now = now.Add(time.Minute)
	round(FetchUnusable, "a.md", 5180, "sub/ sub/deep/ sub/deep/b (1).md=B")
	r.files["a.md"] = "A"
	now = now.Add(time.Minute)
	last := now.Unix()
	round(FetchOK, "", last, both)
	// The first trouble is named, but a refused sign-in counts most.
	r.bad["a.md"], r.bad["sub/deep/b (1).md"] = opencloud.ErrDenied, opencloud.ErrUnusable
	round(FetchDenied, "a.md", last, "sub/ sub/deep/")
	delete(r.bad, "a.md")
	r.bad["sub/deep/b (1).md"] = opencloud.ErrSignIn
	now = now.Add(time.Minute)
	if c = round(FetchSignIn, "sub/deep/b (1).md", last, ""); len(c.Files) != 0 {
		t.Fatalf("%+v", c)
	}
	// No longer in the policy, and things that someone else put there.
	delete(r.bad, "sub/deep/b (1).md")
	now = now.Add(time.Minute)
	round(FetchOK, "", now.Unix(), both)
	if e := errors.Join(os.WriteFile(filepath.Join(to, "extra.md"), []byte("x"), 0600), os.Symlink("/etc/passwd", filepath.Join(to, "link")), os.Mkdir(filepath.Join(to, "empty"), 0700), os.WriteFile(filepath.Join(to, comingName), []byte("half"), 0600)); e != nil {
		t.Fatal(e)
	}
	p = from("drive/a.md")
	round(FetchOK, "", now.Unix(), "a.md=A")
	// A link in place of a copy is not followed and not kept.
	outside := filepath.Join(files, "mine.md")
	if e := errors.Join(os.WriteFile(outside, []byte("mine"), 0600), os.Remove(filepath.Join(to, "a.md")), os.Symlink(outside, filepath.Join(to, "a.md"))); e != nil {
		t.Fatal(e)
	}
	round(FetchOK, "", now.Unix(), "a.md=A")
	r.bad["a.md"] = opencloud.ErrUnavailable
	if e := errors.Join(os.Remove(filepath.Join(to, "a.md")), os.Symlink(outside, filepath.Join(to, "a.md"))); e != nil {
		t.Fatal(e)
	}
	round(FetchAway, "a.md", now.Unix(), "")
	delete(r.bad, "a.md")
	round(FetchOK, "", now.Unix(), "a.md=A")
	// The folder is the trouble, and not the file.
	r.bad["a.md"], r.bad[""] = opencloud.ErrDenied, opencloud.ErrDenied
	round(FetchDenied, "", now.Unix(), "")
	delete(r.bad, "")
	round(FetchDenied, "a.md", now.Unix(), "")
	delete(r.bad, "a.md")
	round(FetchOK, "", now.Unix(), "a.md=A")
	if raw, _ := os.ReadFile(outside); string(raw) != "mine" {
		t.Fatal("wrote through a link")
	}
	// Without any file, it still finds out whether the folder can be opened.
	p = from("local.md")
	round(FetchOK, "", now.Unix(), "")
	at := now.Unix()
	for e, state := range map[error]string{opencloud.ErrDenied: FetchDenied, opencloud.ErrSignIn: FetchSignIn, opencloud.ErrUnavailable: FetchAway} {
		r.bad[""] = e
		now = now.Add(time.Minute)
		if round(state, "", at, ""); !slices.Equal(r.asked, []string{""}) {
			t.Fatalf("%q", r.asked)
		}
	}
	// A time in the future is worth nothing.
	now = time.Unix(4000, 0)
	r.bad[""] = opencloud.ErrUnavailable
	round(FetchAway, "", 0, "")
}

func TestFetchPathsThatCross(t *testing.T) {
	to := filepath.Join(t.TempDir(), Drive)
	if e := os.Mkdir(to, 0700); e != nil {
		t.Fatal(e)
	}
	r := &remote{files: map[string]string{"a/b.md": "B"}, bad: map[string]error{"a": opencloud.ErrUnusable}}
	for range 2 {
		if c, e := Fetch(context.Background(), r, from("drive/a", "drive/a/b.md"), to, time.Now); e != nil || c.State != FetchUnusable || c.File != "a" || tree(t, to) != "a/ a/b.md=B" {
			t.Fatalf("%+v %v %q", c, e, tree(t, to))
		}
	}
	again := *r
	r = &remote{files: map[string]string{"a": "A"}, bad: map[string]error{}}
	for range 2 {
		if c, e := Fetch(context.Background(), r, from("drive/a", "drive/a/b.md"), to, time.Now); e != nil || c.State != FetchDenied || c.File != "a/b.md" || tree(t, to) != "a=A" {
			t.Fatalf("%+v %v %q", c, e, tree(t, to))
		}
	}
	if c, e := Fetch(context.Background(), &again, from("drive/a/b.md", "drive/a"), to, time.Now); e != nil || c.File != "a" || tree(t, to) != "a/ a/b.md=B" {
		t.Fatalf("%+v %v %q", c, e, tree(t, to))
	}
}

func TestFetchRefusals(t *testing.T) {
	to := filepath.Join(t.TempDir(), Drive)
	if e := os.Mkdir(to, 0700); e != nil {
		t.Fatal(e)
	}
	var many []string
	for i := range maxFetched + 1 {
		many = append(many, fmt.Sprintf("drive/%d.md", i))
	}
	for _, p := range [][]string{{"drive/../x"}, {"drive/"}, {"drive//x"}, {"drive/.checked.json"}, {"drive/.coming"}, many} {
		r := &remote{}
		if _, e := Fetch(context.Background(), r, from(p...), to, time.Now); e == nil || len(r.asked) != 0 {
			t.Errorf("%q was accepted", p[0])
		}
	}
	if _, e := Fetch(context.Background(), &remote{files: map[string]string{}}, from(many[1:]...), to, time.Now); e != nil {
		t.Error(e)
	}
	if e := os.Chmod(to, 0500); e != nil {
		t.Fatal(e)
	}
	defer os.Chmod(to, 0700)
	if os.Geteuid() != 0 {
		if _, e := Fetch(context.Background(), &remote{files: map[string]string{"a": "A"}}, from("drive/a"), to, time.Now); e == nil {
			t.Error("nothing could be written, and nobody heard of it")
		}
	}
}

func TestReadChecked(t *testing.T) {
	files := t.TempDir()
	to := filepath.Join(files, Drive)
	name := filepath.Join(to, checkedName)
	if e := os.Mkdir(to, 0700); e != nil {
		t.Fatal(e)
	}
	good := `{"version":1,"checked_at":5,"tried_at":6,"state":"ok","files":{}}`
	for text, ok := range map[string]bool{good: true, "": false, "{}": false, strings.Replace(good, `"version":1`, `"version":2`, 1): false, good + "x": false, strings.Replace(good, `"files"`, `"more":1,"files"`, 1): false, good + strings.Repeat(" ", maxChecked): false} {
		if e := os.WriteFile(name, []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
		if c, e := ReadChecked(files); (e == nil) != ok || ok && c.At != 5 || !ok && c.State != "" {
			t.Errorf("%.40q: %+v %v", text, c, e)
		}
	}
	_ = os.Remove(name)
	if e := syscall.Mkfifo(name, 0600); e != nil {
		t.Fatal(e)
	}
	// With content in it, so that only its kind can refuse it.
	pipe, e := os.OpenFile(name, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer pipe.Close()
	if _, e = pipe.WriteString(good); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadChecked(files); e == nil {
		t.Error("a pipe was read")
	}
	_ = os.Remove(name)
	if e := errors.Join(os.WriteFile(filepath.Join(files, "x"), []byte(good), 0600), os.Symlink("../x", name)); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadChecked(files); e == nil {
		t.Error("a link was followed")
	}
}

func TestLoadRemote(t *testing.T) {
	dir := t.TempDir()
	conf, secret := filepath.Join(dir, "c"), filepath.Join(dir, "s")
	good := Remote{Version: 1, Drive: "https://drive.example.test", SignIn: "https://id.example.test/token", Client: "context-reader", Space: "a$b", Folder: "a$b!c"}
	put := func(r any, s string) error {
		raw, _ := json.Marshal(r)
		if e := errors.Join(os.WriteFile(conf, raw, 0600), os.WriteFile(secret, []byte(s), 0600)); e != nil {
			t.Fatal(e)
		}
		_, e := LoadRemote(conf, secret)
		if e != nil && strings.Contains(e.Error(), "0123456789") {
			t.Error("the secret is in the message")
		}
		return e
	}
	s := strings.Repeat("0123456789", 4)
	if e := errors.Join(put(good, s), put(good, s+"\n")); e != nil {
		t.Fatal(e)
	}
	whole := good
	whole.Folder = ""
	if e := put(whole, s); e != nil {
		t.Fatal(e)
	}
	for name, edit := range map[string]func(*Remote){
		"version": func(r *Remote) { r.Version = 2 }, "http": func(r *Remote) { r.Drive = "http://drive.example.test" }, "sign-in": func(r *Remote) { r.SignIn = "" },
		"client": func(r *Remote) { r.Client = "" }, "space": func(r *Remote) { r.Space = "" }, "folder elsewhere": func(r *Remote) { r.Folder = "x$y!c" }, "authority": func(r *Remote) { r.CA = "nonsense" },
	} {
		r := good
		if edit(&r); put(r, s) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if put(good, "short") == nil || put(good, s+"\n\n") == nil || put(good, strings.Repeat("a", 5000)) == nil || put(map[string]any{"version": 1, "secret": s}, s) == nil {
		t.Error("accepted")
	}
	_ = os.Remove(secret)
	if _, e := LoadRemote(conf, secret); e == nil {
		t.Error("no secret")
	}
}

// drives gives a rig one local file and one from Drive.
func (r *rig) drives() {
	r.t.Helper()
	if e := os.Mkdir(filepath.Join(r.files, Drive), 0700); e != nil {
		r.t.Fatal(e)
	}
	r.policy.Files = append(r.policy.Files, File{ID: "trip", Path: "drive/trip.md", Kind: "knowledge"})
	r.policy.Grants[0].Files = append(r.policy.Grants[0].Files, "trip")
}
func (r *rig) fetch(d *remote, at time.Time) {
	r.t.Helper()
	if _, e := Fetch(ctx, d, r.policy, filepath.Join(r.files, Drive), func() time.Time { return at }); e != nil {
		r.t.Fatal(e)
	}
}

// Whatever is given out was seen in Drive at most ManifestLife ago.
func TestNothingIsServedLongAfterTheLastLook(t *testing.T) {
	r := setup(t)
	r.drives()
	d := &remote{files: map[string]string{"trip.md": "trip text"}, bad: map[string]error{}}
	now := time.Now()
	r.write("drive/trip.md", "trip text")
	if e := r.issueErr(); e == nil || !strings.Contains(e.Error(), "nothing is known yet") {
		t.Fatal("approved without a look into Drive:", e)
	}
	seen := now.Add(-200 * time.Second)
	r.fetch(d, seen)
	i, e := unseen(ctx, r.h, r.keys, r.policy, now)
	if want := seen.Add(ManifestLife * time.Second).UTC().Format(time.RFC3339); e != nil || i.ServeUntil != want {
		t.Fatalf("until %s, want %s, %v", i.ServeUntil, want, e)
	}
	skew := time.Duration(0)
	r.serve(func() time.Time { return time.Now().Add(skew) })
	if e := r.ask(); e != nil {
		t.Fatal(e)
	}
	for after, ok := range map[time.Duration]bool{98 * time.Second: true, 100 * time.Second: false} {
		if s, e := r.h.Status(now.Add(after)); e != nil || s.Servable != ok || s.ServeUntil != i.ServeUntil {
			t.Fatalf("%v: %+v %v", after, s, e)
		}
	}
	// Nothing renews it while Drive does not answer.
	d.bad["trip.md"] = opencloud.ErrUnavailable
	r.fetch(d, now)
	if _, e := r.h.RenewLast(ctx, r.keys, r.policy, now); e == nil || !strings.Contains(e.Error(), "did not find everything well: away") {
		t.Fatal("renewed without a good look:", e)
	}
	delete(d.bad, "trip.md")
	r.fetch(d, now)
	if i, e = r.h.RenewLast(ctx, r.keys, r.policy, now); e != nil || i.ServeUntil != now.Add(ManifestLife*time.Second).UTC().Format(time.RFC3339) {
		t.Fatalf("%+v %v", i, e)
	}
	// Exactly at the end, and with a clock that went back.
	r.fetch(d, now.Add(-ManifestLife*time.Second))
	if _, e = r.h.RenewLast(ctx, r.keys, r.policy, now); e == nil || !strings.Contains(e.Error(), "could not be checked since") {
		t.Fatal(e)
	}
	r.fetch(d, now.Add(time.Minute))
	if _, e = r.h.RenewLast(ctx, r.keys, r.policy, now); e == nil {
		t.Fatal("a look from the future counts")
	}
	// A copy that Drive never showed.
	r.fetch(d, now)
	r.write("drive/trip.md", "other text")
	if e := r.issueErr(); e == nil || !strings.Contains(e.Error(), "not the one that was last seen") {
		t.Fatal(e)
	}
	// Without files from Drive, nothing of this matters.
	r.policy.Files, r.policy.Grants[0].Files = r.policy.Files[:2], r.policy.Grants[0].Files[:2]
	if i, e = unseen(ctx, r.h, r.keys, r.policy, now); e != nil || i.ServeUntil != now.Add(ManifestLife*time.Second).UTC().Format(time.RFC3339) {
		t.Fatalf("%+v %v", i, e)
	}
}

func TestReasonForARefusal(t *testing.T) {
	r := setup(t)
	r.drives()
	d := &remote{files: map[string]string{"trip.md": "trip text"}, bad: map[string]error{}}
	now := time.Now()
	r.serve(time.Now)
	hear := func(want error, words string) {
		t.Helper()
		if e := r.ask(); e != want {
			t.Fatalf("got %v, want %v", e, want)
		}
		if a := r.tool("local", 100, "{}"); !a.Result.IsError || len(a.Result.Content) != 1 || !strings.Contains(a.Result.Content[0].Text, words) {
			t.Fatalf("%+v", a)
		}
	}
	hear(ErrRefused, "Context refused the request")
	r.fetch(d, now)
	hear(ErrRefused, "Context refused the request") // Nothing is approved yet, and Drive is not why.
	r.issue()
	if e := r.ask(); e != nil {
		t.Fatal(e)
	}
	d.bad["trip.md"] = opencloud.ErrDenied
	r.fetch(d, now)
	hear(ErrShut, "cannot read one of the owner's approved files")
	delete(d.bad, "trip.md")
	raw, _ := json.Marshal(Checked{Version: 1, At: now.Unix(), Tried: now.Unix(), State: FetchTooMuch, File: "trip.md", Files: map[string]Origin{}})
	if e := os.WriteFile(filepath.Join(r.files, Drive, checkedName), raw, 0600); e != nil {
		t.Fatal(e)
	}
	hear(ErrShut, "cannot read one of the owner's approved files")
	d.bad["trip.md"] = opencloud.ErrSignIn
	r.fetch(d, now)
	hear(ErrShut, "cannot read one of the owner's approved files")
	delete(d.bad, "trip.md")
	r.fetch(d, now)
	if e := r.ask(); e != nil {
		t.Fatal("it does not go on by itself:", e)
	}
	r.fetch(d, now.Add(-2*ManifestLife*time.Second))
	if _, e := r.h.RenewLast(ctx, r.keys, r.policy, now); e == nil {
		t.Fatal("renewed")
	}
	_ = os.Remove(r.h.sub(bundleName)) // As if its time was over.
	hear(ErrAway, "copies could be out of date")
	// Drive stopped a moment ago, but the approval rested on an earlier look.
	d.bad["trip.md"] = opencloud.ErrUnavailable
	r.fetch(&remote{files: d.files}, now)
	r.fetch(d, now)
	hear(ErrAway, "copies could be out of date")
	// The approval is over although Drive is well, so Drive is not the reason.
	r.fetch(&remote{files: d.files}, now)
	hear(ErrRefused, "Context refused the request")
}

func TestOriginTellsLittle(t *testing.T) {
	r := setup(t)
	s, e := r.h.handler(time.Now)
	if e != nil {
		t.Fatal(e)
	}
	defer s.files.Close()
	if w := newRecorder(s, "GET", "/v1/origin", ""); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"state":"","until":0}` {
		t.Fatal(w.Code, w.Body)
	}
	r.drives()
	r.fetch(&remote{}, time.Unix(1000, 0))
	if w := newRecorder(s, "GET", "/v1/origin", ""); strings.TrimSpace(w.Body.String()) != `{"state":"denied","until":300}` {
		t.Fatal(w.Body)
	}
	if w := newRecorder(s, "POST", "/v1/origin", ""); w.Code != 404 {
		t.Fatal(w.Code)
	}
}

func TestTooMuchFromDrive(t *testing.T) {
	to := filepath.Join(t.TempDir(), Drive)
	if e := os.Mkdir(to, 0700); e != nil {
		t.Fatal(e)
	}
	r := &remote{files: map[string]string{}, bad: map[string]error{}}
	var paths []string
	for i := range 9 {
		n := fmt.Sprint(i, ".md")
		r.files[n] = strings.Repeat("a", 1024*1024)
		paths = append(paths, "drive/"+n)
	}
	look := func(p ...string) Checked {
		c, e := Fetch(context.Background(), r, from(p...), to, time.Now)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	if c := look(paths...); c.State != FetchTooMuch || c.File != "8.md" || c.At != 0 {
		t.Fatalf("%s %s %d", c.State, c.File, c.At)
	}
	if c := look(paths[:8]...); c.State != FetchOK || len(c.Files) != 8 {
		t.Fatal(c.State)
	}
}
