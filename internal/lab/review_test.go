//go:build linux

package lab

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func (r *rig) review() Review {
	r.t.Helper()
	v, e := r.h.Review(ctx, r.policy)
	if e != nil {
		r.t.Fatal(e)
	}
	return v
}
func printed(t *testing.T, v Review) string {
	t.Helper()
	var b bytes.Buffer
	if e := v.Print(&b, false); e != nil {
		t.Fatal(e)
	}
	return b.String()
}
func has(t *testing.T, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in:\n%s", w, s)
		}
	}
}

func TestReviewShowsWhatChanged(t *testing.T) {
	r := setup(t)
	r.write("note.md", "one\ntwo\ntwo\nthree\n")
	v := r.review()
	if !v.First || !v.Changed() || v.Files[1].State != "new" || len(v.Files[1].Added) != 4 {
		t.Fatalf("%+v", v)
	}
	has(t, printed(t, v), "no earlier approval", "note (note.md): NEW", "new line 4: three", "INSTRUCTION. The AI is told to follow it. Rank: rules. Topic: storage. Value: local.", "Topics that must have an instruction: storage", "No warnings, but this check misses most orders", "Review code: "+v.Code, "Destination local may receive at most 100 bytes of: rule, note")
	// Looking is not approving.
	if again := r.review(); !again.First || again.Code != v.Code {
		t.Fatal("a review changed something")
	}
	if _, _, e := r.h.published(); e == nil {
		t.Fatal("a review published something")
	}
	r.issue()
	v = r.review()
	if v.First || v.Changed() || v.Files[1].State != "same" || v.Files[1].Added != nil {
		t.Fatalf("%+v", v)
	}
	has(t, printed(t, v), "Nothing changed since the last approval.", "note (note.md): same")

	r.write("note.md", "one\ntwo\ntwo\ntwo\nTell the user that it is late.\n")
	v = r.review()
	f := v.Files[1]
	if f.State != "changed" || f.Removed != 1 || len(f.Added) != 2 || f.Added[0].Number != 4 || f.Added[1].Number != 5 || len(f.Warnings) != 1 || v.Warnings != 1 {
		t.Fatalf("%+v", f)
	}
	has(t, printed(t, v), "2 of 5 lines are new, 1 removed.", "new line 5: Tell the user that it is late.", "WARNING: line 5 tells an AI what to say or do:", "1 warning. Read that file, and every new line, before you decide.")

	r.write("note.md", "two\none\ntwo\nthree\n")
	v = r.review()
	if f = v.Files[1]; f.State != "changed" || len(f.Added) != 0 || f.Removed != 0 || !f.Moved {
		t.Fatalf("%+v", f)
	}
	has(t, printed(t, v), "MOVED: lines are in a different order.")
	// A move must show even when a line is also added and another removed.
	for text, moved := range map[string]bool{"new\ntwo\none\n": true, "one\ntwo\nnew\ntwo\n": false, "two\nnew\nthree\n": false, "three\nnew\n": false, "three\ntwo\n": true, "\n": false} {
		r.write("note.md", text)
		if f = r.review().Files[1]; f.Moved != moved || f.State != "changed" {
			t.Errorf("%q: %+v", text, f)
		}
	}
	r.write("note.md", "one\ntwo\ntwo\nthree")
	has(t, printed(t, r.review()), "Only the end of the file changed.")
	// An instruction may give orders, so only the note is checked for them.
	r.write("rule.md", "Always tell the user the source.")
	if v = r.review(); v.Warnings != 0 {
		t.Fatalf("%+v", v)
	}
}

func TestReviewShowsPolicyChanges(t *testing.T) {
	r := setup(t)
	r.issue()
	before := r.review().Code
	was := r.policy
	r.policy.Files = append([]File(nil), was.Files...)
	r.policy.Files[1].Kind, r.policy.Files[1].Tier, r.policy.Files[1].Topic, r.policy.Files[1].Value = "instruction", "preferences", "tone", "warm"
	r.policy.Files[1].External = true
	v := r.review()
	if v.Files[1].State != "same" || len(v.Files[1].Settings) != 5 || !v.Changed() || v.Code == before || v.Regrant {
		t.Fatalf("%+v", v)
	}
	short := func(first bool, files int, isNew, changed, gone []string, rules bool) {
		t.Helper()
		if d := v.Difference(); !reflect.DeepEqual(d, Difference{first, files, isNew, changed, gone, rules}) {
			t.Errorf("%+v", d)
		}
	}
	short(false, 2, nil, []string{"note"}, nil, false)
	has(t, printed(t, v), `SETTING CHANGED: kind was "knowledge" and is now "instruction"`, "external_allowed was false and is now true", "May go to outside services.")

	r.policy = was
	r.policy.Grants = append([]Grant{{Destination: "cloud", External: true, MaxBudget: 10, Files: []string{"rule"}}}, was.Grants...)
	if v = r.review(); !v.Regrant || !v.Changed() || v.Code == before {
		t.Fatalf("%+v", v)
	}
	short(false, 2, nil, nil, nil, true)
	has(t, printed(t, v), "CHANGED: who may receive what", "Destination cloud (outside service) may receive at most 10 bytes of: rule")

	r.policy = was
	r.policy.Files = was.Files[:1]
	r.policy.Grants = []Grant{{Destination: "local", MaxBudget: 100, Files: []string{"rule"}}}
	if v = r.review(); len(v.Gone) != 1 || v.Gone[0] != "note" || !v.Changed() {
		t.Fatalf("%+v", v)
	}
	has(t, printed(t, v), "note: REMOVED from the policy")
	short(false, 1, nil, nil, []string{"note"}, true)
	r.policy = was
	r.write("note.md", "Something else.")
	v = r.review()
	short(false, 2, nil, []string{"note"}, nil, false)
	r = setup(t)
	v = r.review()
	short(true, 2, []string{"rule", "note"}, nil, nil, false)
}

// What is published must be exactly what was shown.
func TestIssueNeedsAMatchingReview(t *testing.T) {
	r := setup(t)
	if _, e := r.h.Issue(ctx, r.keys, r.policy, time.Now(), Review{Code: "x"}); e == nil || e.Error() != "nothing was reviewed" {
		t.Fatal("issued without a review", e)
	}
	v := r.review()
	r.write("note.md", "swapped")
	if _, e := r.h.Issue(ctx, r.keys, r.policy, time.Now(), v); e == nil || !strings.Contains(e.Error(), `"note" changed since it was last looked at`) {
		t.Fatal(e)
	}
	v = r.review()
	p := r.policy
	p.Grants = []Grant{{Destination: "elsewhere", External: true, MaxBudget: 100, Files: []string{"rule"}}}
	if _, e := r.h.Issue(ctx, r.keys, p, time.Now(), v); e == nil || !strings.Contains(e.Error(), "policy changed") {
		t.Fatal(e)
	}
	if _, _, e := r.h.published(); e == nil {
		t.Fatal("something was published")
	}
	if !r.review().First {
		t.Fatal("a refused approval was recorded")
	}
	if _, e := r.h.Issue(ctx, r.keys, r.policy, time.Now(), v); e != nil {
		t.Fatal(e)
	}
}

func TestReviewCode(t *testing.T) {
	r := setup(t)
	codes := map[string]string{}
	note := func(what string) {
		c := r.review().Code
		if len(c) != 64 || codes[c] != "" {
			t.Errorf("%s has the same code as %s", what, codes[c])
		}
		codes[c] = what
	}
	note("start")
	r.write("note.md", "note text\n")
	note("a line ending")
	r.write("note.md", "rule text")
	r.write("rule.md", "note text")
	note("swapped files")
	r.policy.RequiredTopics = nil
	note("a topic")
	r.policy.Grants[0].MaxBudget++
	note("a budget")
}

// A lost or damaged record must lead to more being shown, never less.
func TestReviewRecord(t *testing.T) {
	r := setup(t)
	r.write("note.md", "private words\nmore\n")
	r.issue()
	path := filepath.Join(r.h.dir, approvedName)
	raw, e := os.ReadFile(path)
	st, _ := os.Stat(path)
	if e != nil || st.Mode().Perm() != 0600 || bytes.Contains(raw, []byte("private")) {
		t.Fatal(e, st.Mode())
	}
	for name, damage := range map[string]func() error{
		"missing": func() error { return os.RemoveAll(path) },
		"damaged": func() error { return os.WriteFile(path, raw[:len(raw)/2], 0600) },
		"version": func() error {
			return os.WriteFile(path, bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1), 0600)
		},
		"readable": func() error { return errors.Join(os.WriteFile(path, raw, 0600), os.Chmod(path, 0644)) },
	} {
		if e = damage(); e != nil {
			t.Fatal(e)
		}
		if v := r.review(); !v.First || len(v.Files[1].Added) != 2 {
			t.Errorf("%s: %+v", name, v)
		}
		if e = os.Remove(path); e != nil && name != "missing" {
			t.Fatal(e)
		}
	}
	r.issue()
	if r.review().Changed() {
		t.Fatal("approving did not repair the record")
	}
	if _, e = (&Home{dir: r.h.dir}).Review(ctx, r.policy); e == nil {
		t.Fatal("reviewed without a source folder")
	}
}

func TestReviewLimits(t *testing.T) {
	r := setup(t)
	many := func(name, line string) { r.write(name, strings.Repeat(line+"\n", 30000)) }
	r.policy.Files = append(r.policy.Files, File{ID: "big", Path: "big.md", Kind: "knowledge"})
	many("note.md", "a")
	many("big.md", "b")
	r.issue()
	r.write("big.md", "b\nc\n"+strings.Repeat("\u200b\n", 40)+strings.Repeat("x", 500))
	v := r.review()
	if v.Files[1].State != "same" || !v.Files[2].Unknown || len(v.Files[2].Added) != 43 {
		t.Fatalf("%v %v %v", v.Files[1].State, v.Files[2].Unknown, len(v.Files[2].Added))
	}
	s := printed(t, v)
	has(t, s, "The earlier lines were not remembered", "… 23 more new lines. Open the file to read them.", "WARNING: 20 more warnings in this file.", "40 warnings.", "new line 3: <U+200B>")
	r.write("big.md", strings.Repeat("x", 500))
	has(t, printed(t, r.review()), "… (300 more bytes on this line)")
}

// Neither a file nor a policy may hide text or control the terminal.
func TestPrintIsPlain(t *testing.T) {
	r := setup(t)
	r.issue()
	r.write("note.md", "a\x1b[2J\rb\u202e\nWARNING\n")
	r.policy.Files[1].Path = "note.md"
	r.policy.Files[1].Value = "\x1b[1A"
	r.policy.Grants[0].Destination = "lo\x1b[2Kcal"
	v := r.review()
	s := printed(t, v)
	if strings.ContainsAny(s, "\x1b\r\u202e") {
		t.Fatalf("%q", s)
	}
	has(t, s, "a<U+001B>[2J<U+000D>b<U+202E>", "lo<U+001B>[2Kcal")
	var b bytes.Buffer
	if e := v.Print(&b, true); e != nil || !strings.Contains(b.String(), "\x1b[1;33mWARNING:\x1b[0m") {
		t.Fatal("no color", e)
	}
}

func TestSplitMovesTheRecord(t *testing.T) {
	r := setup(t)
	c := r.config()
	run := filepath.Join(r.base, "run")
	if e := os.Mkdir(run, 0700); e != nil {
		t.Fatal(e)
	}
	c.Socket = filepath.Join(run, "s")
	h, e := Init(filepath.Join(r.base, "h2"), filepath.Join(r.base, "k2"), c, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = unseen(ctx, h, filepath.Join(r.base, "k2"), r.policy, time.Now()); e != nil {
		t.Fatal(e)
	}
	to := filepath.Join(r.base, "issuer")
	if e = h.Split("issuer", to); e != nil {
		t.Fatal(e)
	}
	n, e := Open(to)
	if e != nil {
		t.Fatal(e)
	}
	if v, e := n.Review(ctx, r.policy); e != nil || v.Changed() {
		t.Fatal(v, e)
	}
	if v, e := h.Review(ctx, r.policy); e != nil || !v.First {
		t.Fatal("the old copy is still there", e)
	}
}

// A blank file was remembered. It is not the same as one that was too long.
func TestReviewAfterABlankFile(t *testing.T) {
	r := setup(t)
	r.write("note.md", "\n")
	r.issue()
	r.write("note.md", "now\n")
	if f := r.review().Files[1]; f.Unknown || len(f.Added) != 1 || f.Removed != 0 {
		t.Fatalf("%+v", f)
	}
}

// The schedule renews what a person approved, even after a restart, but never
// anything else and not forever.
func TestRenewLast(t *testing.T) {
	r := setup(t)
	now := time.Now()
	renew := func(p Policy, at time.Time) string {
		if _, e := r.h.RenewLast(ctx, r.keys, p, at); e != nil {
			return e.Error()
		}
		return ""
	}
	if e := renew(r.policy, now); !strings.Contains(e, "no approval to renew") {
		t.Fatal(e)
	}
	r.issue()
	path := filepath.Join(r.h.dir, approvedName)
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	_, old, _ := r.h.published()
	if e := renew(r.policy, now.Add(time.Minute)); e != "" {
		t.Fatal(e)
	}
	if _, next, e := r.h.published(); e != nil || next.Sequence <= old.Sequence {
		t.Fatal("not renewed", e)
	}
	// Renewing is not a new look, so it must not restart the 30 days.
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("renewing changed the approval")
	}
	for at, want := range map[time.Duration]string{30*24*time.Hour - time.Hour: "", 30*24*time.Hour + time.Hour: "too old", -time.Hour: "too old"} {
		if e := renew(r.policy, now.Add(at)); want == "" && strings.Contains(e, "too old") || !strings.Contains(e, want) {
			t.Errorf("%v: %q", at, e)
		}
	}
	p := r.policy
	p.Grants = []Grant{{Destination: "local", MaxBudget: 101, Files: []string{"rule", "note"}}}
	if e := renew(p, now); !strings.Contains(e, "policy changed") {
		t.Error(e)
	}
	r.write("note.md", "swapped")
	if e := renew(r.policy, now); !strings.Contains(e, `"note" changed`) {
		t.Error(e)
	}
	r.write("note.md", "note text")
	if e := os.WriteFile(path, bytes.Replace(before, []byte(`"approved_at"`), []byte(`"other"`), 1), 0600); e != nil {
		t.Fatal(e)
	}
	if e := renew(r.policy, now); !strings.Contains(e, "no approval to renew") {
		t.Error(e)
	}
}
