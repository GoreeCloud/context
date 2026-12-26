//go:build linux

package setup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// at is the moment in these tests: December 25, 2026, 20:00, one hour ahead of UTC.
var at = time.Date(2026, 12, 25, 20, 0, 0, 0, time.FixedZone("CET", 3600))

const same = `{"first":false,"files":2,"rules_changed":false}`

// ready is a machine on which everything is well.
func ready(t *testing.T) *fake {
	t.Helper()
	f := newFake(t)
	f.install()
	f.shown = "@" + stamp(at.Add(-143*time.Minute)) + "\n"
	approved(t, f, at.Add(-4*time.Hour))
	f.log.Backup = at.Add(-time.Hour).Unix()
	if e := f.save(); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(f.at(keysOf("root") + "/root.key")); e != nil {
		t.Fatal(e)
	}
	f.asked = answers(map[string]string{"status": `{"servable":true}`, "review": same})
	return f
}

func approved(t *testing.T, f *fake, when time.Time) {
	t.Helper()
	write(t, f.at(base+"/issuer/approved.json"), `{"version":1,"approved_at":`+stamp(when)+`,"policy":{"files":[]},"files":{}}`)
}

func stamp(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

func answers(m map[string]string) func(int, int, []int, []string) (string, error) {
	return func(_, _ int, _ []int, args []string) (string, error) {
		s, ok := m[args[1]]
		if !ok {
			return "", errFake
		}
		return s, nil
	}
}

func overview(t *testing.T, f *fake) (Health, string) {
	t.Helper()
	h, e := f.Health(context.Background(), at)
	if e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	if e := h.Print(&b, at, false); e != nil {
		t.Fatal(e)
	}
	return h, b.String()
}

func TestOverview(t *testing.T) {
	h, s := overview(t, ready(t))
	if want := `GoreeCloud Context
Lab, for made-up files only. Times are CET.

  Running       yes, since today 17:37
  Approved      today 16:00, renews itself until January 24
  Files         2, unchanged since you approved them
  Last backup   today 19:00

There is nothing to do.
`; s != want || !h.Well(at) {
		t.Fatalf("%s", s)
	}
	for name, x := range map[string]struct {
		change func(f *fake)
		says   []string
		well   bool
	}{
		"not set up":    {func(f *fake) { _ = os.Remove(f.at(record)) }, []string{"Set up        no", "Next: set Context up", "sudo gc-context setup"}, false},
		"cut off":       {func(f *fake) { f.log.Update = &change{}; _ = f.save() }, []string{"cut off halfway", "lab update -back"}, false},
		"stopped":       {func(f *fake) { f.stopped[mainUnit] = true }, []string{"Running       no", "waits for Context to run", "systemctl start " + mainUnit}, false},
		"hangs":         {func(f *fake) { f.ping = func() error { return errFake } }, []string{"Running       no"}, false},
		"stand-in":      {func(f *fake) { f.stopped[mainUnit] = true; f.ping = func() error { return nil } }, []string{"Running       no"}, false},
		"no schedule":   {func(f *fake) { f.stopped[timer] = true }, []string{"does not renew itself", "systemctl start " + timer}, false},
		"not approved":  {func(f *fake) { _ = os.Remove(f.at(base + "/issuer/approved.json")) }, []string{"not yet, so nothing is answered", "sudo gc-context approve"}, false},
		"odd approval":  {func(f *fake) { write(t, f.at(base+"/issuer/approved.json"), "{") }, []string{"not yet"}, false},
		"not in force":  {func(f *fake) { f.asked = answers(map[string]string{"status": `{"servable":false}`, "review": same}) }, []string{"not in force now", "approve again"}, false},
		"no status":     {func(f *fake) { f.asked = answers(map[string]string{"review": same}) }, []string{"not in force now"}, false},
		"ended":         {func(f *fake) { approved(t, f, at.Add(-31*24*time.Hour)) }, []string{"ended on December 24", "sudo gc-context approve"}, false},
		"ends soon":     {func(f *fake) { approved(t, f, at.Add(-26*24*time.Hour)) }, []string{"November 29 at 20:00", "until December 29", "ends soon"}, true},
		"no backup":     {func(f *fake) { f.log.Backup = 0; _ = f.save() }, []string{"none made with this version", "save a first backup", "help backup"}, true},
		"old backup":    {func(f *fake) { f.log.Backup = at.Add(-31 * 24 * time.Hour).Unix(); _ = f.save() }, []string{"November 24 at 20:00", "more than 30 days old"}, true},
		"root key here": {func(f *fake) { write(t, f.at(keysOf("root")+"/root.key"), "x") }, []string{"USB drive", "help root-key"}, true},
		"no start time": {func(f *fake) { f.shown = "n/a" }, []string{"Running       yes\n"}, true},
		"changed": {func(f *fake) {
			f.asked = answers(map[string]string{"status": `{"servable":true}`, "review": `{"first":false,"files":3,"new":["a"],"changed":["b\u001b[2J"],"gone":["c"],"rules_changed":false}`})
		}, []string{"stopped, because something changed", "3. Different since you approved: a, b<U+001B>[2J, c", "look at what changed"}, false},
		"many changed": {func(f *fake) {
			f.asked = answers(map[string]string{"status": `{"servable":true}`, "review": `{"first":false,"files":9,"new":["a","b","c","d","e","f","g"],"rules_changed":false}`})
		}, []string{"a, b, c, d, e and 2 more"}, false},
		"policy": {func(f *fake) {
			f.asked = answers(map[string]string{"status": `{"servable":true}`, "review": `{"first":false,"files":2,"rules_changed":true}`})
		}, []string{"stopped, because something changed", "the policy is different"}, false},
		"unreadable": {func(f *fake) { f.asked = answers(map[string]string{"status": `{"servable":true}`}) }, []string{"cannot be checked: made-up failure", "help files"}, false},
		"odd review": {func(f *fake) { f.asked = answers(map[string]string{"status": `{"servable":true}`, "review": `{`}) }, []string{"cannot be checked"}, false},
	} {
		f := ready(t)
		x.change(f)
		h, s := overview(t, f)
		for _, want := range x.says {
			if !strings.Contains(s, want) {
				t.Errorf("%s: %q is missing in\n%s", name, want, s)
			}
		}
		if h.Well(at) != x.well || strings.Contains(s, "nothing to do") && name != "no start time" || strings.Contains(s, "\x1b") {
			t.Errorf("%s: well %v\n%s", name, h.Well(at), s)
		}
	}
	// Color adds nothing but color.
	f := ready(t)
	f.stopped[mainUnit] = true
	h, plain := overview(t, f)
	var b bytes.Buffer
	_ = h.Print(&b, at, true)
	if c := b.String(); c == plain || strings.NewReplacer("\x1b[1m", "", "\x1b[0m", "", "\x1b[32m", "", "\x1b[36m", "", "\x1b[1;33m", "").Replace(c) != plain {
		t.Errorf("%q", c)
	}
	// Looking changes nothing.
	f = ready(t)
	before := f.list()
	raw, _ := os.ReadFile(f.at(record))
	overview(t, f)
	if again, _ := os.ReadFile(f.at(record)); !slices.Equal(before, f.list()) || !bytes.Equal(raw, again) {
		t.Error("looking changed something")
	}
	// A record that cannot be trusted is not explained away.
	write(t, f.at(record), "{")
	if _, e := f.Health(context.Background(), at); e == nil || !f.Exists() {
		t.Error("read a broken record")
	}
}

func TestWhen(t *testing.T) {
	for x, want := range map[time.Time]string{
		at:                                "today 20:00",
		at.Add(-21 * time.Hour):           "yesterday 23:00",
		at.Add(-45 * time.Hour):           "December 23 at 23:00",
		at.AddDate(-1, 0, 0):              "December 25, 2025 at 20:00",
		at.Add(-time.Hour).UTC():          "today 19:00",
		at.Add(-20*time.Hour - 1).In(utc): "yesterday 23:59",
	} {
		if got := When(x, at); got != want {
			t.Errorf("%s: %s", x, got)
		}
	}
	if a, b := Day(at.AddDate(0, 1, 0), at), Day(at.AddDate(0, 7, 0), at); a != "January 25" || b != "July 25, 2027" {
		t.Error(a, b)
	}
}

var utc = time.UTC

// Each step runs under the account that may do it, and no other.
func TestWhoDoesWhat(t *testing.T) {
	f := ready(t)
	code := strings.Repeat("0a", 32)
	type call struct {
		uid, gid int
		groups   []int
		args     string
	}
	var calls []call
	text := "\nrule (rule.md): NEW\n  new line 1: Review code: " + strings.Repeat("ff", 32) + "\n\nNo warnings.\nReview code: " + code + "\n"
	reply := map[string]string{"review": text, "issue": "{}", "ask": `{"entries":[{"id":"rule","kind":"instruction","content":"x"}],"content_bytes":1,"omitted_for_budget":0}`}
	f.asked = func(uid, gid int, groups []int, args []string) (string, error) {
		calls = append(calls, call{uid, gid, groups, strings.Join(args, " ")})
		return reply[args[1]], nil
	}
	ctx := context.Background()
	shown, got, e := f.Review(ctx, false)
	if e != nil || got != code || !strings.HasSuffix(shown, "No warnings.\n") || strings.Contains(shown, code) {
		t.Fatal(shown, got, e)
	}
	if _, _, e = f.Review(ctx, true); e != nil {
		t.Fatal(e)
	}
	if e = f.Approve(ctx, code); e != nil {
		t.Fatal(e)
	}
	p, raw, e := f.Ask(ctx, "-json -destination cloud")
	if e != nil || len(p.Entries) != 1 || raw != reply["ask"] {
		t.Fatal(p, raw, e)
	}
	both := []int{f.groups[readers], f.groups[callers]}
	is, ag := f.users[issuer], f.users[agent]
	review := "lab review -home " + base + "/issuer -policy " + policy
	want := []call{
		{is, is, both, review}, {is, is, both, review + " -color"},
		{is, is, both, "lab issue -home " + base + "/issuer -keys " + base + "/issuer-keys -policy " + policy + " -reviewed " + code},
		{ag, ag, []int{f.groups[callers]}, "lab ask -home " + base + "/agent -agent-key-file " + base + "/agent-keys/agent.key -destination local -question=-json -destination cloud"},
	}
	if len(calls) != len(want) {
		t.Fatal(calls)
	}
	for i := range want {
		if calls[i].uid != want[i].uid || calls[i].gid != want[i].gid || !slices.Equal(calls[i].groups, want[i].groups) || calls[i].args != want[i].args {
			t.Errorf("%+v\nwanted %+v", calls[i], want[i])
		}
	}
	// A review that is not whole is not shown as one.
	for _, bad := range []string{"", "text\n", "Review code: 12\n", "Review code: " + strings.Repeat("G", 64) + "\n", "Review code: " + code + "\nmore\n", "x Review code: " + code} {
		reply["review"] = bad
		if _, _, e := f.Review(ctx, false); e == nil {
			t.Errorf("took %q", bad)
		}
	}
	reply["ask"] = "{"
	if _, _, e := f.Ask(ctx, "x"); e == nil {
		t.Error("read half an answer")
	}
	f.asked = func(int, int, []int, []string) (string, error) { return "", errors.New("context refused the request") }
	if _, _, e := f.Ask(ctx, "x"); !errors.Is(e, ErrNoAnswer) {
		t.Error(e)
	}
	f.asked = func(int, int, []int, []string) (string, error) { return "", errFake }
	if _, _, e := f.Ask(ctx, "x"); !errors.Is(e, errFake) {
		t.Error(e)
	}
	if e := f.Approve(ctx, code); !errors.Is(e, errFake) {
		t.Error(e)
	}
	// Nothing is started while Context is stopped, missing, or an account is not there.
	f.asked = func(int, int, []int, []string) (string, error) { t.Error("started"); return "", nil }
	f.stopped[mainUnit] = true
	_, _, a := f.Review(ctx, false)
	_, _, b := f.Ask(ctx, "x")
	if a != errStopped || b != errStopped {
		t.Error(a, b)
	}
	delete(f.stopped, mainUnit)
	for name, change := range map[string]func(f *fake){
		"no group":       func(f *fake) { delete(f.groups, callers) },
		"group of root":  func(f *fake) { f.groups[callers] = 0 },
		"no account":     func(f *fake) { delete(f.users, issuer); delete(f.users, agent) },
		"root instead":   func(f *fake) { f.users[issuer], f.users[agent] = 0, 0 },
		"no own group":   func(f *fake) { delete(f.groups, issuer); delete(f.groups, agent) },
		"root's instead": func(f *fake) { f.groups[issuer], f.groups[agent] = 0, 0 },
	} {
		f := ready(t)
		f.asked = func(int, int, []int, []string) (string, error) { t.Error("started:", name); return "", nil }
		change(f)
		_, _, a := f.Review(ctx, false)
		_, _, b := f.Ask(ctx, "x")
		if a == nil || b == nil || !strings.Contains(a.Error(), "missing") || !strings.Contains(b.Error(), "missing") {
			t.Error(name, a, b)
		}
	}
	f = newFake(t)
	f.asked = func(int, int, []int, []string) (string, error) { t.Error("started"); return "", nil }
	_, _, a = f.Review(ctx, false)
	_, _, b = f.Ask(ctx, "x")
	if a != errNotSetUp || b != errNotSetUp {
		t.Error(a, b)
	}
}

// A backup is remembered, and an earlier version that does not know that note
// gets its own record back.
func TestBackupIsRemembered(t *testing.T) {
	f, _, _, _ := saved(t)
	f.asked = answers(map[string]string{"status": `{"servable":true}`, "review": same})
	if h, _ := overview(t, f); h.Backup.Unix() != someDay.Unix() {
		t.Fatal(h.Backup)
	}
	f = newFake(t)
	f.install()
	was, _ := os.ReadFile(f.at(record))
	f.program = "newer"
	if _, e := f.Update(context.Background()); e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if _, e := f.Save(dir+"/b", t.TempDir()+"/k", someDay); e != nil {
		t.Fatal(e)
	}
	if raw, _ := os.ReadFile(f.at(record)); !bytes.Contains(raw, []byte("backup_at")) {
		t.Fatal("not remembered")
	}
	if _, e := f.Back(context.Background()); e != nil {
		t.Fatal(e)
	}
	if raw, _ := os.ReadFile(f.at(record)); !bytes.Equal(raw, was) {
		t.Fatalf("%s", raw)
	}
	// Not being able to remember it does not spoil the backup.
	f = newFake(t)
	f.install()
	f.before = func(p string) error {
		if p == record {
			return errFake
		}
		return nil
	}
	said, e := f.Save(dir+"/c", t.TempDir()+"/k", someDay)
	if _, x := os.Stat(dir + "/c"); e != nil || x != nil || !strings.Contains(said, "will not show it") {
		t.Fatal(said, e, x)
	}
}

func TestApart(t *testing.T) {
	a := apart(7, 8, []int{9, 10})
	if !a.Setsid || a.Credential.Uid != 7 || a.Credential.Gid != 8 || !slices.Equal(a.Credential.Groups, []uint32{9, 10}) || a.Credential.NoSetGroups {
		t.Fatalf("%+v", a)
	}
	// Without groups it must lose the ones of the administrator.
	if a = apart(7, 8, nil); a.Credential.Groups == nil || a.Credential.NoSetGroups {
		t.Fatalf("%+v", a.Credential)
	}
}

func TestBounded(t *testing.T) {
	var b bounded
	if _, e := b.Write(make([]byte, maxOutput)); e != nil || b.full {
		t.Fatal(e)
	}
	if _, e := b.Write([]byte("x")); e == nil || !b.full || b.Len() != maxOutput {
		t.Fatal(e, b.Len())
	}
}
