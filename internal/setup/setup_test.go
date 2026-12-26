//go:build linux

package setup

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fake is a machine in a temporary folder with made-up accounts. It can fail at
// any chosen call.
type fake struct {
	*Machine
	t        *testing.T
	users    map[string]int
	groups   map[string]int
	calls    int
	failAt   int
	failOn   string
	commands []string
	program  string
	stopped  map[string]bool
	starts   map[string]int // Since the last reset, as systemd counts them.
	failWhen func(command string) bool
	shown    string // What systemctl show prints.
	asked    func(uid, gid int, groups []int, args []string) (string, error)
	begun    func(unit string) error // What a one-time job does when it is started.
}

var errFake = errors.New("made-up failure")

func newFake(t *testing.T) *fake {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"/usr/local/bin", "/var/lib", units, "/run"} {
		if e := os.MkdirAll(root+d, 0755); e != nil {
			t.Fatal(e)
		}
	}
	f := &fake{t: t, users: map[string]int{}, groups: map[string]int{}, failAt: -1, program: "program", stopped: map[string]bool{}, starts: map[string]int{}}
	next := 900
	f.Machine = &Machine{root: root,
		run: func(ctx context.Context, name string, args ...string) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			last := args[len(args)-1]
			f.commands = append(f.commands, name+" "+strings.Join(args, " "))
			if e := f.step(name); e != nil {
				return e
			}
			if f.failWhen != nil && f.failWhen(name+" "+strings.Join(args, " ")) {
				return errFake
			}
			if name == "systemctl" && args[0] == "is-active" && f.stopped[last] {
				return errors.New("inactive")
			}
			next++
			switch name {
			case "systemctl":
				switch args[0] {
				case "restart":
					if f.starts[last]++; f.starts[last] > 3 {
						f.stopped[last] = true
						return errors.New("start request repeated too quickly")
					}
					delete(f.stopped, last)
				case "start":
					if f.begun != nil {
						return f.begun(last)
					}
				case "reset-failed":
					delete(f.starts, last)
				}
			case "groupadd":
				f.groups[last] = next
			case "useradd":
				f.users[last], f.groups[last] = next, next
			case "userdel":
				delete(f.users, last)
				delete(f.groups, last)
			case "groupdel":
				delete(f.groups, last)
			}
			return nil
		},
		look: func(ctx context.Context, name string, args ...string) (string, error) { return f.shown, f.step("look") },
		child: func(ctx context.Context, uid, gid int, groups []int, args ...string) (string, error) {
			return f.asked(uid, gid, groups, args)
		},
		own: func(string, int, int) error { return f.step("own") },
		id: func(kind, name string) (int, bool) {
			n, ok := f.groups[name]
			if kind == "user" {
				n, ok = f.users[name]
			}
			return n, ok
		},
		busy: func([]int) string { return "" },
		self: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(f.program)), f.step("self") },
		ping: func() error {
			if f.stopped[mainUnit] {
				return errors.New("no answer")
			}
			return f.step("ping")
		},
		pause: func() {},
		before: func(p string) error {
			if p == previous && f.exists(oldRecord) {
				t.Error("the copy would look complete while it is deleted")
			}
			return f.step("change")
		},
		init: func(m *Machine, now time.Time) error {
			if e := f.step("init"); e != nil {
				return e
			}
			return keysAndFolders(m, now)
		},
	}
	return f
}

func (f *fake) step(name string) error {
	f.calls++
	if f.calls == f.failAt || name == f.failOn {
		return errFake
	}
	return nil
}
func (f *fake) list() []string {
	var out []string
	_ = filepath.WalkDir(f.root, func(p string, e fs.DirEntry, _ error) error {
		out = append(out, strings.TrimPrefix(p, f.root))
		return nil
	})
	return out
}
func (f *fake) empty() bool {
	return len(f.users)+len(f.groups) == 0 && slices.Equal(f.list(), newFake(f.t).list())
}
func (f *fake) install() {
	f.t.Helper()
	if e := f.Install(context.Background(), time.Now()); e != nil {
		f.t.Fatal(e)
	}
}

func TestRoundTrip(t *testing.T) {
	f := newFake(t)
	f.install()
	if len(f.users) != 4 || len(f.groups) != 6 {
		t.Fatal(f.users, f.groups)
	}
	for path, mode := range map[string]os.FileMode{base: 0755, files: 0750 | os.ModeSetgid, conf: 0750 | os.ModeSetgid, policy: 0640, program: 0755, record: 0600, base + "/service": 0700, base + "/root-keys": 0700, base + "/root-keys/root.key": 0600, base + "/agent-keys/agent.key": 0600, units + "/" + mainUnit: 0644} {
		if st, e := os.Stat(f.at(path)); e != nil || st.Mode()&(os.ModePerm|os.ModeSetgid) != mode {
			t.Error(path, st, e)
		}
	}
	// No key file stays where the service, or anyone else, could use it.
	if f.exists(base+"/new-keys") || f.exists(base+"/service/keys/root") {
		t.Error("keys were left behind")
	}
	if e := f.Install(context.Background(), time.Now()); e == nil || !strings.Contains(e.Error(), "already set up") || len(f.users) != 4 {
		t.Fatal(e)
	}
	plan, e := f.PlanRemoval(false)
	if e != nil || !strings.Contains(plan, "user gc-context-root") || !strings.Contains(plan, "deleted for good") || strings.Contains(plan, "which you added") {
		t.Fatal(plan, e)
	}
	if kept, e := f.Remove(context.Background(), false); e != nil || len(kept) != 0 || !f.empty() {
		t.Fatal(kept, e, f.list())
	}
	if _, e := f.PlanRemoval(false); e == nil {
		t.Fatal("removed twice")
	}
}

// Whatever fails, nothing may stay behind.
func TestEveryFailureIsUndone(t *testing.T) {
	good := newFake(t)
	good.install()
	if good.calls < 20 {
		t.Fatal(good.calls)
	}
	for i := 1; i <= good.calls; i++ {
		f := newFake(t)
		f.failAt = i
		e := f.Install(context.Background(), time.Now())
		if !errors.Is(e, errFake) || !strings.Contains(e.Error(), "Everything was undone") || !f.empty() {
			t.Errorf("step %d: %v\n%v %v", i, e, f.users, f.list())
		}
	}
	// Stopped by the person.
	f := newFake(t)
	ctx, stop := context.WithCancel(context.Background())
	f.init = func(*Machine, time.Time) error { stop(); return nil }
	if e := f.Install(ctx, time.Now()); !errors.Is(e, context.Canceled) || !f.empty() {
		t.Error(e, f.list())
	}
	// A tool that reports success without doing its work.
	f = newFake(t)
	run := f.run
	f.run = func(ctx context.Context, name string, args ...string) error {
		if name == "useradd" {
			return nil
		}
		return run(ctx, name, args...)
	}
	if e := f.Install(context.Background(), time.Now()); e == nil || !strings.Contains(e.Error(), "did not appear") || !f.empty() {
		t.Error(e, f.list())
	}
	// A file that a person added meanwhile is not deleted.
	f = newFake(t)
	f.ping = func() error { return errors.Join(errFake, os.WriteFile(f.at(files+"/mine.md"), nil, 0600)) }
	if e := f.Install(context.Background(), time.Now()); !errors.Is(e, errFake) || !strings.Contains(e.Error(), "mine.md") || !f.exists(files+"/mine.md") || f.exists(record) || len(f.users) != 0 {
		t.Error(e, f.list())
	}
	// Undoing fails as well: it says so, and removing can be tried again.
	f = newFake(t)
	f.failOn = "userdel"
	f.ping = func() error { return errFake }
	if e := f.Install(context.Background(), time.Now()); e == nil || !strings.Contains(e.Error(), "could not be undone") || !f.exists(record) {
		t.Fatal(e)
	}
	f.failOn = ""
	if _, e := f.Remove(context.Background(), false); e != nil || !f.empty() {
		t.Fatal(e, f.list())
	}
}

func TestNothingIsTakenOver(t *testing.T) {
	for name, there := range map[string]func(f *fake){
		"program": func(f *fake) { _ = os.WriteFile(f.at(program), nil, 0600) },
		"base":    func(f *fake) { _ = os.Mkdir(f.at(base), 0700) },
		"conf":    func(f *fake) { _ = os.Mkdir(f.at(conf), 0700) },
		"unit":    func(f *fake) { _ = os.Symlink("/dev/null", f.at(units+"/"+timer)) },
		"drop-in": func(f *fake) { _ = os.Mkdir(f.at(units+"/"+mainUnit+".d"), 0700) },
		"runtime": func(f *fake) { _ = os.Mkdir(f.at(runtime), 0700) },
		"user":    func(f *fake) { f.users["gc-context-agent"] = 7 },
		"group":   func(f *fake) { f.groups[callers] = 7 },
	} {
		f := newFake(t)
		there(f)
		before := f.list()
		if e := f.Install(context.Background(), time.Now()); e == nil || !strings.Contains(e.Error(), "nothing was changed") || !slices.Equal(before, f.list()) || len(f.commands) != 0 {
			t.Errorf("%s: %v", name, e)
		}
	}
	// Someone else makes the account at the same moment. It is not removed.
	f := newFake(t)
	run := f.run
	f.run = func(ctx context.Context, name string, args ...string) error {
		if name == "useradd" {
			f.users[args[len(args)-1]] = 7
			return errFake
		}
		return run(ctx, name, args...)
	}
	if e := f.Install(context.Background(), time.Now()); e == nil || f.users[service] != 7 || len(f.users) != 1 || len(f.groups) != 0 {
		t.Fatal(e, f.users, f.groups)
	}
}

// Two setups at the same moment: the slower one must not touch the other's work.
func TestTwoSetups(t *testing.T) {
	f := newFake(t)
	id := f.id
	f.id = func(kind, name string) (int, bool) {
		_ = os.Mkdir(f.at(base), 0755)
		_ = os.WriteFile(f.at(record), []byte("theirs"), 0600)
		return id(kind, name)
	}
	e := f.Install(context.Background(), time.Now())
	if raw, _ := os.ReadFile(f.at(record)); e == nil || !strings.Contains(e.Error(), "nothing was changed") || string(raw) != "theirs" || len(f.commands) != 0 {
		t.Fatal(e, string(raw), f.commands)
	}
}

func TestYourFilesAreKept(t *testing.T) {
	change := func(f *fake) {
		for p, text := range map[string]string{files + "/status.md": "changed", files + "/mine.md": "mine", policy: "{}"} {
			if e := os.WriteFile(f.at(p), []byte(text), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	f := newFake(t)
	f.install()
	change(f)
	plan, e := f.PlanRemoval(false)
	if e != nil || !strings.Contains(plan, "are kept:\n  \""+policy+"\"") {
		t.Fatal(plan, e)
	}
	want := []string{policy, files + "/mine.md", files + "/status.md"}
	kept, e := f.Remove(context.Background(), false)
	if e != nil || !slices.Equal(kept, want) || len(f.users)+len(f.groups) != 0 {
		t.Fatal(kept, e)
	}
	left := f.list()
	for _, p := range want {
		if !slices.Contains(left, p) {
			t.Error("lost", p)
		}
	}
	if slices.Contains(left, files+"/rule.md") || slices.Contains(left, record) || slices.Contains(left, base+"/root-keys") {
		t.Error("left behind", left)
	}
	if st, _ := os.Stat(f.at(files)); st.Mode().Perm() != 0700 {
		t.Error(st.Mode())
	}
	f = newFake(t)
	f.install()
	change(f)
	if plan, _ = f.PlanRemoval(true); !strings.Contains(plan, "are DELETED as well") {
		t.Error(plan)
	}
	if kept, e = f.Remove(context.Background(), true); e != nil || len(kept) != 0 || !f.empty() {
		t.Fatal(kept, e, f.list())
	}
}

// The record decides what is deleted, so a wrong one must not be followed.
func TestRecord(t *testing.T) {
	for _, x := range []string{
		`{"version":1,"made":[{"kind":"folder","name":"/etc"}]}`, `{"version":1,"made":[{"kind":"folder","name":"/var/lib/gc-context/../x"}]}`,
		`{"version":1,"made":[{"kind":"file","name":"/etc/passwd"}]}`, `{"version":1,"made":[{"kind":"file","name":"/etc/systemd/system/ssh.service"}]}`,
		`{"version":1,"made":[{"kind":"file","name":"gc-context.service"}]}`, `{"version":1,"made":[{"kind":"user","name":"root"}]}`,
		`{"version":1,"made":[{"kind":"group","name":"gc-context-agent"}]}`, `{"version":1,"made":[{"kind":"other","name":"/var/lib/gc-context"}]}`,
		`{"version":1,"made":[{"kind":"folder","name":"/var/lib/gc-context/service-keys"}]}`, `{"version":2,"made":[]}`, `{`, `{"version":1,"made":[],"x":1}`,
	} {
		f := newFake(t)
		f.install()
		if e := os.WriteFile(f.at(record), []byte(x), 0600); e != nil {
			t.Fatal(e)
		}
		before, n := f.list(), len(f.commands)
		_, a := f.PlanRemoval(false)
		_, b := f.Remove(context.Background(), true)
		if a == nil || b == nil || !strings.Contains(b.Error(), "nothing was changed") || !slices.Equal(before, f.list()) || n != len(f.commands) {
			t.Errorf("%s: %v %v", x, a, b)
		}
	}
}

func TestRemoveIsCareful(t *testing.T) {
	f := newFake(t)
	f.install()
	agent := f.users["gc-context-agent"]
	n := len(f.commands)
	f.busy = func(ids []int) string {
		if slices.Contains(ids, agent) {
			return "assistant (process 7)"
		}
		return ""
	}
	if _, e := f.Remove(context.Background(), false); e == nil || !strings.Contains(e.Error(), "assistant (process 7)") || len(f.commands) != n {
		t.Fatal(e)
	}
	// The issuer or the service may still be ending after it was stopped.
	f.busy = func(ids []int) string {
		if slices.Contains(ids, f.users[service]) {
			return "slow (process 8)"
		}
		return ""
	}
	if _, e := f.Remove(context.Background(), false); e == nil || !strings.Contains(e.Error(), "slow (process 8)") || len(f.users) != 4 {
		t.Fatal(e)
	}
	f.busy = func([]int) string { return "" }
	f.users["gc-context-root"] = 1 // Replaced by another account.
	if _, e := f.Remove(context.Background(), false); e == nil || !strings.Contains(e.Error(), "not the one that setup made") || len(f.users) != 4 {
		t.Fatal(e)
	}
}

// When someone is told that it is done, it must be on the drive.
func TestDoneMeansDone(t *testing.T) {
	f := newFake(t)
	last := map[string]bool{} // What was there when its folder was last made to last.
	f.flushed = func(dir string) {
		for _, p := range []string{base, conf, program, units + "/" + mainUnit, units + "/" + timer} {
			if filepath.Dir(p) == dir {
				last[p] = f.exists(p)
			}
		}
		last[dir] = true
	}
	check := func(there bool) {
		t.Helper()
		for _, p := range []string{base, conf, program, units + "/" + mainUnit, units + "/" + timer} {
			if is, ok := last[p]; !ok || is != there || f.exists(p) != there {
				t.Errorf("%s: there %v, on the drive %v", p, f.exists(p), is)
			}
		}
	}
	f.install()
	check(true)
	for _, d := range []string{units + "/multi-user.target.wants", units + "/timers.target.wants"} {
		if !last[d] {
			t.Error("starting at boot is not on the drive:", d)
		}
	}
	if _, e := f.Remove(context.Background(), false); e != nil {
		t.Fatal(e)
	}
	check(false)
}

// The power can fail while an account is made or deleted, between the file with
// the accounts and the one with the groups.
func TestHalfAnAccount(t *testing.T) {
	for name, change := range map[string]func(f *fake){
		"only the group":   func(f *fake) { delete(f.users, "gc-context-agent") },
		"only the account": func(f *fake) { delete(f.groups, "gc-context-agent") },
		"all groups":       func(f *fake) { f.users = map[string]int{} },
		// Some systems keep the group when an account is deleted.
		"groups stay": func(f *fake) {
			run := f.run
			f.run = func(ctx context.Context, name string, args ...string) error {
				if name == "userdel" {
					delete(f.users, args[0])
					return nil
				}
				return run(ctx, name, args...)
			}
		},
	} {
		f := newFake(t)
		f.install()
		change(f)
		if kept, e := f.Remove(context.Background(), false); e != nil || len(kept) != 0 || !f.empty() {
			t.Errorf("%s: %v %v %v %v", name, kept, e, f.users, f.groups)
			continue
		}
		f.install() // Nothing is in the way of the next setup.
	}
	// If the group cannot be deleted, it is not called done.
	f := newFake(t)
	f.install()
	delete(f.users, "gc-context-agent")
	f.failWhen = func(c string) bool { return c == "groupdel gc-context-agent" }
	if _, e := f.Remove(context.Background(), false); !errors.Is(e, errFake) || !f.exists(record) {
		t.Fatal(e)
	}
	f.failWhen = nil
	if _, e := f.Remove(context.Background(), false); e != nil || !f.empty() {
		t.Fatal(e, f.groups)
	}
}

func TestInterrupted(t *testing.T) {
	f := newFake(t)
	if e := errors.Join(os.Mkdir(f.at(base), 0755), os.WriteFile(f.at(draft(record)), []byte("{"), 0600)); e != nil {
		t.Fatal(e)
	}
	if _, e := f.PlanRemoval(false); e == nil || !strings.Contains(e.Error(), "only an empty folder") || !f.empty() {
		t.Fatal(e, f.list())
	}
	// Cut off while files were being written.
	f = newFake(t)
	f.install()
	for _, p := range []string{record, program, units + "/" + timer, policy, files + "/rule.md"} {
		if e := os.WriteFile(f.at(draft(p)), []byte("half"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if kept, e := f.Remove(context.Background(), false); e != nil || len(kept) != 0 || !f.empty() {
		t.Fatal(kept, e, f.list())
	}
}

func TestUnits(t *testing.T) {
	u := unitFiles()
	for _, name := range []string{mainUnit, renewal} {
		for _, want := range []string{"NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "ProtectSystem=strict", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX\n", "SystemCallFilter=@system-service", "TasksMax=128\n", "InaccessiblePaths=-" + base + "/root -" + keysOf("root"), "UMask=0077"} {
			if !strings.Contains(u[name], want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
	if !strings.Contains(u[renewal], "\nRequisite="+mainUnit+"\n") || strings.Contains(u[renewal], "\nRequires=") {
		t.Error("the renewal would start a service that someone stopped")
	}
	if !strings.Contains(u[mainUnit], "User=gc-context\nGroup="+callers+"\n") || !strings.Contains(u[renewal], "User=gc-context-issuer\n") || !strings.Contains(u[mainUnit], "ReadWritePaths="+base+"/service\n") || !strings.Contains(u[renewal], "ReadWritePaths="+base+"/issuer\n") {
		t.Error("wrong account or folder")
	}
	for _, a := range accounts {
		if !strings.Contains(Plan(), a.name) {
			t.Error("the plan does not mention", a.name)
		}
	}
}

func TestReal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("run as an ordinary user")
	}
	if _, e := Real(); e == nil || !strings.Contains(e.Error(), "administrator") {
		t.Fatal(e)
	}
	if e := command(context.Background(), "no-such-tool"); e == nil {
		t.Fatal("ran nothing")
	}
	t.Setenv("PATH", t.TempDir())
	t.Setenv("SECRET", "x")
	if e := command(context.Background(), "env"); e != nil {
		t.Fatal(e)
	}
	if e := command(context.Background(), "sh", "-c", `test -z "$SECRET" && test "$PWD" = / && echo be''cause && false`); e == nil || !strings.Contains(e.Error(), "because") {
		t.Fatal(e)
	}
}
