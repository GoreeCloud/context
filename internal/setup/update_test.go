//go:build linux

package setup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// contents is every file with its mode and text, to compare whole machines.
func (f *fake) contents() map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(f.root, func(p string, d fs.DirEntry, _ error) error {
		st, e := os.Lstat(p)
		if e != nil {
			f.t.Fatal(e)
		}
		text := ""
		if st.Mode().IsRegular() {
			raw, _ := os.ReadFile(p)
			text = string(raw)
		}
		out[strings.TrimPrefix(p, f.root)] = st.Mode().String() + text
		return nil
	})
	return out
}

// earlier is a machine set up by a version from before updates existed: its
// record has no checksums for the program and the service files.
func earlier(t *testing.T) *fake {
	f := newFake(t)
	f.install()
	for i := range f.log.Made {
		if x := &f.log.Made[i]; x.Name == program || strings.HasPrefix(x.Name, units) {
			x.Sum = ""
		}
	}
	for p, text := range map[string]string{units + "/" + mainUnit: "old unit", base + "/issuer/approved.json": "{}", files + "/mine.md": "mine"} {
		if e := os.WriteFile(f.at(p), []byte(text), 0644); e != nil {
			t.Fatal(e)
		}
	}
	if e := f.save(); e != nil {
		t.Fatal(e)
	}
	f.fresh("program 2")
	return f
}

// fresh stands for starting another program file.
func (f *fake) fresh(text string) {
	f.program, f.log = text, log{}
	f.calls, f.failAt, f.failOn, f.failWhen, f.commands = 0, -1, "", nil, nil
}
func (f *fake) text(p string) string {
	raw, e := os.ReadFile(f.at(p))
	if e != nil {
		return "missing"
	}
	return string(raw)
}
func (f *fake) ran(want string) int {
	n := 0
	for _, c := range f.commands {
		if c == want {
			n++
		}
	}
	return n
}

const restart = "systemctl restart " + mainUnit

func TestUpdate(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0)) // The modes must not depend on the caller.
	f := earlier(t)
	before := f.contents()
	plan, e := f.PlanUpdate()
	for _, want := range []string{"Installed: SHA-256 " + sum([]byte("program")), "New:       SHA-256 " + sum([]byte("program 2")), "replaced: " + units + "/" + mainUnit, "are not touched"} {
		if e != nil || !strings.Contains(plan, want) {
			t.Fatal(plan, e)
		}
	}
	if strings.Contains(plan, "WARNING") || strings.Contains(plan, timer) || !maps.Equal(before, f.contents()) || len(f.commands) != 0 {
		t.Fatal("the plan is wrong or changed something:", plan, f.commands)
	}
	f.fresh("program 2")
	said, e := f.Update(context.Background())
	if e != nil || !strings.Contains(said, "installed, and the service runs") || strings.Contains(said, "no approval") || f.ran(restart) != 1 || f.ran("systemctl start "+renewal) != 2 {
		t.Fatal(said, e, f.commands)
	}
	if r := slices.Index(f.commands, "systemctl daemon-reload"); r < 0 || r > slices.Index(f.commands, restart) {
		t.Fatal("old service files were used:", f.commands)
	}
	// Only these places may differ.
	after := f.contents()
	for p := range before {
		if before[p] != after[p] && !slices.Contains([]string{program, units + "/" + mainUnit, record}, p) {
			t.Error("changed", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok && p != previous && !strings.HasPrefix(p, previous+"/") {
			t.Error("new", p)
		}
	}
	if f.text(program) != "program 2" || f.text(units+"/"+mainUnit) != unitFiles()[mainUnit] || f.text(copyOf(program)) != "program" || f.text(copyOf(mainUnit)) != "old unit" || !strings.HasSuffix(before[record], f.text(oldRecord)) || strings.Contains(f.text(record), "update") {
		t.Error("wrong files", after)
	}
	for p, mode := range map[string]os.FileMode{program: 0755, units + "/" + mainUnit: 0644, previous: 0700, copyOf(program): 0600, oldRecord: 0600, record: 0600} {
		if st, e := os.Stat(f.at(p)); e != nil || st.Mode().Perm() != mode {
			t.Error(p, st, e)
		}
	}
	// The same version again.
	f.fresh("program 2")
	now := f.contents()
	if _, e = f.Update(context.Background()); e == nil || !strings.Contains(e.Error(), "already installed") || !maps.Equal(now, f.contents()) || len(f.commands) != 0 {
		t.Fatal(e)
	}
	// The next version replaces the copy, and its checksums are known.
	f.fresh("program 3")
	if e = os.WriteFile(f.at(units+"/"+renewal), []byte("edited"), 0644); e != nil {
		t.Fatal(e)
	}
	if plan, e = f.PlanUpdate(); e != nil || !strings.Contains(plan, "WARNING: someone changed "+units+"/"+renewal+" by hand") || strings.Count(plan, "WARNING") != 1 {
		t.Fatal(plan, e)
	}
	f.fresh("program 3")
	if _, e = f.Update(context.Background()); e != nil || f.text(copyOf(program)) != "program 2" || f.text(copyOf(renewal)) != "edited" || f.text(units+"/"+renewal) != unitFiles()[renewal] {
		t.Fatal(e)
	}
	// Going back, once.
	f.fresh("program 3")
	if plan, e = f.PlanBack(); e != nil || !strings.Contains(plan, sum([]byte("program 2"))) {
		t.Fatal(plan, e)
	}
	f.fresh("program 3")
	if said, e = f.Back(context.Background()); e != nil || !strings.Contains(said, "earlier version is back, and the service runs") || f.text(program) != "program 2" || f.text(units+"/"+renewal) != "edited" || f.exists(previous) || f.ran(restart) != 1 {
		t.Fatal(said, e)
	}
	f.fresh("program 3")
	now = f.contents()
	if _, e = f.Back(context.Background()); e == nil || !strings.Contains(e.Error(), "no earlier version") || !maps.Equal(now, f.contents()) || len(f.commands) != 0 {
		t.Fatal(e)
	}
	// The record still allows a clean removal.
	f.fresh("program 2")
	if _, e = f.Remove(context.Background(), true); e != nil || !f.empty() {
		t.Fatal(e, f.list())
	}
}

// Whatever fails, the earlier version must be there again, byte for byte.
func TestEveryFailedUpdateGoesBack(t *testing.T) {
	good := earlier(t)
	if _, e := good.Update(context.Background()); e != nil || good.calls < 20 {
		t.Fatal(e, good.calls)
	}
	undone, back := 0, 0
	for i := 1; i <= good.calls; i++ {
		f := earlier(t)
		before := f.contents()
		f.failAt = i
		_, e := f.Update(context.Background())
		if e == nil {
			// One wrong answer that another one makes up for.
			if f.text(program) != "program 2" || f.ran(restart) != 1 {
				t.Errorf("step %d: %v", i, f.commands)
			}
			continue
		}
		if !errors.Is(e, errFake) && !strings.Contains(e.Error(), "stopped again") || !maps.Equal(before, f.contents()) {
			t.Errorf("step %d: %v\n%v", i, e, f.commands)
		}
		switch {
		case strings.Contains(e.Error(), "nothing was changed"):
			undone++
			if f.ran(restart) != 0 {
				t.Errorf("step %d: restarted", i)
			}
		case strings.Contains(e.Error(), "The earlier version is back and running"):
			back++
			if f.commands[len(f.commands)-1] != "systemctl start "+renewal || f.ran(restart) == 0 {
				t.Errorf("step %d: %v", i, f.commands)
			}
		default:
			t.Errorf("step %d: %v", i, e)
		}
	}
	if undone < 5 || back < 10 {
		t.Fatal(undone, back)
	}
}

type killed struct{}

// Cut off at any moment, as by a power failure. Afterwards each way out works.
func TestInterruptedUpdate(t *testing.T) {
	cut := func(t *testing.T, i int, do func(*fake) error) (f *fake, before map[string]string, hit bool) {
		f = earlier(t)
		before = f.contents()
		n := 0
		stop := func() {
			if n++; n == i {
				panic(killed{})
			}
		}
		run, ping, change := f.run, f.ping, f.before
		f.run = func(ctx context.Context, name string, args ...string) error { stop(); return run(ctx, name, args...) }
		f.ping = func() error { stop(); return ping() }
		f.before = func(p string) error {
			if n+1 == i && p != previous {
				// Half a file, as a real interruption would leave.
				if e := os.WriteFile(f.at(draft(p)), []byte("half"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			stop()
			return change(p)
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					if _, ok := r.(killed); !ok {
						panic(r)
					}
					hit = true
				}
			}()
			if e := do(f); e != nil {
				t.Fatal(i, e)
			}
		}()
		f.run, f.ping, f.before = run, ping, change
		return f, before, hit
	}
	clean := func(m map[string]string) map[string]string {
		m = maps.Clone(m)
		for p := range m {
			if strings.HasSuffix(p, ".gc-context-new") {
				delete(m, p)
			}
		}
		return m
	}
	update := func(f *fake) error { _, e := f.Update(context.Background()); return e }
	both := func(f *fake) error {
		if e := update(f); e != nil {
			return e
		}
		f.log = log{}
		_, e := f.Back(context.Background())
		return e
	}
	for name, do := range map[string]func(*fake) error{"update": update, "back": both} {
		n := 0
		for i := 1; ; i++ {
			f, before, hit := cut(t, i, do)
			if !hit {
				n = i
				break
			}
			// 1. Run the update again.
			f.fresh("program 2")
			if e := update(f); e != nil && !strings.Contains(e.Error(), "already installed") || f.text(program) != "program 2" || strings.Contains(f.text(record), "update") {
				t.Errorf("%s %d: again: %v", name, i, e)
			}
			if e := f.changedKeys(before); e != nil {
				t.Errorf("%s %d: %v", name, i, e)
			}
			// 2. Go back, if there is something to go back from.
			f, before, _ = cut(t, i, do)
			f.fresh("program 2")
			_, e := f.Back(context.Background())
			if e != nil && !strings.Contains(e.Error(), "no earlier version") || !maps.Equal(clean(before), clean(f.contents())) && !f.exists(previous) {
				t.Errorf("%s %d: back: %v", name, i, e)
			}
			if f.text(program) != "program" || f.text(units+"/"+mainUnit) != "old unit" {
				t.Errorf("%s %d: not back", name, i)
			}
			// 3. A third version. The copy must still be a version that worked.
			f, _, _ = cut(t, i, do)
			f.fresh("program 3")
			if e := update(f); e != nil || f.text(program) != "program 3" || !slices.Contains([]string{"program", "program 2"}, f.text(copyOf(program))) || (f.text(copyOf(program)) == "program") != (f.text(copyOf(mainUnit)) == "old unit") {
				t.Errorf("%s %d: third: %v", name, i, e)
			}
			// 4. Remove everything.
			f, _, _ = cut(t, i, do)
			f.fresh("program 2")
			if _, e := f.Remove(context.Background(), true); e != nil || !f.empty() {
				t.Errorf("%s %d: remove: %v %v", name, i, e, f.list())
			}
		}
		if n < 20 {
			t.Fatal(name, n)
		}
	}
}

// changedKeys reports a difference in anything that an update must not touch.
func (f *fake) changedKeys(before map[string]string) error {
	after := f.contents()
	for p, was := range before {
		if (strings.HasPrefix(p, base+"/") || strings.HasPrefix(p, conf)) && p != record && !strings.HasPrefix(p, previous) && after[p] != was {
			return fmt.Errorf("%s changed", p)
		}
	}
	return nil
}

func TestUpdateKeepsWhatWorked(t *testing.T) {
	calls := func(command string, from int) func(string) bool {
		n := 0
		return func(c string) bool {
			if c == command {
				n++
			}
			return c == command && n >= from
		}
	}
	// The approval could be renewed before, and the new version cannot do it.
	f := earlier(t)
	before := f.contents()
	f.failWhen = calls("systemctl start "+renewal, 2)
	if _, e := f.Update(context.Background()); e == nil || !strings.Contains(e.Error(), "cannot be renewed any more") || !strings.Contains(e.Error(), "back and running") || !maps.Equal(before, f.contents()) {
		t.Fatal(e)
	}
	// It could not be renewed before either, for example because a file changed.
	f = earlier(t)
	f.failWhen = calls("systemctl start "+renewal, 1)
	if said, e := f.Update(context.Background()); e != nil || !strings.Contains(said, "no approval that can be renewed") || f.text(program) != "program 2" {
		t.Fatal(said, e)
	}
	// Nothing was ever approved.
	f = earlier(t)
	if e := os.Remove(f.at(base + "/issuer/approved.json")); e != nil {
		t.Fatal(e)
	}
	if said, e := f.Update(context.Background()); e != nil || !strings.Contains(said, "no approval that can be renewed") || f.ran("systemctl start "+renewal) != 0 {
		t.Fatal(said, e)
	}
	// It answers, but the service manager is starting it again and again.
	f = earlier(t)
	before = f.contents()
	f.failWhen = calls("systemctl is-active --quiet "+mainUnit, 2)
	if _, e := f.Update(context.Background()); e == nil || !strings.Contains(e.Error(), "stopped again") || !maps.Equal(before, f.contents()) {
		t.Fatal(e)
	}
	// Many versions in a short time. The service manager limits starts.
	f = earlier(t)
	for i := range 8 {
		f.fresh(fmt.Sprint("program ", i+2))
		if _, e := f.Update(context.Background()); e != nil || len(f.stopped) != 0 {
			t.Fatal(i, e, f.stopped)
		}
	}
	// It starts and answers, and stops a moment later.
	f = earlier(t)
	before = f.contents()
	f.pause = func() { f.stopped[mainUnit] = true }
	if _, e := f.Update(context.Background()); e == nil || !strings.Contains(e.Error(), "stopped again") || !maps.Equal(before, f.contents()) {
		t.Fatal(e)
	}
	// Someone had stopped the service. It stays stopped.
	f = earlier(t)
	f.stopped[mainUnit] = true
	if said, e := f.Update(context.Background()); e != nil || !strings.Contains(said, "NOT tried") || f.ran(restart) != 0 || f.ran("systemctl start "+renewal) != 0 || f.text(program) != "program 2" {
		t.Fatal(said, e, f.commands)
	}
	f.fresh("program 2")
	if said, e := f.Back(context.Background()); e != nil || !strings.Contains(said, "not started") || f.ran(restart) != 0 || f.text(program) != "program" {
		t.Fatal(said, e, f.commands)
	}
	// The schedule: it comes back, it is checked, and it is not started for someone who stopped it.
	f = earlier(t)
	before = f.contents()
	f.pause = func() { f.stopped[timer] = true }
	if _, e := f.Update(context.Background()); e == nil || !strings.Contains(e.Error(), "schedule for renewals stopped again") || !maps.Equal(before, f.contents()) || f.stopped[timer] {
		t.Fatal(e, f.stopped)
	}
	f = earlier(t)
	f.failWhen = calls("systemctl restart "+timer, 1)
	if _, e := f.Update(context.Background()); e == nil || !strings.Contains(e.Error(), "could not be brought back: the schedule for renewals did not start") {
		t.Fatal(e)
	}
	f = earlier(t)
	f.stopped[timer] = true
	if said, e := f.Update(context.Background()); e != nil || !strings.Contains(said, "schedule for renewals was not running") || !f.stopped[timer] {
		t.Fatal(said, e)
	}
	// Stopped by the person, at each question and each change.
	for i := 1; i < 40; i++ {
		f = earlier(t)
		before = f.contents()
		ctx, stop := context.WithCancel(context.Background())
		n, change, run := 0, f.before, f.run
		tick := func() {
			if n++; n == i {
				stop()
			}
		}
		f.before = func(p string) error { tick(); return change(p) }
		f.run = func(ctx context.Context, name string, args ...string) error {
			e := run(ctx, name, args...)
			tick()
			return e
		}
		_, e := f.Update(ctx)
		stop()
		if e != nil && !maps.Equal(before, f.contents()) || e == nil && f.text(program) != "program 2" {
			t.Errorf("stopped at %d: %v", i, e)
		}
		if i == 1 && (!errors.Is(e, context.Canceled) || !strings.Contains(e.Error(), "nothing was changed")) {
			t.Error(e)
		}
	}
	// Even going back fails. Nothing is lost, and it can be finished later.
	f = earlier(t)
	before = f.contents()
	f.failOn = "ping"
	if _, e := f.Update(context.Background()); e == nil || !strings.Contains(e.Error(), "could not be brought back") || !strings.Contains(e.Error(), "lab update -back") {
		t.Fatal(e)
	}
	if plan, e := f.PlanUpdate(); e != nil || !strings.Contains(plan, "interrupted") || strings.Contains(plan, "WARNING") {
		t.Fatal(plan, e)
	}
	f.fresh("program 2")
	if said, e := f.Back(context.Background()); e != nil || !strings.Contains(said, "service runs") || !maps.Equal(before, f.contents()) {
		t.Fatal(said, e)
	}
	// A program that was started before keeps its old code.
	f = earlier(t)
	agent := []int{f.users["gc-context-root"], f.users["gc-context-agent"]}
	f.busy = func(ids []int) string {
		if slices.Equal(ids, agent) {
			return "assistant\n (process 7)"
		}
		return ""
	}
	if said, e := f.Update(context.Background()); e != nil || !strings.Contains(said, `"assistant\n (process 7)" still uses`) {
		t.Fatal(said, e)
	}
}

// Going back by hand to a version that does not work must not end in nothing.
func TestBackIsCarefulToo(t *testing.T) {
	ready := func() (*fake, map[string]string) {
		f := earlier(t)
		if _, e := f.Update(context.Background()); e != nil {
			t.Fatal(e)
		}
		f.fresh("program 2")
		return f, f.contents()
	}
	good, _ := ready()
	if _, e := good.Back(context.Background()); e != nil {
		t.Fatal(e)
	}
	stayed := 0
	for i := 1; i <= good.calls; i++ {
		f, before := ready()
		f.failAt = i
		_, e := f.Back(context.Background())
		switch {
		case e == nil:
			if f.text(program) != "program" {
				t.Errorf("step %d: said it went back", i)
			}
			continue
		case strings.Contains(e.Error(), "nothing was changed"):
		case strings.Contains(e.Error(), "The newer version is back and running"):
			stayed++
			if f.ran(restart) == 0 {
				t.Errorf("step %d: %v", i, f.commands)
			}
		default:
			t.Errorf("step %d: %v", i, e)
		}
		if !maps.Equal(before, f.contents()) {
			t.Errorf("step %d: %v: files differ", i, e)
		}
		// It can be tried again.
		f.fresh("program 2")
		if _, e = f.Back(context.Background()); e != nil || f.text(program) != "program" {
			t.Errorf("step %d: again: %v", i, e)
		}
	}
	if stayed < 6 {
		t.Fatal(stayed)
	}
	// The earlier version never answers, for example because it cannot read
	// something that was written since.
	f, before := ready()
	run := f.run
	f.run = func(ctx context.Context, name string, args ...string) error {
		if name+" "+strings.Join(args, " ") == restart && f.text(program) == "program" {
			return errFake
		}
		return run(ctx, name, args...)
	}
	if _, e := f.Back(context.Background()); e == nil || !strings.Contains(e.Error(), "the earlier version did not work") || !maps.Equal(before, f.contents()) {
		t.Fatal(e)
	}
	// It answers, but it cannot renew the approval, which would end in minutes.
	f, before = ready()
	f.failWhen = func(c string) bool { return c == "systemctl start "+renewal && f.text(program) == "program" }
	if _, e := f.Back(context.Background()); e == nil || !strings.Contains(e.Error(), "cannot be renewed") || !strings.Contains(e.Error(), "newer version is back") || !maps.Equal(before, f.contents()) {
		t.Fatal(e)
	}
	// And when nothing works at all, the way back is still there.
	f, _ = ready()
	f.failOn = "ping"
	if _, e := f.Back(context.Background()); e == nil || !strings.Contains(e.Error(), "could not be brought back either") || !f.exists(oldRecord) {
		t.Fatal(e)
	}
	f.fresh("program 2")
	if _, e := f.Back(context.Background()); e != nil || f.text(program) != "program" {
		t.Fatal(e)
	}
}

func TestUpdateIsRefused(t *testing.T) {
	for name, x := range map[string]struct {
		do   func(f *fake)
		want string
	}{
		"not set up":      {func(f *fake) { _ = os.RemoveAll(f.at(base)) }, "not set up here"},
		"record":          {func(f *fake) { _ = os.WriteFile(f.at(record), []byte("{"), 0600) }, "cannot be read"},
		"newer storage":   {func(f *fake) { f.edit(`"version": 1`, `"version": 2`) }, "cannot be read"},
		"unfinished":      {func(f *fake) { f.edit(timer, mainUnit) }, "did not make"},
		"other account":   {func(f *fake) { f.users["gc-context-agent"] = 7 }, "not the one that setup made"},
		"missing account": {func(f *fake) { delete(f.users, "gc-context-root") }, "not the one that setup made"},
		"other group":     {func(f *fake) { f.groups[readers] = 7 }, "not the one that setup made"},
		"no program":      {func(f *fake) { _ = os.Remove(f.at(program)) }, "is missing"},
		"link": {func(f *fake) {
			_ = os.Remove(f.at(units + "/" + timer))
			_ = os.Symlink("/dev/null", f.at(units+"/"+timer))
		}, "not an ordinary file"},
	} {
		f := earlier(t)
		x.do(f)
		before := f.contents()
		_, a := f.PlanUpdate()
		f.fresh("program 2")
		_, b := f.Update(context.Background())
		if a == nil || b == nil || !strings.Contains(a.Error(), x.want) || !strings.Contains(b.Error(), x.want) || !maps.Equal(before, f.contents()) || len(f.commands) != 0 {
			t.Errorf("%s: %v %v %v", name, a, b, f.commands)
		}
	}
	// Another command is at work.
	f := newFake(t)
	init := f.init
	f.init = func(m *Machine, now time.Time) error {
		if _, e := m.lock(); e == nil {
			t.Error("an update could start during a setup")
		}
		return init(m, now)
	}
	f.install()
	free, e := f.lock()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.lock(); e == nil {
		t.Fatal("two at once")
	}
	free()
	// A service file changed by hand, right after setup.
	if e = os.WriteFile(f.at(units+"/"+timer), []byte("edited"), 0644); e != nil {
		t.Fatal(e)
	}
	f.fresh("program 2")
	if plan, e := f.PlanUpdate(); e != nil || !strings.Contains(plan, "WARNING: someone changed "+units+"/"+timer) {
		t.Fatal(plan, e)
	}
	// In the middle of an update, a new service file is no reason to warn.
	f.log.Update = &change{}
	if e = f.save(); e != nil {
		t.Fatal(e)
	}
	f.fresh("program 2")
	if plan, e := f.PlanUpdate(); e != nil || strings.Contains(plan, "WARNING") {
		t.Fatal(plan, e)
	}
	f = earlier(t)
	d, e := os.Open(f.at(base))
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	if e = syscall.Flock(int(d.Fd()), syscall.LOCK_EX); e != nil {
		t.Fatal(e)
	}
	before := f.contents()
	_, a := f.Update(context.Background())
	_, b := f.Back(context.Background())
	_, c := f.Remove(context.Background(), false)
	for _, e := range []error{a, b, c} {
		if e == nil || !strings.Contains(e.Error(), "is running; nothing was changed") || !maps.Equal(before, f.contents()) {
			t.Error(e)
		}
	}
	_ = d.Close()
	// The lock ends with the command, also after a failure.
	f.failOn = "systemctl"
	_, _ = f.Update(context.Background())
	f.fresh("program 2")
	if _, e = f.Update(context.Background()); e != nil {
		t.Fatal(e)
	}
}

func (f *fake) edit(a, b string) {
	raw := f.text(record)
	if !strings.Contains(raw, a) {
		f.t.Fatal("not in the record:", a)
	}
	if e := os.WriteFile(f.at(record), []byte(strings.ReplaceAll(raw, a, b)), 0600); e != nil {
		f.t.Fatal(e)
	}
}

// If setup learns to make something new, an update from before must notice.
func TestNeededIsWhatInstallMakes(t *testing.T) {
	f := newFake(t)
	f.install()
	var want, got []string
	for _, x := range f.log.Made {
		if _, text := starter[x.Name]; !text && x.Name != base+"/new-keys" {
			want = append(want, x.Kind+" "+x.Name)
		}
	}
	for _, x := range f.needed() {
		got = append(got, x.Kind+" "+x.Name)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Fatal(want, got)
	}
}

func TestAbout(t *testing.T) {
	a, b := time.Unix(1, 0), time.Unix(2, 0)
	if older(a, b)+older(a, a)+older(time.Time{}, a)+older(time.Time{}, time.Time{}) != "" || !strings.Contains(older(b, a), "OLDER") || !strings.Contains(older(a, time.Time{}), "does not say") {
		t.Fatal(older(b, a))
	}
	raw, e := os.ReadFile("/proc/self/exe")
	if e != nil {
		t.Fatal(e)
	}
	if text, _ := about(raw); !strings.HasPrefix(text, "SHA-256 "+sum(raw)) {
		t.Fatal(text)
	}
	if text, at := about([]byte("x")); text != "SHA-256 "+sum([]byte("x")) || !at.IsZero() {
		t.Fatal(text, at)
	}
}
