//go:build linux

package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/context/internal/strictjson"
)

// previous holds the version that the last update replaced. Its copy of the
// setup record is written last and taken away first, so the folder is complete
// exactly while that copy is there.
//
// Keys, approvals and the service's memory of used requests are not copied and
// not touched: putting an old memory back would let old requests be used again.
// The number in the setup record stands for how all of them are stored. A
// version that stores them differently must raise it, and is refused here until
// there is a safe way to convert them.
const (
	previous  = base + "/previous"
	oldRecord = previous + "/install.json"
)

// change is in the setup record from the moment the earlier version is safely
// copied until the update has worked or was taken back.
type change struct {
	Running   bool `json:"running"`            // The service ran before.
	Scheduled bool `json:"scheduled"`          // The schedule for renewals ran before.
	Renewing  bool `json:"renewing"`           // The last approval could be renewed before.
	Fetching  bool `json:"fetching,omitempty"` // The schedule for files from Drive ran before.
}

func sum(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

func copyOf(p string) string { return previous + "/" + filepath.Base(p) }

// needed is everything this version relies on, apart from the starter files.
func (m *Machine) needed() []made {
	out := []made{{Kind: "folder", Name: base}, {Kind: "group", Name: readers}, {Kind: "group", Name: callers}, {Kind: "file", Name: program}, {Kind: "folder", Name: files}, {Kind: "folder", Name: conf}}
	for _, a := range accounts {
		out = append(out, made{Kind: "user", Name: a.name}, made{Kind: "folder", Name: base + "/" + a.folder})
		if a.name != service {
			out = append(out, made{Kind: "folder", Name: keysOf(a.folder)})
		}
	}
	for name := range unitFiles() {
		out = append(out, made{Kind: "file", Name: units + "/" + name})
	}
	if m.log.connected() {
		out = append(out, made{Kind: "user", Name: fetcher}, made{Kind: "folder", Name: driveHome}, made{Kind: "folder", Name: driveDesk}, made{Kind: "folder", Name: driveFiles},
			made{Kind: "file", Name: driveConf}, made{Kind: "file", Name: driveSecret}, made{Kind: "file", Name: units + "/" + driveUnit}, made{Kind: "file", Name: units + "/" + driveTimer})
	}
	return out
}

func (m *Machine) recorded(kind, name string) *made {
	for i, x := range m.log.Made {
		if x.Kind == kind && x.Name == name {
			return &m.log.Made[i]
		}
	}
	return nil
}

// replaced lists the files that an update replaces, the program first.
func (m *Machine) replaced() []string {
	var out []string
	for name := range unitFiles() {
		out = append(out, units+"/"+name)
	}
	if m.log.connected() {
		out = append(out, units+"/"+driveUnit, units+"/"+driveTimer)
	}
	sort.Strings(out)
	return append([]string{program}, out...)
}

func mode(p string) os.FileMode {
	if p == program {
		return 0755
	}
	return 0644
}

// lock keeps two of these commands apart. It ends with the program, however
// that ends.
func (m *Machine) lock() (func(), error) {
	f, e := os.Open(m.at(base))
	if e != nil {
		return nil, errors.New("Context was not set up here with this command")
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		_ = f.Close()
		return nil, errors.New("another setup, update or removal is running; nothing was changed")
	}
	return func() { _ = f.Close() }, nil
}

func (m *Machine) read(p string) ([]byte, error) {
	if st, e := os.Lstat(m.at(p)); e != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is missing or is not an ordinary file", p)
	}
	return os.ReadFile(m.at(p))
}

// both returns the installed files and the ones of this version. It fails if
// this setup is not one that this version can take over.
func (m *Machine) both() (old, next map[string][]byte, err error) {
	for _, x := range m.needed() {
		r := m.recorded(x.Kind, x.Name)
		if r == nil {
			return nil, nil, fmt.Errorf("this version needs the %s %s, which the setup here did not make. The setup was interrupted or is too old; nothing was changed", x.Kind, x.Name)
		}
		if x.Kind == "user" || x.Kind == "group" {
			if id, ok := m.id(x.Kind, x.Name); !ok || id != r.ID {
				return nil, nil, fmt.Errorf("the %s %s is not the one that setup made; nothing was changed", x.Kind, x.Name)
			}
		}
	}
	old, next = map[string][]byte{}, map[string][]byte{}
	for _, p := range m.replaced() {
		if old[p], err = m.read(p); err != nil {
			return nil, nil, fmt.Errorf("%w; nothing was changed", err)
		}
		next[p] = []byte(unitText(filepath.Base(p)))
	}
	src, e := m.self()
	if e == nil {
		next[program], e = io.ReadAll(src)
		_ = src.Close()
	}
	if e != nil {
		return nil, nil, fmt.Errorf("this program cannot read itself; nothing was changed: %w", e)
	}
	if m.log.Update == nil && !slices.ContainsFunc(m.replaced(), func(p string) bool { return !bytes.Equal(old[p], next[p]) }) {
		return nil, nil, errors.New("this version is already installed; nothing was changed. To update, run the new program file with \"lab update\"")
	}
	return old, next, nil
}

// about names a program by its checksum and, if it says so, by its source.
func about(raw []byte) (string, time.Time) {
	text, from, at := "SHA-256 "+sum(raw), "", time.Time{}
	if b, e := buildinfo.Read(bytes.NewReader(raw)); e == nil {
		for _, s := range b.Settings {
			switch s.Key {
			case "vcs.revision":
				from = s.Value
			case "vcs.time":
				at, _ = time.Parse(time.RFC3339, s.Value)
			}
		}
		for _, s := range b.Settings {
			if s.Key == "vcs.modified" && s.Value == "true" && from != "" {
				from += " with changes"
			}
		}
	}
	if from != "" {
		text += fmt.Sprintf("\n    source %q of %s", from, at.UTC().Format("January 2, 2006 15:04 MST"))
	}
	return text, at
}

// older warns about going back in time. A program can also not say when its
// source was made.
func older(before, now time.Time) string {
	if before.IsZero() || !now.IsZero() && !now.Before(before) {
		return ""
	}
	if now.IsZero() {
		return "WARNING: the new program does not say how old its source is. The installed one does.\n"
	}
	return "WARNING: the new program was built from OLDER source than the installed one.\n"
}

// PlanUpdate says what Update would do.
func (m *Machine) PlanUpdate() (string, error) {
	if e := m.load(); e != nil {
		return "", e
	}
	old, next, e := m.both()
	if e != nil {
		return "", e
	}
	var b strings.Builder
	if m.log.Update != nil {
		b.WriteString("An earlier update was interrupted. This finishes it with this version.\n\n")
	}
	was, before := about(old[program])
	is, now := about(next[program])
	fmt.Fprintf(&b, "This replaces the installed Context program and restarts the service.\n\n  Installed: %s\n  New:       %s\n\n", was, is)
	b.WriteString(older(before, now))
	for _, p := range m.replaced()[1:] {
		if !bytes.Equal(old[p], next[p]) {
			fmt.Fprintf(&b, "Service file replaced: %s\n", p)
		}
		if m.edited(p, old[p]) {
			fmt.Fprintf(&b, "WARNING: someone changed %s by hand. That change stops working. It is kept in %s.\n", p, copyOf(p))
		}
	}
	b.WriteString("Keys, approvals, the policy and your files are not touched.\n")
	fmt.Fprintf(&b, "The installed version is kept in %s. It comes back by itself if the new one does not work.\n", previous)
	return b.String(), nil
}

// edited reports whether a service file is not the one that was written here.
// Setups made before checksums were recorded cannot tell.
func (m *Machine) edited(p string, raw []byte) bool {
	x := m.recorded("file", p)
	return m.log.Update == nil && x != nil && x.Sum != "" && x.Sum != sum(raw)
}

func (m *Machine) active(ctx context.Context, unit string) bool {
	return m.run(ctx, "systemctl", "is-active", "--quiet", unit) == nil
}

// Update puts this version in place of the installed one and says how that
// went. If the new version does not work, the earlier one comes back.
func (m *Machine) Update(ctx context.Context) (string, error) {
	free, e := m.lock()
	if e != nil {
		return "", e
	}
	defer free()
	if e = m.load(); e != nil {
		return "", e
	}
	old, next, e := m.both()
	if e != nil {
		return "", e
	}
	if m.log.Update == nil {
		if e = m.keep(ctx, old); e != nil {
			return "", fmt.Errorf("the installed version could not be copied; nothing was changed: %w", e)
		}
	}
	was := *m.log.Update
	if e = m.swap(ctx, next, was); e == nil {
		m.log.Update = nil
		for _, p := range m.replaced() {
			m.recorded("file", p).Sum = sum(next[p])
		}
		e = m.save()
	}
	if e != nil {
		e = fmt.Errorf("the new version did not work: %w", e)
		// The caller may have been stopped; going back must still finish.
		if be := m.restore(context.WithoutCancel(ctx), was, false); be != nil {
			return "", fmt.Errorf("%w\nThe earlier version could not be brought back: %v\nRun \"gc-context lab update -back\" to try again", e, be)
		}
		return "", fmt.Errorf("%w\nThe earlier version is back%s", e, map[bool]string{true: " and running", false: ""}[was.Running])
	}
	return m.report("The new version is installed", was), nil
}

func (m *Machine) report(what string, was change) string {
	if !was.Running {
		return what + ". The service was not running before, so it was not started, and this version was NOT tried. Start it with: systemctl start " + mainUnit + "\n"
	}
	what += ", and the service runs.\n"
	if !was.Scheduled {
		what += "The schedule for renewals was not running before and was not started, so an approval ends after a few minutes. Start it with: systemctl start " + timer + "\n"
	} else if !was.Renewing {
		what += "There is no approval that can be renewed. If you expected one, run \"lab review\" and approve again.\n"
	}
	var ids []int
	for _, a := range accounts {
		if id, ok := m.id("user", a.name); ok && len(a.groups) == 1 && a.groups[0] == callers {
			ids = append(ids, id)
		}
	}
	if who := m.busy(ids); who != "" {
		what += fmt.Sprintf("%q still uses the other version until it is started again.\n", who)
	}
	return what
}

// now finds out what works at the moment, because that must work afterwards too.
// The renewal is the job that the schedule runs every two minutes. It never
// approves anything new.
func (m *Machine) now(ctx context.Context) change {
	// A service that answers runs, whatever the service manager says.
	c := change{Running: m.active(ctx, mainUnit) || m.ping() == nil, Scheduled: m.active(ctx, timer)}
	c.Fetching = m.log.connected() && m.active(ctx, driveTimer)
	c.Renewing = c.Running && m.exists(base+"/issuer/approved.json") && m.run(ctx, "systemctl", "start", renewal) == nil
	return c
}

// keep copies the installed version. Nothing else is changed before the copy is
// complete and the record says so.
func (m *Machine) keep(ctx context.Context, old map[string][]byte) error {
	was := m.now(ctx)
	raw, e := m.read(record)
	if e = errors.Join(e, m.discard()); e != nil {
		return e
	}
	e = os.Mkdir(m.at(previous), 0700)
	for _, p := range m.replaced() {
		if e == nil {
			e = m.put(copyOf(p), old[p], 0600)
		}
	}
	if e == nil {
		e = m.put(oldRecord, raw, 0600)
	}
	if e == nil {
		e = ctx.Err() // A stopped caller makes the answers above worthless.
	}
	if e == nil {
		m.log.Update = &was
		if m.recorded("folder", previous) == nil {
			m.log.Made = append(m.log.Made, made{Kind: "folder", Name: previous})
		}
		if e = m.save(); e == nil {
			return nil
		}
	}
	return errors.Join(e, m.discard())
}

// discard deletes the copy of the earlier version.
func (m *Machine) discard() error {
	if e := m.drop(oldRecord); e != nil {
		return e
	}
	if !m.exists(previous) {
		return nil
	}
	if e := m.touch(previous); e != nil {
		return e
	}
	return os.RemoveAll(m.at(previous))
}

// swap writes the files and finds out whether they work.
func (m *Machine) swap(ctx context.Context, next map[string][]byte, was change) error {
	if e := m.start(ctx, next, was); e != nil || !was.Running {
		return e
	}
	if was.Renewing {
		if e := m.run(ctx, "systemctl", "start", renewal); e != nil {
			return fmt.Errorf("the last approval cannot be renewed any more: %w", e)
		}
	}
	m.pause() // A program can also fail a moment after it started.
	if e := m.ping(); e != nil || !m.active(ctx, mainUnit) {
		return errors.Join(errors.New("the service stopped again"), e)
	}
	if was.Scheduled && !m.active(ctx, timer) {
		return errors.New("the schedule for renewals stopped again")
	}
	if was.Fetching && !m.active(ctx, driveTimer) {
		return errors.New("the schedule for files from GoreeCloud Drive stopped again")
	}
	return ctx.Err()
}

// start writes the files of one version and starts it, if it ran before.
func (m *Machine) start(ctx context.Context, all map[string][]byte, was change) error {
	for _, p := range m.replaced() {
		if e := errors.Join(ctx.Err(), m.put(p, all[p], mode(p))); e != nil {
			return e
		}
	}
	if e := m.run(ctx, "systemctl", "daemon-reload"); e != nil {
		return fmt.Errorf("the service manager did not accept the service files: %w", e)
	}
	// Starts are counted, and too many in a short time would block this one. It
	// also fails when there is nothing to reset, so its answer does not matter.
	for _, u := range []string{mainUnit, renewal, timer} {
		_ = m.run(ctx, "systemctl", "reset-failed", u)
	}
	if m.log.connected() {
		_ = m.run(ctx, "systemctl", "reset-failed", driveUnit)
	}
	if was.Running {
		if e := m.run(ctx, "systemctl", "restart", mainUnit); e != nil {
			return fmt.Errorf("the service did not start: %w", e)
		}
		if e := m.ping(); e != nil {
			return fmt.Errorf("the service does not answer: %w", e)
		}
	}
	if was.Scheduled {
		if e := m.run(ctx, "systemctl", "restart", timer); e != nil {
			return fmt.Errorf("the schedule for renewals did not start: %w", e)
		}
	}
	if was.Fetching {
		if e := m.run(ctx, "systemctl", "restart", driveTimer); e != nil {
			return fmt.Errorf("the schedule for files from GoreeCloud Drive did not start: %w", e)
		}
	}
	return nil
}

// restore puts the earlier version back. The copies stay until it works, so it
// can be repeated after a failure. With strict set it also has to be able to
// renew the last approval.
func (m *Machine) restore(ctx context.Context, was change, strict bool) error {
	old := map[string][]byte{}
	for _, p := range m.replaced() {
		raw, e := m.read(copyOf(p))
		if e != nil {
			return e
		}
		old[p] = raw
	}
	if raw, e := m.read(oldRecord); e != nil {
		return e
	} else if e = strictjson.Decode(raw, &log{}); e != nil {
		return errors.New("the copy of the setup record cannot be read")
	}
	if e := m.start(ctx, old, was); e != nil {
		return e
	}
	if was.Renewing {
		// The version that was here may have renewed the approval in a form that
		// this one does not know. Then its own renewal puts that right.
		if e := m.run(ctx, "systemctl", "start", renewal); e != nil && strict {
			return fmt.Errorf("the last approval cannot be renewed: %w", e)
		}
	}
	// The earlier record comes back as it was, because the earlier version may
	// not understand a newer one. From here on, this is over.
	if e := m.touch(record); e != nil {
		return e
	}
	if e := os.Rename(m.at(oldRecord), m.at(record)); e != nil {
		return e
	}
	m.sync(record)
	_ = m.discard() // Leftovers do no harm; the next update or removal deletes them.
	return nil
}

// PlanBack says what Back would do.
func (m *Machine) PlanBack() (string, error) {
	if e := m.load(); e != nil {
		return "", e
	}
	old, e := m.read(copyOf(program))
	if e != nil || !m.exists(oldRecord) {
		return "", errors.New("no earlier version is kept here; nothing was changed")
	}
	var then log
	if raw, e := m.read(oldRecord); e != nil || strictjson.Decode(raw, &then) != nil {
		return "", errors.New("the copy of the setup record cannot be read; nothing was changed")
	}
	if !m.log.sameLink(then) {
		if m.log.connected() {
			return "", errors.New("Context was connected to GoreeCloud Drive after the last update, and the earlier version may not know how. Run \"gc-context lab disconnect\" first; nothing was changed")
		}
		return "", errors.New("Context was disconnected from GoreeCloud Drive after the last update, so the earlier version no longer fits; nothing was changed")
	}
	is, _ := about(old)
	return "This puts the earlier Context program back and restarts the service:\n\n  " + is + "\n\nKeys, approvals, the policy and your files are not touched. The newer version is not kept.\n", nil
}

// Back puts the version from before the last update in place again. It also
// ends an update that was interrupted.
func (m *Machine) Back(ctx context.Context) (string, error) {
	free, e := m.lock()
	if e != nil {
		return "", e
	}
	defer free()
	if _, e = m.PlanBack(); e != nil {
		return "", e
	}
	// The version that is here now works, unless an update was cut off.
	var here map[string][]byte
	if m.log.Update == nil {
		here = map[string][]byte{}
		for _, p := range m.replaced() {
			if here[p], e = m.read(p); e != nil {
				return "", fmt.Errorf("%w; nothing was changed", e)
			}
		}
		was := m.now(ctx)
		if e = ctx.Err(); e != nil {
			return "", fmt.Errorf("nothing was changed: %w", e)
		}
		m.log.Update = &was
		if e = m.save(); e != nil {
			return "", fmt.Errorf("the setup record cannot be written; nothing was changed: %w", e)
		}
	}
	was := *m.log.Update
	if e = m.restore(ctx, was, here != nil); e != nil {
		e = fmt.Errorf("the earlier version did not work: %w", e)
		if here == nil {
			return "", fmt.Errorf("%w\nRun this again to finish", e)
		}
		m.log.Update = nil
		if be := errors.Join(m.start(context.WithoutCancel(ctx), here, was), m.save()); be != nil {
			return "", fmt.Errorf("%w\nThe newer version could not be brought back either: %v\nRun this again", e, be)
		}
		if was.Renewing {
			_ = m.run(context.WithoutCancel(ctx), "systemctl", "start", renewal)
		}
		return "", fmt.Errorf("%w\nThe newer version is back%s", e, map[bool]string{true: " and running", false: ""}[was.Running])
	}
	return m.report("The earlier version is back", was), nil
}
