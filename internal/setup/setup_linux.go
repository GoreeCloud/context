//go:build linux

// Package setup puts the Context lab on a Linux machine that uses systemd, with
// a separate account for each job, and takes it off again. It records what it
// makes, so that removing touches nothing else.
package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/context/internal/lab"
	"github.com/GoreeCloud/context/internal/strictjson"
)

const (
	program  = "/usr/local/bin/gc-context"
	base     = "/var/lib/gc-context"
	files    = base + "/files"
	conf     = "/etc/gc-context"
	policy   = conf + "/policy.json"
	units    = "/etc/systemd/system"
	runtime  = "/run/gc-context"
	socket   = runtime + "/context.sock"
	record   = base + "/install.json"
	readers  = "gc-context-files"
	callers  = "gc-context-callers"
	service  = "gc-context"
	mainUnit = "gc-context.service"
	timer    = "gc-context-renew.timer"
	renewal  = "gc-context-renew.service"
)

// account is a system account that nobody can log in to.
type account struct {
	name, folder, about string
	groups              []string
}

var accounts = []account{
	{service, "service", "GoreeCloud Context service", []string{readers}},
	{"gc-context-issuer", "issuer", "GoreeCloud Context approvals", []string{readers, callers}},
	{"gc-context-root", "root", "GoreeCloud Context root key", []string{callers}},
	{"gc-context-agent", "agent", "GoreeCloud Context agent", []string{callers}},
}

// starter is made-up content, so that there is something to approve.
var starter = map[string]string{
	files + "/rule.md":   "Store family files locally.\n",
	files + "/status.md": "Backup finished.\n",
	policy: `{
  "files": [
    {"id": "rule", "path": "rule.md", "kind": "instruction", "tier": "instructions", "topic": "storage", "value": "local", "external_allowed": true},
    {"id": "status", "path": "status.md", "kind": "knowledge"}
  ],
  "required_topics": ["storage"],
  "grants": [
    {"destination": "local", "max_budget": 4096, "files": ["rule", "status"]},
    {"destination": "cloud", "external": true, "max_budget": 4096, "files": ["rule"]}
  ]
}
`,
}

// made is one thing that setup created. It is written down before the thing is
// made, so an interrupted setup can still be removed.
type made struct {
	Kind string `json:"kind"` // "folder", "file", "user" or "group".
	Name string `json:"name"`
	ID   int    `json:"id,omitempty"`     // Of an account or group.
	Sum  string `json:"sha256,omitempty"` // Of a file, as it was written.
}
type log struct {
	Version int     `json:"version"`
	Made    []made  `json:"made"`
	Update  *change `json:"update,omitempty"`
	Backup  int64   `json:"backup_at,omitempty"` // The last one that was read back whole.
}

// Machine is everything setup touches. Tests replace it.
type Machine struct {
	root string // Put before every path. Empty on a real machine.
	run  func(ctx context.Context, name string, args ...string) error
	// look is run, but it returns what the tool wrote.
	look func(ctx context.Context, name string, args ...string) (string, error)
	// child runs the installed program under another account.
	child func(ctx context.Context, uid, gid int, groups []int, args ...string) (string, error)
	own   func(path string, uid, gid int) error
	id    func(kind, name string) (int, bool)
	busy  func(uids []int) string
	self  func() (io.ReadCloser, error)
	ping  func() error
	init  func(m *Machine, now time.Time) error
	// pause waits as long as a program may need to fail after it started.
	pause func()
	// before runs before each change to a file. Only tests set it.
	before func(path string) error
	log    log
	// flushed hears which folder is made to last. Only tests set it.
	flushed func(dir string)
	// brought holds the checksums of files from a backup while it is restored.
	brought map[string]string
	// looked runs between the two looks at what is saved. Only tests set it.
	looked func()
}

func (m *Machine) at(p string) string { return m.root + p }

func (m *Machine) touch(p string) error {
	if m.before == nil {
		return nil
	}
	return m.before(p)
}

// settle makes everything that setup made or took away last, before anyone is
// told that it is done. Without it, a deleted record can come back when the power
// fails a moment later.
func (m *Machine) settle() {
	for _, p := range []string{units + "/multi-user.target.wants/" + mainUnit, units + "/timers.target.wants/" + timer, units + "/" + mainUnit, program, conf, base} {
		m.sync(p)
	}
}

// sync makes a finished rename or deletion last, even if the power fails now.
func (m *Machine) sync(p string) {
	if m.flushed != nil {
		m.flushed(filepath.Dir(p))
	}
	if d, e := os.Open(m.at(filepath.Dir(p))); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// Real returns the machine this program runs on.
func Real() (*Machine, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("this needs an administrator; run it with sudo")
	}
	if st, e := os.Stat("/run/systemd/system"); e != nil || !st.IsDir() {
		return nil, errors.New("this needs a Linux machine that uses systemd")
	}
	return &Machine{run: command, look: output, child: runAs, own: os.Lchown, id: lookup, busy: running,
		self: func() (io.ReadCloser, error) { return os.Open("/proc/self/exe") },
		ping: func() error {
			c, e := net.DialTimeout("unix", socket, 2*time.Second)
			if e == nil {
				_ = c.Close()
			}
			return e
		},
		init:  keysAndFolders,
		pause: func() { time.Sleep(2 * time.Second) },
	}, nil
}

// command runs a system tool from a fixed place, with nothing from the caller's
// environment.
func command(ctx context.Context, name string, args ...string) error {
	_, e := output(ctx, name, args...)
	return e
}

func output(ctx context.Context, name string, args ...string) (string, error) {
	path := ""
	for _, d := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		if st, e := os.Stat(filepath.Join(d, name)); e == nil && st.Mode().IsRegular() && st.Mode()&0111 != 0 {
			path = filepath.Join(d, name)
			break
		}
	}
	if path == "" {
		return "", fmt.Errorf("%s is not installed", name)
	}
	ctx, stop := context.WithTimeout(ctx, 2*time.Minute)
	defer stop()
	c := exec.CommandContext(ctx, path, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	c.Dir = "/"
	out, e := c.CombinedOutput()
	if e != nil {
		return "", fmt.Errorf("%s %s failed: %s", name, strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func lookup(kind, name string) (int, bool) {
	s := ""
	if kind == "user" {
		if u, e := user.Lookup(name); e == nil {
			s = u.Uid
		}
	} else if g, e := user.LookupGroup(name); e == nil {
		s = g.Gid
	}
	n, e := strconv.Atoi(s)
	return n, e == nil
}

// running names a program that still runs under one of the accounts.
func running(uids []int) string {
	list, _ := filepath.Glob("/proc/[0-9]*")
	for _, p := range list {
		st, e := os.Stat(p)
		if e != nil {
			continue
		}
		if s, ok := st.Sys().(*syscall.Stat_t); ok && slices.Contains(uids, int(s.Uid)) {
			name, _ := os.ReadFile(p + "/comm")
			return fmt.Sprintf("%s (process %s)", strings.TrimSpace(string(name)), filepath.Base(p))
		}
	}
	return ""
}

// confine takes everything away that a job does not need.
func confine(network bool, writable string, hidden ...string) string {
	// The dash allows a folder to be missing, such as one moved to a USB drive.
	for i := range hidden {
		hidden[i] = "-" + hidden[i]
	}
	reach := "PrivateNetwork=yes\nRestrictAddressFamilies=AF_UNIX\n"
	if network {
		reach = "RestrictAddressFamilies=AF_INET AF_INET6\n"
	}
	return `UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=` + writable + `
InaccessiblePaths=` + strings.Join(hidden, " ") + `
PrivateTmp=yes
PrivateDevices=yes
` + reach + `ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
MemoryMax=256M
TasksMax=128
`
}

func unitFiles() map[string]string {
	const about = "Documentation=https://github.com/GoreeCloud/context\n"
	return map[string]string{
		mainUnit: `[Unit]
Description=GoreeCloud Context lab service
` + about + `
[Service]
Type=notify
User=` + service + `
Group=` + callers + `
SupplementaryGroups=` + readers + `
RuntimeDirectory=gc-context
RuntimeDirectoryMode=0750
Environment=GOMAXPROCS=4 GOMEMLIMIT=200MiB
ExecStart=` + program + ` lab serve -home ` + base + `/service
Restart=on-failure
RestartSec=5
` + confine(false, base+"/service", base+"/root", keysOf("root"), base+"/issuer", keysOf("issuer"), base+"/agent", keysOf("agent"), conf) + `
[Install]
WantedBy=multi-user.target
`,
		renewal: `[Unit]
Description=Renew the last GoreeCloud Context approval while nothing has changed
` + about + `# Not Requires, which would start a service that someone stopped.
Requisite=` + mainUnit + `
After=` + mainUnit + `
ConditionPathExists=` + base + `/issuer/approved.json

[Service]
Type=oneshot
User=gc-context-issuer
SupplementaryGroups=` + readers + ` ` + callers + `
ExecStart=` + program + ` lab renew -home ` + base + `/issuer -keys ` + base + `/issuer-keys -policy ` + policy + `
TimeoutStartSec=60
` + confine(false, base+"/issuer", base+"/root", keysOf("root"), base+"/service", base+"/agent", keysOf("agent")),
		timer: `[Unit]
Description=Renew the last GoreeCloud Context approval every two minutes
` + about + `
[Timer]
OnActiveSec=5
OnCalendar=*:0/2
AccuracySec=5

[Install]
WantedBy=timers.target
`,
	}
}

func keysOf(folder string) string { return base + "/" + folder + "-keys" }

// Plan says what Install would make.
func Plan() string {
	var b strings.Builder
	b.WriteString("This sets up the Context lab on this machine. It is a test version: use made-up files only.\n\nAccounts that nobody can log in to:\n")
	for _, a := range accounts {
		fmt.Fprintf(&b, "  %s\n", a.name)
	}
	fmt.Fprintf(&b, "Groups:\n  %s, %s\n", readers, callers)
	fmt.Fprintf(&b, "Files and folders:\n  %s\n  %s (keys, state and your files)\n  %s (your policy)\n", program, base, conf)
	fmt.Fprintf(&b, "Started now and at every boot:\n  %s, %s\n", mainUnit, timer)
	b.WriteString("It opens no network port. \"gc-context lab remove\" takes all of it away again.\n")
	return b.String()
}

const (
	approveCommand = `sudo gc-context approve`
	askCommand     = `sudo gc-context ask "What is the status?"`
)

// Next says what a person has to do after Install.
const Next = `Context is running, and nothing is approved yet.

1. Put made-up files in ` + files + ` and list them in ` + policy + `. Two starter files are there already.
2. Look at them and approve:
   ` + approveCommand + `
   The approval is then renewed for up to 30 days, as long as nothing changes.
3. Ask:
   ` + askCommand + `
4. Move ` + base + `/root-keys/root.key to a USB drive. It is needed only to change keys.
`

func (m *Machine) save() error {
	raw, e := json.MarshalIndent(m.log, "", "  ")
	if e != nil {
		return e
	}
	return m.put(record, raw, 0600)
}

// draft is the name of a file while it is being written. It is always the same,
// so that an interrupted setup can be cleaned up.
func draft(path string) string {
	return filepath.Dir(path) + "/." + filepath.Base(path) + ".gc-context-new"
}

// put replaces a file in one step.
func (m *Machine) put(path string, data []byte, mode os.FileMode) error {
	// An interrupted command may have left its draft.
	if e := errors.Join(m.touch(path), m.drop(draft(path))); e != nil {
		return e
	}
	f, e := os.OpenFile(m.at(draft(path)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	e = errors.Join(e, f.Chmod(mode), f.Sync(), f.Close())
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), m.at(path)); e == nil {
		m.sync(path)
	}
	return e
}

// drop removes a file if it is there. It looks first, because removing from a
// read-only place fails even when there is nothing to remove.
func (m *Machine) drop(p string) error {
	if !m.exists(p) {
		return nil
	}
	if e := m.touch(p); e != nil {
		return e
	}
	return os.Remove(m.at(p))
}

// making writes down what is about to be made.
func (m *Machine) making(x made) error {
	m.log.Made = append(m.log.Made, x)
	if e := m.save(); e != nil {
		return fmt.Errorf("the setup record cannot be written: %w", e)
	}
	return nil
}

func (m *Machine) exists(p string) bool {
	_, e := os.Lstat(m.at(p))
	return !errors.Is(e, fs.ErrNotExist)
}

// clear reports the first thing that is in the way. Setup never replaces
// anything.
func (m *Machine) clear() error {
	if m.exists(record) {
		return errors.New("Context is already set up here; for a new version, use update. If an earlier setup was interrupted, run remove first")
	}
	paths := []string{program, base, conf, runtime}
	for name := range unitFiles() {
		paths = append(paths, units+"/"+name, units+"/"+name+".d")
	}
	sort.Strings(paths)
	for _, p := range paths {
		if m.exists(p) {
			return fmt.Errorf("%s already exists and was not made by this setup; nothing was changed", p)
		}
	}
	for _, a := range accounts {
		for _, kind := range []string{"user", "group"} {
			if _, ok := m.id(kind, a.name); ok {
				return fmt.Errorf("the %s %s already exists; nothing was changed", kind, a.name)
			}
		}
	}
	for _, g := range []string{readers, callers} {
		if _, ok := m.id("group", g); ok {
			return fmt.Errorf("the group %s already exists; nothing was changed", g)
		}
	}
	return nil
}

// Install sets everything up and starts it. If any step fails, what was made
// so far is taken away again.
func (m *Machine) Install(ctx context.Context, now time.Time) error {
	if e := m.clear(); e != nil {
		return e
	}
	return m.setUp(ctx, now, nil)
}

func (m *Machine) setUp(ctx context.Context, now time.Time, b *Backup) (err error) {
	m.brought = map[string]string{}
	defer func() { m.brought = nil }() // Runs after undoing.
	// Before anything can be undone: if another setup made this folder a moment
	// ago, then its record is in there.
	if e := os.Mkdir(m.at(base), 0755); e != nil {
		return fmt.Errorf("the main folder cannot be made; nothing was changed: %w", e)
	}
	free, e := m.lock()
	if e != nil {
		return e
	}
	defer free()
	defer func() {
		if err == nil {
			return
		}
		// The caller may have been stopped; undoing must still finish.
		if kept, e := m.undo(context.WithoutCancel(ctx), false); e != nil {
			err = fmt.Errorf("%w\nSome of it could not be undone: %v\nRun remove to try again", err, e)
		} else if len(kept) > 0 {
			err = fmt.Errorf("%w\nEverything was undone, except files that someone added meanwhile: %q", err, kept)
		} else {
			err = fmt.Errorf("%w\nEverything was undone", err)
		}
	}()
	step := func(e error, what string) error {
		if e == nil {
			e = ctx.Err()
		}
		if e != nil {
			return fmt.Errorf("%s: %w", what, e)
		}
		return nil
	}
	m.log = log{Version: 1}
	// Mkdir obeys the caller's umask; Chmod does not.
	if e := errors.Join(os.Chmod(m.at(base), 0755), m.making(made{Kind: "folder", Name: base})); e != nil {
		return step(e, "the main folder cannot be prepared")
	}
	for _, g := range []string{readers, callers} {
		if e := m.create(ctx, "group", g, "groupadd", "--system", g); e != nil {
			return step(e, "an account group cannot be made")
		}
	}
	for _, a := range accounts {
		if e := m.create(ctx, "user", a.name, "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--comment", a.about, "--groups", strings.Join(a.groups, ","), a.name); e != nil {
			return step(e, "an account cannot be made")
		}
	}
	if e := m.installProgram(); e != nil {
		return step(e, "the program cannot be installed")
	}
	if e := m.firstFiles(b); e != nil {
		return step(e, "the files cannot be written")
	}
	if e := m.init(m, now); e != nil {
		return step(e, "the keys cannot be made")
	}
	for _, name := range []string{mainUnit, renewal, timer} {
		if e := errors.Join(m.making(made{Kind: "file", Name: units + "/" + name, Sum: sum([]byte(unitFiles()[name]))}), m.put(units+"/"+name, []byte(unitFiles()[name]), 0644)); e != nil {
			return step(e, "a service file cannot be written")
		}
	}
	if e := m.run(ctx, "systemctl", "daemon-reload"); e != nil {
		return step(e, "the service manager did not accept the service files")
	}
	if e := m.run(ctx, "systemctl", "enable", "--now", mainUnit, timer); e != nil {
		return step(e, "the service did not start")
	}
	m.settle()
	if e := m.ping(); e != nil {
		return step(e, "the service does not answer")
	}
	if b != nil {
		return step(m.arrived(b), "the backup did not arrive whole")
	}
	return step(nil, "")
}

func (m *Machine) create(ctx context.Context, kind, name, tool string, args ...string) error {
	if e := m.making(made{Kind: kind, Name: name}); e != nil {
		return e
	}
	if e := m.run(ctx, tool, args...); e != nil {
		// If someone else made it just now, it is not ours to remove.
		if _, there := m.id(kind, name); there && ctx.Err() == nil {
			m.log.Made = m.log.Made[:len(m.log.Made)-1]
			_ = m.save()
		}
		return e
	}
	id, ok := m.id(kind, name)
	if !ok || id == 0 {
		return fmt.Errorf("%s did not appear", name)
	}
	m.log.Made[len(m.log.Made)-1].ID = id
	return m.save()
}

func (m *Machine) installProgram() error {
	src, e := m.self()
	if e != nil {
		return e
	}
	defer src.Close()
	raw, e := io.ReadAll(src)
	if e != nil {
		return e
	}
	return errors.Join(m.making(made{Kind: "file", Name: program, Sum: sum(raw)}), m.put(program, raw, 0755))
}

// firstFiles makes the folders for files and the policy, with the content of a
// backup or else with something to start from.
func (m *Machine) firstFiles(b *Backup) error {
	files_, _ := m.id("group", readers)
	issuer, _ := m.id("group", "gc-context-issuer")
	for _, d := range []struct {
		path string
		gid  int
	}{{files, files_}, {conf, issuer}} {
		if e := errors.Join(m.making(made{Kind: "folder", Name: d.path}), os.Mkdir(m.at(d.path), 0700), m.own(m.at(d.path), 0, d.gid),
			// Set-group-ID, so files added later can be read by the right group.
			os.Chmod(m.at(d.path), 0750|os.ModeSetgid)); e != nil {
			return e
		}
		if b != nil {
			if e := m.unpack(b, d.path, d.gid); e != nil {
				return e
			}
			continue
		}
		for p, text := range starter {
			if filepath.Dir(p) != d.path {
				continue
			}
			if e := errors.Join(m.making(made{Kind: "file", Name: p, Sum: sum([]byte(text))}), m.put(p, []byte(text), 0640), m.own(m.at(p), 0, d.gid)); e != nil {
				return e
			}
		}
	}
	return nil
}

// keysAndFolders makes all keys, then gives each job its own folder and its own
// key file. The first keys are made in one place, by the administrator.
func keysAndFolders(m *Machine, now time.Time) error {
	home, keys := base+"/service", base+"/new-keys"
	for _, a := range accounts {
		if e := m.making(made{Kind: "folder", Name: base + "/" + a.folder}); e != nil {
			return e
		}
		if a.name != service {
			if e := m.making(made{Kind: "folder", Name: keysOf(a.folder)}); e != nil {
				return e
			}
		}
	}
	if e := m.making(made{Kind: "folder", Name: keys}); e != nil {
		return e
	}
	h, e := lab.Init(m.at(home), m.at(keys), lab.Config{Workspace: "lab", Project: "example", Platform: "linux", Principal: "lab-agent", Source: m.at(files), Socket: socket}, now)
	if e != nil {
		return e
	}
	for _, a := range accounts {
		uid, _ := m.id("user", a.name)
		gid, _ := m.id("group", a.name)
		give := []string{base + "/" + a.folder}
		if a.name != service {
			if e = h.Split(a.folder, m.at(give[0])); e != nil {
				return e
			}
			k := keysOf(a.folder)
			if e = errors.Join(os.Mkdir(m.at(k), 0700), os.Rename(m.at(keys+"/"+a.folder+".key"), m.at(k+"/"+a.folder+".key"))); e != nil {
				return e
			}
			give = append(give, k)
		} else {
			continue // Last, because the others are taken out of it.
		}
		if e = m.give(give, uid, gid); e != nil {
			return e
		}
	}
	uid, _ := m.id("user", service)
	gid, _ := m.id("group", service)
	return errors.Join(m.give([]string{home}, uid, gid), os.Remove(m.at(keys)))
}

func (m *Machine) give(paths []string, uid, gid int) error {
	for _, p := range paths {
		if e := filepath.WalkDir(m.at(p), func(x string, _ fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			return m.own(x, uid, gid)
		}); e != nil {
			return e
		}
	}
	return nil
}

// load reads the record of what was made here.
func (m *Machine) load() error {
	st, e := os.Lstat(m.at(record))
	if e != nil {
		// Stopped before the first word was written: only the folder is there.
		_ = m.drop(draft(record))
		if os.Remove(m.at(base)) == nil {
			return errors.New("an interrupted setup had made only an empty folder; it is removed now")
		}
		return errors.New("Context was not set up here with this command")
	}
	raw, e := os.ReadFile(m.at(record))
	if e != nil || !st.Mode().IsRegular() || strictjson.Decode(raw, &m.log) != nil || m.log.Version != 1 {
		return errors.New("the setup record cannot be read; nothing was changed")
	}
	// The record says what to delete, so it must name only what setup makes.
	for _, x := range m.log.Made {
		if !ours(x) {
			return errors.New("the setup record names something that setup never makes; nothing was changed")
		}
	}
	return nil
}

func ours(x made) bool {
	if remotely(x) {
		return true
	}
	switch x.Kind {
	case "group":
		return x.Name == readers || x.Name == callers
	case "user":
		return slices.ContainsFunc(accounts, func(a account) bool { return a.name == x.Name })
	case "file":
		_, unit := unitFiles()[strings.TrimPrefix(x.Name, units+"/")]
		_, text := starter[x.Name]
		return x.Name == program || text || unit && strings.HasPrefix(x.Name, units+"/")
	case "folder":
		return x.Name == base || x.Name == files || x.Name == conf || x.Name == base+"/new-keys" || x.Name == previous ||
			slices.ContainsFunc(accounts, func(a account) bool {
				return x.Name == base+"/"+a.folder || x.Name == keysOf(a.folder) && a.name != service
			})
	}
	return false
}

// yours lists files that a person added or changed. They are kept.
func (m *Machine) yours() []string {
	sums := map[string]string{}
	var dirs, out []string
	for _, x := range m.log.Made {
		if x.Sum != "" {
			sums[x.Name] = x.Sum
		}
		if x.Kind == "folder" && (x.Name == files || x.Name == conf) {
			dirs = append(dirs, x.Name)
		}
	}
	for _, d := range dirs {
		_ = filepath.WalkDir(m.at(d), func(x string, e fs.DirEntry, _ error) error {
			p := strings.TrimPrefix(x, m.root)
			if e == nil || e.IsDir() {
				return nil
			}
			if strings.HasPrefix(p, driveFiles+"/") && m.log.connected() {
				return nil // Copies. The files are in Drive.
			}
			if raw, err := os.ReadFile(x); err == nil && e.Type().IsRegular() {
				if sums[p] == sum(raw) || m.brought[p] == sum(raw) {
					return nil
				}
			}
			if slices.ContainsFunc(m.log.Made, func(x made) bool { return p == draft(x.Name) }) {
				return nil
			}
			out = append(out, p)
			return nil
		})
	}
	sort.Strings(out)
	return out
}

// PlanRemoval reads the record and says what Remove would do.
func (m *Machine) PlanRemoval(all bool) (string, error) {
	if e := m.load(); e != nil {
		return "", e
	}
	var b strings.Builder
	b.WriteString("This stops Context and takes away everything that setup made:\n")
	for _, x := range m.log.Made {
		fmt.Fprintf(&b, "  %s %s\n", x.Kind, x.Name)
	}
	b.WriteString("The keys are deleted for good. Without them, this setup cannot be used again.\n")
	if mine := m.yours(); len(mine) > 0 {
		if all {
			b.WriteString("These files, which you added or changed, are DELETED as well:\n")
		} else {
			b.WriteString("These files, which you added or changed, are kept:\n")
		}
		for _, p := range mine {
			fmt.Fprintf(&b, "  %q\n", p)
		}
	}
	return b.String(), nil
}

// Remove takes away what Install made and returns the files it kept.
func (m *Machine) Remove(ctx context.Context, all bool) ([]string, error) {
	free, e := m.lock()
	if e != nil {
		return nil, e
	}
	defer free()
	if e := m.load(); e != nil {
		return nil, e
	}
	// Ask before stopping anything. The service itself is stopped by undo.
	var ids []int
	for _, a := range accounts {
		if id, ok := m.id("user", a.name); ok && a.name != service && a.name != "gc-context-issuer" {
			ids = append(ids, id)
		}
	}
	if who := m.busy(ids); len(ids) > 0 && who != "" {
		return nil, fmt.Errorf("%s still runs under a Context account; stop it and try again. Nothing was changed", who)
	}
	return m.undo(ctx, all)
}

// undo works from the record, newest first. The record goes last, so that it
// can be repeated after a failure.
func (m *Machine) undo(ctx context.Context, all bool) ([]string, error) {
	var bad []error
	// Units first: nothing may hold the accounts.
	there, e := m.halt(ctx, m.log.Made)
	if e != nil {
		return nil, e
	}
	if e = m.idle(m.log.Made); e != nil {
		return nil, e
	}
	var kept []string
	if !all {
		kept = m.yours()
	}
	keep := func(p string) bool {
		return slices.ContainsFunc(kept, func(k string) bool { return k == p || strings.HasPrefix(k, p+"/") })
	}
	if keep(files) || keep(conf) {
		// Their groups are about to go. Leave the files to the administrator.
		for _, d := range []string{files, conf} {
			if keep(d) {
				bad = append(bad, m.give([]string{d}, 0, 0), os.Chmod(m.at(d), 0700))
			}
		}
	}
	for i := len(m.log.Made) - 1; i >= 0; i-- {
		x := m.log.Made[i]
		if x.Name == base || keep(x.Name) {
			continue
		}
		bad = append(bad, m.erase(ctx, x))
	}
	if there {
		bad = append(bad, m.run(ctx, "systemctl", "daemon-reload"))
	}
	if e := errors.Join(bad...); e != nil {
		return kept, e
	}
	// An update that was cut off early can leave a copy that is not recorded.
	if e := errors.Join(m.discard(), m.drop(draft(record)), m.drop(record)); e != nil {
		return kept, e
	}
	defer m.settle()
	// Fails on purpose while kept files are inside.
	if e := os.Remove(m.at(base)); e != nil && !keep(base) && !errors.Is(e, fs.ErrNotExist) {
		return kept, fmt.Errorf("%s holds files that setup did not make, so it was left in place", base)
	}
	return kept, nil
}

// halt stops the units among these things. It reports whether there were any.
func (m *Machine) halt(ctx context.Context, all []made) (bool, error) {
	var there []string
	for _, x := range all {
		if strings.HasPrefix(x.Name, units+"/") && m.exists(x.Name) {
			there = append(there, filepath.Base(x.Name))
		}
	}
	if len(there) == 0 {
		return false, nil
	}
	slices.Reverse(there)
	if e := m.run(ctx, "systemctl", append([]string{"disable", "--now"}, there...)...); e != nil {
		return true, e
	}
	// A one-time job is not stopped by disabling its timer.
	return true, m.run(ctx, "systemctl", append([]string{"stop"}, there...)...)
}

// idle makes sure that the accounts among these things are the ones that were
// made here, and that nothing runs under them.
func (m *Machine) idle(all []made) error {
	var ids []int
	for _, x := range all {
		if x.Kind != "user" {
			continue
		}
		id, ok := m.id("user", x.Name)
		if ok && x.ID != 0 && id != x.ID {
			return fmt.Errorf("the account %s is not the one that setup made; nothing more was changed", x.Name)
		}
		if ok {
			ids = append(ids, id)
		}
	}
	if who := m.busy(ids); len(ids) > 0 && who != "" {
		return fmt.Errorf("%s still runs under a Context account; stop it and run this again", who)
	}
	return nil
}

// erase takes one thing away that setup made.
func (m *Machine) erase(ctx context.Context, x made) error {
	var e error
	switch x.Kind {
	case "folder":
		e = os.RemoveAll(m.at(x.Name))
	case "file":
		e = errors.Join(m.drop(x.Name), m.drop(draft(x.Name)))
	case "user", "group":
		if _, ok := m.id(x.Kind, x.Name); ok {
			tool := map[string]string{"user": "userdel", "group": "groupdel"}[x.Kind]
			e = m.run(ctx, tool, x.Name)
		}
		// An account comes with a group of the same name. The tools change one
		// file after the other, so a power cut can leave the group alone. Setup
		// had made sure that no such group was there before.
		if _, ok := m.id("group", x.Name); ok && x.Kind == "user" && e == nil {
			e = m.run(ctx, "groupdel", x.Name)
		}
	}
	return e
}
