//go:build linux

package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/lab"
	"github.com/GoreeCloud/context/internal/suspect"
)

// The short commands do for an administrator what the lab commands do for each
// account. Every step still runs under the account that may do it. That account
// gets no terminal and no input, only a pipe to answer into, so what it reads
// from a file cannot reach the administrator's terminal.

const (
	issuer = "gc-context-issuer"
	agent  = "gc-context-agent"
	// renewable is how long the lab renews an approval, and soon is when a
	// person should hear about its end.
	renewable = 30 * 24 * time.Hour
	soon      = 5 * 24 * time.Hour
	oldBackup = 30 * 24 * time.Hour
	maxOutput = 8 << 20
)

var (
	errStopped = errors.New("Context is not running. Start it with: sudo systemctl start " + mainUnit)
	// ErrNoAnswer says that Context refused. It never says why to the one who asks.
	ErrNoAnswer = errors.New("Context did not answer. To see why: sudo gc-context status")
)

// Exists reports whether Context is set up here.
func (m *Machine) Exists() bool { return m.exists(record) }

// bounded keeps a program that never stops writing from filling the memory.
type bounded struct {
	bytes.Buffer
	full bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxOutput {
		b.full = true
		return 0, errors.New("too much output")
	}
	return b.Buffer.Write(p)
}

// apart gives a program an account, only these groups, and a session of its own,
// so that it has no terminal at all.
func apart(uid, gid int, groups []int) *syscall.SysProcAttr {
	ids := make([]uint32, len(groups))
	for i, g := range groups {
		ids[i] = uint32(g)
	}
	return &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: ids}}
}

// runAs runs the installed program under one account and returns what it wrote.
func runAs(ctx context.Context, uid, gid int, groups []int, args ...string) (string, error) {
	ctx, stop := context.WithTimeout(ctx, 2*time.Minute)
	defer stop()
	c := exec.CommandContext(ctx, program, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	c.Dir = "/"
	c.WaitDelay = 5 * time.Second
	c.SysProcAttr = apart(uid, gid, groups)
	var out, bad bounded
	c.Stdout, c.Stderr = &out, &bad
	if e := c.Run(); e != nil {
		if out.full || bad.full {
			return "", errors.New("it wrote more than it should")
		}
		if text := strings.TrimSpace(bad.String()); text != "" {
			return "", errors.New(suspect.Plain(strings.ReplaceAll(text, "\n", "; ")))
		}
		return "", e
	}
	return out.String(), nil
}

// as runs a lab command under one of the accounts that setup made.
func (m *Machine) as(ctx context.Context, name string, args ...string) (string, error) {
	uid, ok := m.id("user", name)
	gid, ok2 := m.id("group", name)
	if !ok || !ok2 || uid == 0 || gid == 0 {
		return "", fmt.Errorf("the account %s is missing", name)
	}
	var groups []int
	for _, a := range accounts {
		if a.name != name {
			continue
		}
		for _, g := range a.groups {
			n, ok := m.id("group", g)
			if !ok || n == 0 {
				return "", fmt.Errorf("the group %s is missing", g)
			}
			groups = append(groups, n)
		}
	}
	return m.child(ctx, uid, gid, groups, append([]string{"lab"}, args...)...)
}

// Health is what a person should know about Context on this machine.
type Health struct {
	SetUp       bool
	Interrupted bool // An update was cut off.
	Running     bool
	Since       time.Time
	Scheduled   bool // The schedule for renewals runs.
	Approved    time.Time
	InForce     bool // The approval counts right now.
	Files       int
	Differ      []string // New, changed or removed since the approval.
	Rules       bool     // Who may receive what, or a required topic, changed.
	Unread      string   // Why the files could not be compared.
	Backup      time.Time
	RootKey     bool // The root key is still on this machine.
	Link        Link // To GoreeCloud Drive.
}

// Health looks at everything and changes nothing.
func (m *Machine) Health(ctx context.Context, now time.Time) (Health, error) {
	var h Health
	if !m.Exists() {
		return h, nil
	}
	if e := m.load(); e != nil {
		return h, e
	}
	h.SetUp, h.Interrupted = true, m.log.Update != nil
	h.Running = m.active(ctx, mainUnit) && m.ping() == nil
	h.Scheduled = m.active(ctx, timer)
	if h.Running {
		if s, e := m.look(ctx, "systemctl", "show", "--property=ActiveEnterTimestamp", "--value", "--timestamp=unix", mainUnit); e == nil {
			if n, e := strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(s), "@"), 10, 64); e == nil {
				h.Since = time.Unix(n, 0)
			}
		}
	}
	if m.log.Backup > 0 {
		h.Backup = time.Unix(m.log.Backup, 0)
	}
	h.Link = m.link(ctx)
	h.RootKey = m.exists(keysOf("root") + "/root.key")
	if at, _ := m.lastApproval(); at > 0 {
		h.Approved = time.Unix(at, 0)
	}
	if out, e := m.as(ctx, service, "status", "-home", base+"/"+service_); e == nil {
		var s lab.Status
		h.InForce = json.Unmarshal([]byte(out), &s) == nil && s.Servable && h.Running && !h.Approved.IsZero()
	}
	out, e := m.as(ctx, issuer, "review", "-home", base+"/issuer", "-policy", policy, "-json")
	var r lab.Difference
	if e == nil {
		e = json.Unmarshal([]byte(out), &r)
	}
	if e != nil {
		h.Unread = e.Error()
		return h, ctx.Err()
	}
	h.Files, h.Rules = r.Files, r.Rules
	if !r.First {
		h.Differ = append(append(append(h.Differ, r.New...), r.Changed...), r.Gone...)
	}
	return h, ctx.Err()
}

const service_ = "service" // The folder of the service's account.

func (h Health) end() time.Time { return h.Approved.Add(renewable) }

// Well reports whether a question would be answered now and later.
func (h Health) Well(now time.Time) bool {
	return h.SetUp && !h.Interrupted && h.Running && h.Scheduled && h.InForce && h.Unread == "" && len(h.Differ) == 0 && !h.Rules && now.Before(h.end()) && h.Link.well(now)
}

// Next is the most important thing to do now, and the command for it. Both are
// empty when there is nothing to do.
func (h Health) Next(now time.Time) (what, command string) {
	switch {
	case !h.SetUp:
		return "set Context up.", "sudo gc-context setup"
	case h.Interrupted:
		return "finish the update that was cut off, or go back.", "sudo gc-context lab update -back"
	case !h.Running:
		return "start Context.", "sudo systemctl start " + mainUnit
	case h.Link.Connected && !h.Link.Scheduled:
		return "start the schedule that looks into GoreeCloud Drive.", "sudo systemctl start " + driveTimer
	case h.Link.Away:
		return "check GoreeCloud Drive, Identity and the network. Context goes on by itself when they answer.", "sudo gc-context help drive"
	case h.Link.Trouble != "":
		return "put right what is wrong with GoreeCloud Drive. Context then goes on by itself.", "sudo gc-context help drive"
	case h.Unread != "":
		return "put right what is wrong with the policy or a file, then approve again.", "sudo gc-context help files"
	case h.Approved.IsZero():
		return "look at your files and approve them.", "sudo gc-context approve"
	case len(h.Differ) > 0 || h.Rules:
		return "look at what changed and approve it, or put it back.", "sudo gc-context approve"
	case !now.Before(h.end()):
		return "look at your files again and approve them.", "sudo gc-context approve"
	case !h.Scheduled:
		return "start the schedule that renews the approval.", "sudo systemctl start " + timer
	case !h.InForce:
		return "approve again. If that does not help, look at the log.", "sudo gc-context approve"
	case h.end().Sub(now) < soon:
		return "the approval ends soon. Look at your files again and approve them.", "sudo gc-context approve"
	case h.Backup.IsZero():
		return "save a first backup.", "sudo gc-context help backup"
	case h.RootKey:
		return "move the root key to a USB drive.", "sudo gc-context help root-key"
	case now.Sub(h.Backup) > oldBackup:
		return "save a new backup. The last one is more than 30 days old.", "sudo gc-context help backup"
	}
	return "", ""
}

// When says a moment the way a person would.
func When(t, now time.Time) string {
	t = t.In(now.Location())
	day := func(x time.Time) string { return x.Format("2006-01-02") }
	switch {
	case day(t) == day(now):
		return "today " + t.Format("15:04")
	case day(t) == day(now.AddDate(0, 0, -1)):
		return "yesterday " + t.Format("15:04")
	case t.Year() == now.Year():
		return t.Format("January 2 at 15:04")
	}
	return t.Format("January 2, 2006 at 15:04")
}

// Day says only the date. The year is left out when it is clear.
func Day(t, now time.Time) string {
	t = t.In(now.Location())
	if d := t.Sub(now); d > -180*24*time.Hour && d < 180*24*time.Hour {
		return t.Format("January 2")
	}
	return t.Format("January 2, 2006")
}

func names(all []string) string {
	const most = 5
	var out []string
	for i, x := range all {
		if i == most {
			return strings.Join(out, ", ") + fmt.Sprintf(" and %d more", len(all)-i)
		}
		out = append(out, suspect.Plain(x))
	}
	return strings.Join(out, ", ")
}

// Print shows the overview. Color only repeats what the words say.
func (h Health) Print(w io.Writer, now time.Time, color bool) error {
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	good, bad := func(s string) string { return paint("32", s) }, func(s string) string { return paint("1;33", s) }
	var b strings.Builder
	line := func(name, text string) { fmt.Fprintf(&b, "  %-14s%s\n", name, text) }
	zone, _ := now.Zone()
	fmt.Fprintf(&b, "%s\nLab, for made-up files only. Times are %s.\n\n", paint("1", "GoreeCloud Context"), zone)
	if !h.SetUp {
		line("Set up", bad("no"))
	} else {
		if h.Interrupted {
			line("Update", bad("cut off halfway"))
		}
		switch {
		case !h.Running:
			line("Running", bad("no"))
		case h.Since.IsZero():
			line("Running", good("yes"))
		default:
			line("Running", good("yes")+", since "+When(h.Since, now))
		}
		switch at := When(h.Approved, now); {
		case h.Approved.IsZero():
			line("Approved", bad("not yet")+", so nothing is answered")
		case !now.Before(h.end()):
			line("Approved", bad("ended")+" on "+Day(h.end(), now)+", 30 days after your last look")
		case len(h.Differ) > 0 || h.Rules:
			line("Approved", bad("stopped")+", because something changed")
		case !h.Running:
			line("Approved", at+", and waits for Context to run")
		case h.Link.Trouble != "" && (!h.Link.Away || !h.InForce):
			line("Approved", at+", but "+bad("paused")+" because of GoreeCloud Drive")
		case !h.InForce:
			line("Approved", at+", but "+bad("not in force now"))
		case !h.Scheduled:
			line("Approved", at+", but it "+bad("does not renew itself"))
		default:
			line("Approved", good(at)+", renews itself until "+Day(h.end(), now))
		}
		switch {
		case h.Unread != "":
			line("Files", bad("cannot be checked")+": "+h.Unread)
		case h.Approved.IsZero():
			line("Files", fmt.Sprint(h.Files))
		case len(h.Differ) > 0:
			line("Files", fmt.Sprintf("%d. %s since you approved: %s", h.Files, bad("Different"), names(h.Differ)))
		case h.Rules:
			line("Files", fmt.Sprintf("%d, unchanged, but the policy is %s", h.Files, bad("different")))
		default:
			line("Files", fmt.Sprintf("%d, unchanged since you approved them", h.Files))
		}
		if l := h.Link; l.Connected {
			last := "never checked"
			if !l.Checked.IsZero() {
				last = "last checked " + When(l.Checked, now)
			}
			switch {
			case !l.Scheduled:
				line("From Drive", bad("not looked at any more")+", "+last)
			case l.Away:
				line("From Drive", bad("no answer")+", "+last)
			case l.Trouble != "":
				line("From Drive", bad("stopped")+", "+last+".\n                "+l.Trouble)
			case !l.well(now):
				line("From Drive", bad("not checked lately")+", "+last)
			default:
				line("From Drive", good("yes")+", "+last)
			}
		}
		if h.Backup.IsZero() {
			line("Last backup", "none made with this version")
		} else {
			line("Last backup", When(h.Backup, now))
		}
	}
	if what, command := h.Next(now); what != "" {
		fmt.Fprintf(&b, "\nNext: %s\n      %s\n", what, paint("36", command))
	} else {
		b.WriteString("\nThere is nothing to do.\n")
	}
	_, e := io.WriteString(w, b.String())
	return e
}

// lastApproval reads when a person last approved, and the checksum of each path
// at that time.
func (m *Machine) lastApproval() (int64, map[string]string) {
	raw, _, e := readSome(outside(m.at(base+"/issuer/approved.json")), maxSaved)
	if e != nil {
		return 0, nil
	}
	var a struct {
		At     int64 `json:"approved_at"`
		Policy struct {
			Files []struct{ ID, Path string }
		}
		Files map[string]struct{ SHA256 string }
	}
	if json.Unmarshal(raw, &a) != nil {
		return 0, nil
	}
	sums := map[string]string{}
	for _, f := range a.Policy.Files {
		sums[f.Path] = a.Files[f.ID].SHA256
	}
	return a.At, sums
}

// Review returns what an approval would cover, for a person to read, and the
// code that stands for exactly that.
func (m *Machine) Review(ctx context.Context, color bool) (text, code string, err error) {
	if !m.Exists() {
		return "", "", errNotSetUp
	}
	if m.ping() != nil {
		return "", "", errStopped
	}
	if e := m.refresh(ctx); e != nil {
		return "", "", fmt.Errorf("nothing can be approved now: %w", e)
	}
	args := []string{"review", "-home", base + "/issuer", "-policy", policy}
	if color {
		args = append(args, "-color")
	}
	out, e := m.as(ctx, issuer, args...)
	if e != nil {
		return "", "", fmt.Errorf("the files cannot be shown: %w", e)
	}
	// Only the last line counts. A file cannot write one: its lines are quoted.
	text = strings.TrimSuffix(out, "\n")
	i := strings.LastIndexByte(text, '\n') + 1
	code, ok := strings.CutPrefix(text[i:], "Review code: ")
	if !ok || len(code) != 64 || strings.Trim(code, "0123456789abcdef") != "" {
		return "", "", errors.New("the files cannot be shown: the answer is not complete")
	}
	return text[:i], code, nil
}

var errNotSetUp = errors.New("Context is not set up here. Set it up with: sudo gc-context setup")

// Approve approves exactly what Review showed.
func (m *Machine) Approve(ctx context.Context, code string) error {
	_, e := m.as(ctx, issuer, "issue", "-home", base+"/issuer", "-keys", keysOf("issuer"), "-policy", policy, "-reviewed", code)
	return e
}

// Ask asks as the agent, for use on this machine. It also returns the answer as
// the lab command wrote it.
func (m *Machine) Ask(ctx context.Context, question string) (compiler.Package, string, error) {
	var none compiler.Package
	if !m.Exists() {
		return none, "", errNotSetUp
	}
	if m.ping() != nil {
		return none, "", errStopped
	}
	out, e := m.as(ctx, agent, "ask", "-home", base+"/agent", "-agent-key-file", keysOf("agent")+"/agent.key", "-destination", "local", "-question="+question)
	if e != nil {
		if strings.Contains(e.Error(), "refused the request") {
			return none, "", ErrNoAnswer
		}
		return none, "", e
	}
	var p compiler.Package
	if e = json.Unmarshal([]byte(out), &p); e != nil {
		return none, "", errors.New("the answer cannot be read")
	}
	return p, out, nil
}
