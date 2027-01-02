//go:build linux

package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/GoreeCloud/context/internal/lab"
	"github.com/GoreeCloud/context/internal/suspect"
)

// Connecting lets one more job bring approved files from GoreeCloud Drive. It is
// not part of a new setup: a machine that does not use Drive has neither the
// account nor a job that may use the network.
//
// The secret is readable by an administrator only. The service manager hands it,
// the policy and the description of the Drive to that one job each time it runs.
// The job sees the folder for its copies and nothing else of Context.
const (
	fetcher     = "gc-context-drive"
	driveHome   = base + "/drive"
	driveConf   = driveHome + "/source.json"
	driveSecret = driveHome + "/secret"
	driveDesk   = driveHome + "/copies" // Where the job finds the folder below.
	driveFiles  = files + "/" + lab.Drive
	driveUnit   = "gc-context-drive.service"
	driveTimer  = "gc-context-drive.timer"
)

func driveUnits() map[string]string {
	const about = "Documentation=https://github.com/GoreeCloud/context\n"
	return map[string]string{
		driveUnit: `[Unit]
Description=Bring approved files from GoreeCloud Drive to GoreeCloud Context
` + about + `After=network-online.target
# Approving starts it too, and that may happen several times in a row.
StartLimitIntervalSec=0

[Service]
Type=oneshot
User=` + fetcher + `
LoadCredential=source:` + driveConf + `
LoadCredential=secret:` + driveSecret + `
LoadCredential=policy:` + policy + `
BindPaths=` + driveFiles + `:` + driveDesk + `
ExecStart=` + program + ` lab fetch -source ${CREDENTIALS_DIRECTORY}/source -secret ${CREDENTIALS_DIRECTORY}/secret -policy ${CREDENTIALS_DIRECTORY}/policy -to ` + driveDesk + `
TimeoutStartSec=55
` + confine(true, driveDesk, base+"/service", base+"/root", keysOf("root"), base+"/issuer", keysOf("issuer"), base+"/agent", keysOf("agent"), conf),
		driveTimer: `[Unit]
Description=Bring approved files from GoreeCloud Drive every minute
` + about + `
[Timer]
OnActiveSec=1
OnCalendar=*:*:00
AccuracySec=5

[Install]
WantedBy=timers.target
`,
	}
}

// unitText is the service file of this version, for a setup with or without Drive.
func unitText(name string) string { return unitFiles()[name] + driveUnits()[name] }

// remotely reports whether connecting makes this thing.
func remotely(x made) bool {
	switch x.Kind {
	case "user":
		return x.Name == fetcher
	case "folder":
		return x.Name == driveHome || x.Name == driveDesk || x.Name == driveFiles
	case "file":
		_, unit := driveUnits()[strings.TrimPrefix(x.Name, units+"/")]
		return x.Name == driveConf || x.Name == driveSecret || unit && strings.HasPrefix(x.Name, units+"/")
	}
	return false
}

func (l log) connected() bool { return slices.ContainsFunc(l.Made, remotely) }

// listed returns the names in the policy whose files come from Drive.
func (m *Machine) listed() []string {
	p, e := lab.LoadPolicy(m.at(policy))
	if e != nil {
		return nil
	}
	var out []string
	for _, f := range p.Files {
		if strings.HasPrefix(f.Path, lab.Drive+"/") {
			out = append(out, f.ID)
		}
	}
	return out
}

// CanConnect says whether Connect could start, before anybody is asked anything.
func (m *Machine) CanConnect() error { return m.canConnect() }

// PlanConnect says what Connect would do. name is what its owner calls the
// folder, if that is known.
func (m *Machine) PlanConnect(r lab.Remote, name string) (string, error) {
	if e := m.canConnect(); e != nil {
		return "", e
	}
	what := "one folder, " + suspect.Plain(r.Folder)
	if name != "" {
		what = fmt.Sprintf("one folder, \"%s\"", suspect.Plain(name))
	}
	if r.Folder == "" {
		what = "THE WHOLE DRIVE " + suspect.Plain(r.Space)
	}
	secret := "secret"
	if r.Issuer != "" {
		secret = "key"
	}
	return fmt.Sprintf(`This lets Context read files from GoreeCloud Drive. It never writes there.

  Drive:    %s
  Sign-in:  %s
  Account:  %s
  Reads:    %s

Once a minute it brings the files that your policy lists, and no others. It adds
an account that nobody can log in to, %s, for that one job. Only this
job may use the network. The %s is kept in %s,
which only an administrator can read. "gc-context lab disconnect" takes all of it
away again, with the copies.
`, suspect.Plain(r.Drive), suspect.Plain(r.SignIn), suspect.Plain(r.Client), what, fetcher, secret, driveSecret), nil
}

func (m *Machine) canConnect() error {
	if !m.Exists() {
		return errNotSetUp
	}
	if e := m.load(); e != nil {
		return e
	}
	if m.log.Update != nil {
		return errors.New("an update was cut off; finish it first, with update or update -back")
	}
	if m.log.connected() {
		return errors.New("Context is connected to a Drive already, or was while something was cut off. Run disconnect first; nothing was changed")
	}
	for _, p := range []string{driveHome, driveFiles, units + "/" + driveUnit, units + "/" + driveTimer} {
		if m.exists(p) {
			return fmt.Errorf("%s already exists and was not made by this command; nothing was changed", p)
		}
	}
	for _, kind := range []string{"user", "group"} {
		if _, ok := m.id(kind, fetcher); ok {
			return fmt.Errorf("the %s %s already exists; nothing was changed", kind, fetcher)
		}
	}
	return nil
}

// Connect lets Context read from a Drive. If anything fails, also the first look
// into the Drive, all of it is taken away again.
func (m *Machine) Connect(ctx context.Context, r lab.Remote, secret string) (text string, err error) {
	if _, e := r.Open(secret); e != nil {
		return "", fmt.Errorf("%w; nothing was changed", e)
	}
	conf, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return "", e
	}
	free, e := m.lock()
	if e != nil {
		return "", e
	}
	defer free()
	if e := m.canConnect(); e != nil {
		return "", e
	}
	defer func() {
		if err == nil {
			return
		}
		if e := m.unmake(context.WithoutCancel(ctx)); e != nil {
			err = fmt.Errorf("%w\nSome of it could not be undone: %v\nRun disconnect to try again", err, e)
		} else {
			err = fmt.Errorf("%w\nEverything was undone", err)
		}
	}()
	if e := m.create(ctx, "user", fetcher, "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--comment", "GoreeCloud Context files from Drive", fetcher); e != nil {
		return "", fmt.Errorf("the account cannot be made: %w", e)
	}
	uid, _ := m.id("user", fetcher)
	gid, _ := m.id("group", readers)
	for _, d := range []struct {
		path     string
		uid, gid int
		mode     os.FileMode
	}{{driveHome, 0, 0, 0711}, {driveDesk, 0, 0, 0711},
		// The copies belong to the job. The group lets the service and the issuer
		// read them, and new files take it over.
		{driveFiles, uid, gid, 0750 | os.ModeSetgid}} {
		if e := errors.Join(m.making(made{Kind: "folder", Name: d.path}), m.touch(d.path), os.Mkdir(m.at(d.path), 0700), m.own(m.at(d.path), d.uid, d.gid), os.Chmod(m.at(d.path), d.mode)); e != nil {
			return "", fmt.Errorf("a folder cannot be made: %w", e)
		}
	}
	// The secret leaves no trace of itself in the setup record.
	for _, f := range []struct {
		x    made
		data []byte
		mode os.FileMode
	}{{made{Kind: "file", Name: driveConf}, conf, 0600}, {made{Kind: "file", Name: driveSecret}, []byte(secret + "\n"), 0600},
		{made{Kind: "file", Name: units + "/" + driveUnit, Sum: sum([]byte(unitText(driveUnit)))}, []byte(unitText(driveUnit)), 0644},
		{made{Kind: "file", Name: units + "/" + driveTimer, Sum: sum([]byte(unitText(driveTimer)))}, []byte(unitText(driveTimer)), 0644}} {
		if e := errors.Join(m.making(f.x), m.put(f.x.Name, f.data, f.mode)); e != nil {
			return "", fmt.Errorf("a file cannot be written: %w", e)
		}
	}
	if e := m.run(ctx, "systemctl", "daemon-reload"); e != nil {
		return "", fmt.Errorf("the service manager did not accept the service files: %w", e)
	}
	// The job fails when anything is not well, so what counts is what it wrote.
	started := m.run(ctx, "systemctl", "start", driveUnit)
	c, e := lab.ReadChecked(m.at(files))
	switch {
	case e != nil:
		return "", errors.Join(errors.New("the first look into the Drive did not work. The reason is in the log: sudo journalctl -u gc-context-drive -n 20"), started)
	case c.State == lab.FetchAway, c.State == lab.FetchSignIn, c.State != lab.FetchOK && c.File == "":
		return "", errors.New(trouble(c))
	}
	if e := m.run(ctx, "systemctl", "enable", "--now", driveTimer); e != nil {
		return "", fmt.Errorf("the schedule did not start: %w", e)
	}
	m.settle()
	if e := ctx.Err(); e != nil {
		return "", e
	}
	text = "Context is connected to GoreeCloud Drive. The sign-in works, and the folder can be read.\n"
	if c.State != lab.FetchOK {
		text += "\nBut " + trouble(c) + ".\n"
	}
	if len(m.listed()) == 0 {
		text += `
Nothing is brought yet. To use a file from Drive:

1. List it in ` + policy + `, with a path that starts with "` + lab.Drive + `/".
   For "Trips/Oslo.md" in that folder, the path is "` + lab.Drive + `/Trips/Oslo.md".
2. Look at it and approve it:
   ` + approveCommand + `
`
	}
	return text, nil
}

// trouble says what went wrong in the last round, for a person.
func trouble(c lab.Checked) string {
	file := "one of the files"
	if c.File != "" {
		file = fmt.Sprintf("the file %s", suspect.Plain(c.File))
	}
	switch c.State {
	case lab.FetchSignIn:
		return "GoreeCloud Drive or Identity refused the sign-in. The account may be switched off, or its secret or key may be wrong or old"
	case lab.FetchDenied:
		if c.File == "" {
			return "GoreeCloud Drive does not let this account open the folder. It may not be shared with it any more"
		}
		return file + " is not there any more, or it is not shared with this account"
	case lab.FetchUnusable:
		return file + " cannot be used. It is empty, not plain text, or larger than 1 MB"
	case lab.FetchTooMuch:
		return "all files from GoreeCloud Drive together are larger than 8 MB"
	}
	return "GoreeCloud Drive or Identity does not answer"
}

// Disconnect takes away what Connect made, with the secret and the copies.
func (m *Machine) Disconnect(ctx context.Context) (string, error) {
	free, e := m.lock()
	if e != nil {
		return "", e
	}
	defer free()
	if e = m.load(); e != nil {
		return "", e
	}
	if !m.log.connected() {
		return "", errors.New("Context is not connected to a Drive; nothing was changed")
	}
	if m.log.Update != nil {
		return "", errors.New("an update was cut off; finish it first, with update or update -back")
	}
	n := m.listed()
	if e = m.unmake(ctx); e != nil {
		return "", fmt.Errorf("%w\nRun this again to finish", e)
	}
	text := "Context is not connected to GoreeCloud Drive any more. The secret and the copies are deleted here. Switch the account off in Identity too, if you do not need it.\n"
	if len(n) > 0 {
		text += "\nThe policy still lists files from Drive: " + names(n) + ". Until you take them out of " + policy + " and approve again, Context answers nothing.\n"
	}
	return text, nil
}

// unmake undoes Connect, however far it came. The record keeps everything until
// all of it is gone, so it can be repeated.
func (m *Machine) unmake(ctx context.Context) error {
	var mine, rest []made
	for _, x := range m.log.Made {
		if remotely(x) {
			mine = append(mine, x)
		} else {
			rest = append(rest, x)
		}
	}
	there, e := m.halt(ctx, mine)
	if e != nil {
		return e
	}
	if e = m.idle(mine); e != nil {
		return e
	}
	var bad []error
	for _, x := range slices.Backward(mine) {
		bad = append(bad, m.erase(ctx, x))
	}
	if there {
		bad = append(bad, m.run(ctx, "systemctl", "daemon-reload"))
	}
	if e = errors.Join(bad...); e != nil {
		return e
	}
	m.sync(driveFiles)
	m.settle()
	m.log.Made = rest
	return m.save()
}

// Link is how the connection to Drive is.
type Link struct {
	Connected bool
	Scheduled bool
	Checked   time.Time // When all files were last seen in Drive.
	Trouble   string    // Empty when the last round went well.
	Away      bool      // The trouble may end by itself.
}

func (l Link) well(now time.Time) bool {
	return !l.Connected || l.Scheduled && l.Trouble == "" && now.Sub(l.Checked) < 3*time.Minute
}

func (m *Machine) link(ctx context.Context) Link {
	l := Link{Connected: m.log.connected()}
	if !l.Connected {
		return l
	}
	l.Scheduled = m.active(ctx, driveTimer)
	c, e := lab.ReadChecked(m.at(files))
	if e != nil {
		l.Trouble = e.Error()
		return l
	}
	if c.At > 0 {
		l.Checked = time.Unix(c.At, 0)
	}
	if c.State != lab.FetchOK {
		l.Trouble, l.Away = trouble(c), c.State == lab.FetchAway
	}
	return l
}

// refresh looks into Drive now, so that a person approves what is there now.
func (m *Machine) refresh(ctx context.Context) error {
	if e := m.load(); e != nil || !m.log.connected() {
		return e
	}
	e := m.run(ctx, "systemctl", "start", driveUnit)
	if l := m.link(ctx); l.Trouble != "" {
		return errors.New(l.Trouble)
	}
	if e != nil {
		return fmt.Errorf("the files in GoreeCloud Drive cannot be checked: %w", e)
	}
	return nil
}

// sameLink reports whether an earlier setup record has the same connection.
func (l log) sameLink(o log) bool {
	pick := func(l log) []made {
		var out []made
		for _, x := range l.Made {
			if remotely(x) {
				x.Sum = ""
				out = append(out, x)
			}
		}
		return out
	}
	return slices.Equal(pick(l), pick(o))
}
