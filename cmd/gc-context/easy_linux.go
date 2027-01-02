//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/setup"
	"github.com/GoreeCloud/context/internal/suspect"
)

const easyHelp = `GoreeCloud Context
Your knowledge. Every intelligence.

Context gives an AI the files that you allow, and nothing else.
This is a lab version: use made-up files only.

  sudo gc-context setup      set it up, step by step
  sudo gc-context status     is everything well, and what is next?
  sudo gc-context approve    look at your files and approve them
  sudo gc-context ask "When is the trip?"
  sudo gc-context connect    also read files from GoreeCloud Drive

Help with one thing: gc-context help TOPIC
  files, drive, approve, ask, backup, root-key, update, remove

Everything else: gc-context lab
`

var topics = map[string]string{
	"files": `Your files

1. Put them in /var/lib/gc-context/files.
2. List each one in /etc/gc-context/policy.json. That file says who may get it.
3. Look at them and approve them:
   sudo gc-context approve

A file can have up to 1 MB. For a long document of rules, add "by_section": true
to its line, and name the sections that must always go along by their headings:
   "always": ["10. Privacy", "Backups"]
They are never cut. The others go along when the question matches them.

A file that is not in the policy is never given to anyone. After you change a
file or the policy, Context stops answering until you approve again.
`,
	"drive": `Files from GoreeCloud Drive

Context can read files from GoreeCloud Drive too. It never writes there.

1. In Identity, make an account for programs, only for Context.
2. In Drive, share one folder with it, for viewing only.
3. Connect, step by step. You need the address of your Drive, the name of the
   account, and its key or secret:
   sudo gc-context connect
4. List files in /etc/gc-context/policy.json with a path that starts with
   "drive/", for example "drive/Trips/Oslo.md". Then approve them:
   sudo gc-context approve

Once a minute Context looks whether the files are still the same. If you change
one, it stops answering until you approve again. If Drive does not answer for five
minutes, it stops too, because its copies could be out of date, and goes on by
itself later.

Is it well?    sudo gc-context status
What went on?  sudo journalctl -u gc-context-drive -n 20
End it:        sudo gc-context lab disconnect
`,
	"approve": `Approving

   sudo gc-context approve

It shows every file that is new or changed, then asks. Read the new lines before
you type yes: an AI can be misled by text inside a file that you approved.

An approval renews itself for 30 days while nothing changes. After that you look
again.
`,
	"ask": `Asking

   sudo gc-context ask "When is the trip?"

This shows what an AI on this machine would get for that question. It is not an
answer in words; the AI makes that from it.

The search finds words, not meanings. If nothing is found, try a word that stands
in the file. Without a question you get whole files, up to the size limit.
`,
	"backup": `Backups

   sudo gc-context lab backup -to /path/to/drive/context.backup -key /path/to/usb/backup.key

One encrypted file with your files and the policy. The first time, it also makes
the key. Keep the two apart, and both away from this machine's own drive.

Check one:   gc-context lab backup -check FILE -key KEYFILE
Restore it, on a machine without Context:
   sudo ./gc-context lab restore -from FILE -key KEYFILE
`,
	"root-key": `The root key

Whoever holds this key decides which other keys count. Context needs it only to
change keys, so it is safer on a USB drive. Replace /path/to/usb with yours:

   sudo cp /var/lib/gc-context/root-keys/root.key /path/to/usb/
   sudo cmp /var/lib/gc-context/root-keys/root.key /path/to/usb/root.key && sudo rm /var/lib/gc-context/root-keys/root.key

The second command deletes it here only if the copy is the same. Without this
file, keys can never be changed again, so make a second copy too.
`,
	"update": `Updates

Get the new program and let that file do the work:

   sudo ./gc-context lab update -plan
   sudo ./gc-context lab update

Your keys, approval, policy and files stay. If the new version does not work, the
earlier one comes back by itself. To go back later:

   sudo gc-context lab update -back
`,
	"remove": `Removing Context

   sudo gc-context lab remove

It asks first. The keys are deleted for good. Files that you added or changed are
kept, and it lists them.
`,
}

// machine is replaced by tests.
var machine = setup.Real

func easy(name string) bool {
	switch name {
	case "setup", "status", "approve", "ask", "connect", "help", "-h", "-help", "--help":
		return true
	}
	return false
}

func easyCommand(args []string, in io.Reader, out, notes io.Writer) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	name, rest := args[0], args[1:]
	if strings.HasPrefix(name, "-") || name == "help" {
		return help(rest, out)
	}
	f := flag.NewFlagSet("gc-context "+name, flag.ContinueOnError)
	f.SetOutput(out)
	raw := new(bool)
	if name == "ask" {
		raw = f.Bool("json", false, "print the answer as Context wrote it")
	}
	ca := new(string)
	if name == "connect" {
		ca = f.String("ca", "", "file with your own certificate authority, if you use one")
	}
	if e := f.Parse(rest); e != nil {
		return e
	}
	if name != "ask" && f.NArg() != 0 {
		return errors.New("unexpected extra arguments")
	}
	question := strings.Join(f.Args(), " ")
	if !compiler.ValidQuestion(question) {
		return fmt.Errorf("a question must be ordinary text of at most %d bytes", compiler.MaxQuestion)
	}
	m, e := machine()
	if e != nil {
		return e
	}
	switch name {
	case "setup":
		return guide(ctx, m, in, notes)
	case "status":
		h, e := m.Health(ctx, time.Now())
		if e != nil {
			return e
		}
		return h.Print(out, time.Now(), colorful(out))
	case "approve":
		return approve(ctx, m, in, notes)
	case "connect":
		return connect(ctx, m, in, notes, *ca)
	}
	p, text, e := m.Ask(ctx, question)
	if e != nil {
		return e
	}
	if *raw {
		_, e = io.WriteString(out, text)
		return e
	}
	return printAnswer(out, p, question != "")
}

func help(args []string, out io.Writer) error {
	text := easyHelp
	if len(args) == 1 {
		var ok bool
		if text, ok = topics[args[0]]; !ok {
			return errors.New("there is no help with that name. Topics: files, drive, approve, ask, backup, root-key, update, remove")
		}
	} else if len(args) > 1 {
		return errors.New("one topic at a time")
	}
	_, e := io.WriteString(out, text)
	return e
}

// approve shows what is new and asks. The yes is asked here, by the program that
// the person started, and stands for exactly what was shown.
func approve(ctx context.Context, m *setup.Machine, in io.Reader, notes io.Writer) error {
	text, code, e := m.Review(ctx, colorful(notes))
	if e != nil {
		return e
	}
	if e = askYes(ctx, in, notes, errNotApproved, "a script can use lab review, then lab issue with -reviewed CODE", "approve exactly this", func() error { _, e := io.WriteString(notes, text); return e }); e != nil {
		return e
	}
	if e = m.Approve(ctx, code); e != nil {
		return fmt.Errorf("nothing was approved: %w", e)
	}
	now := time.Now()
	h, e := m.Health(ctx, now)
	if e != nil {
		return e
	}
	if !h.InForce {
		return errors.New("it was approved, but Context does not use it yet. To see why: sudo gc-context status")
	}
	fmt.Fprintf(notes, "\nApproved. It renews itself until %s, as long as nothing changes.\n", setup.Day(h.Approved.Add(30*24*time.Hour), now))
	return nil
}

// printAnswer shows what an AI would get. Text from files is quoted and cannot
// control the terminal.
func printAnswer(out io.Writer, p compiler.Package, asked bool) error {
	var files, rules strings.Builder
	for _, x := range p.Entries {
		quote := func(b *strings.Builder) {
			for _, l := range strings.Split(strings.TrimRight(x.Content, "\r\n"), "\n") {
				b.WriteString(strings.TrimRight("  | "+suspect.Plain(strings.ReplaceAll(strings.TrimSuffix(l, "\r"), "\t", "    ")), " ") + "\n")
			}
			b.WriteString("\n")
		}
		id := suspect.Plain(x.ID)
		switch {
		case x.Kind == "instruction":
			switch {
			case x.Lines == nil:
				fmt.Fprintf(&rules, "Rule that always goes along: %s\n", id)
			case x.Section == "":
				fmt.Fprintf(&rules, "Rules from %s, the beginning:\n", id)
			default:
				fmt.Fprintf(&rules, "Rules from %s, \"%s\":\n", id, suspect.Plain(x.Section))
			}
			quote(&rules)
		case x.Lines == nil:
			fmt.Fprintf(&files, "From %s, the whole file:\n", id)
			quote(&files)
		case x.Lines.First == x.Lines.Last:
			fmt.Fprintf(&files, "From %s, line %d of %d:\n", id, x.Lines.First, x.Lines.Of)
			quote(&files)
		default:
			fmt.Fprintf(&files, "From %s, lines %d to %d of %d:\n", id, x.Lines.First, x.Lines.Last, x.Lines.Of)
			quote(&files)
		}
	}
	text := files.String()
	if text == "" {
		if text = "There are no files for this.\n\n"; asked {
			text = "Nothing in your approved files matches. The search finds words, not meanings.\nTip: try a word that stands in the file.\n\n"
		}
	}
	if p.OmittedForBudget > 0 {
		text += fmt.Sprintf("%d more did not fit the size limit.\n\n", p.OmittedForBudget)
	}
	after := ""
	if p.RulesLeftOut > 0 {
		after += fmt.Sprintf("%d more parts of your rules match too, but are left out. The AI is told so.\n\n", p.RulesLeftOut)
	}
	if p.MoreRules > 0 {
		after += fmt.Sprintf("%d more parts of your rules did not match the question.\n\n", p.MoreRules)
	}
	_, e := io.WriteString(out, strings.TrimSuffix(text+rules.String()+after, "\n"))
	return e
}

var errLater = errors.New("stopped. Run the same command again to go on from here")

// guide leads through the first use. It looks at what is done already, so it can
// be stopped at any point and started again.
func guide(ctx context.Context, m *setup.Machine, in io.Reader, notes io.Writer) error {
	bold := func(s string) string {
		if colorful(notes) {
			return "\x1b[1m" + s + "\x1b[0m"
		}
		return s
	}
	say := func(format string, a ...any) { fmt.Fprintf(notes, format+"\n", a...) }
	for _, x := range []any{in, notes} {
		if f, ok := x.(*os.File); ok && !terminal(f) {
			return errors.New("the guided setup needs a terminal. A script can use: gc-context lab install -yes")
		}
	}
	h, e := m.Health(ctx, time.Now())
	if e != nil {
		return e
	}
	if h.Well(time.Now()) && !h.Backup.IsZero() {
		say("Context is set up already.\n")
		return h.Print(notes, time.Now(), colorful(notes))
	}
	step := func(n int, title string) { say("\n%s\n", bold(fmt.Sprintf("%d of 4  %s", n, title))) }
	say("%s\nYour knowledge. Every intelligence.\n", bold("GoreeCloud Context"))
	say("Context gives an AI the files that you allow, and nothing else.\nThis is a lab version: use made-up files only.\n")
	say("There are four short steps. You can stop at any point. Run this again, and it\ngoes on from there.")

	step(1, "Install")
	if h.SetUp {
		say("Done already.")
	} else {
		say("This makes a service that starts with this machine, a folder for your files,\nand four accounts that nobody can log in to. It opens no network port, and one\ncommand takes all of it away again.\n\nThe full list: %s lab install -plan", suspect.Plain(os.Args[0]))
		if e := askYes(ctx, in, notes, errLater, "a script can use lab install -yes", "install it", func() error { return nil }); e != nil {
			return e
		}
		if e := m.Install(ctx, time.Now()); e != nil {
			return e
		}
		say("\nInstalled, and running.")
	}

	step(2, "Look and approve")
	if h, e = m.Health(ctx, time.Now()); e != nil {
		return e
	}
	if h.Well(time.Now()) {
		say("Done already.")
	} else {
		say("Context answers only from files that a person has read and approved. Two made-up\nfiles are there to start with. This is what an AI could get:\n")
		if e := approve(ctx, m, in, notes); e != nil {
			if errors.Is(e, errNotApproved) {
				return fmt.Errorf("%w. Run the same command again to go on from here", e)
			}
			return e
		}
	}

	step(3, "Ask")
	const question = "What is the status?"
	say("This is what an AI gets for the question %q:\n", question)
	p, _, e := m.Ask(ctx, question)
	if e != nil {
		return e
	}
	if e := printAnswer(notes, p, true); e != nil {
		return e
	}
	say("\nAsk your own: sudo gc-context ask \"...\"")

	step(4, "Save a backup")
	if h.Backup.IsZero() {
		if e := guideBackup(ctx, m, in, notes, say); e != nil {
			return e
		}
	} else {
		say("Done already.")
	}

	say("\n%s\n", bold("Context is ready."))
	now := time.Now()
	if h, e = m.Health(ctx, now); e != nil {
		return e
	}
	if e = h.Print(notes, now, colorful(notes)); e != nil {
		return e
	}
	say("\nHelp at any time: gc-context help")
	return nil
}

func guideBackup(ctx context.Context, m *setup.Machine, in io.Reader, notes io.Writer, say func(string, ...any)) error {
	say("One encrypted file with your files and the policy. Your private keys are never in\nit. Put it on another drive, and its key somewhere else, such as a USB drive.\nPress Enter without a path to skip this.")
	path := func(what string) (string, error) {
		for range 3 {
			s, e := askLine(ctx, in, notes, errLater, "a script can use lab backup", "\n"+what+", as a full path: ")
			if s = strings.TrimSpace(s); e != nil || s == "" {
				return "", e
			}
			if filepath.IsAbs(s) {
				return s, nil
			}
			say("A full path starts with /, for example /media/usb/context.backup.")
		}
		return "", nil
	}
	for {
		to, e := path("New file for the backup")
		if e != nil {
			return e
		}
		key := ""
		if to != "" {
			if key, e = path("File for its key"); e != nil {
				return e
			}
		}
		if to == "" || key == "" {
			say("\nSkipped. You can do it later: gc-context help backup")
			return nil
		}
		text, e := m.Save(to, key, time.Now())
		if e == nil {
			say("\n%s", strings.TrimSuffix(text, "\n"))
			return nil
		}
		say("\n%s. Try again, or press Enter to skip.", strings.TrimSuffix(suspect.Plain(e.Error()), "."))
	}
}
