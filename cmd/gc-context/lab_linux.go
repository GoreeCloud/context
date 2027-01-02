//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/lab"
	"github.com/GoreeCloud/context/internal/setup"
)

const labUsage = `usage: gc-context lab COMMAND [options]

  demo      run every step once with made-up files, then delete them
  init      create keys and trust state in a new home folder
  review    show what an approval would cover, what changed, and warnings
  issue     show the same, ask for a yes, then publish a signed catalog
  serve     answer requests on a private local socket (no network port)
  ask       ask the running service as the lab's agent
  mcp       let a local AI program ask, using MCP 2026-07-28 on stdin and stdout
  rotate    add a new key for a role; the old one keeps working
  retire    revoke and delete the older keys of a role
  status    show key and catalog state

For a machine with systemd, as an administrator:

  install   make accounts and folders, and start the service now and at boot
  update    replace the installed program with this one, keeping keys and files
  backup    save the files and the policy in one encrypted file, or check one
  restore   set Context up on an empty machine with the files of a backup
  remove    stop it and take away everything that install made
  renew     extend the last approval while nothing changed; install schedules it

  connect     also read files from GoreeCloud Drive, never write there
  disconnect  stop that, and delete the secret and the copies
  fetch       bring the files that the policy lists; connect schedules it

For running each job under its own account by hand:

  split     move the root, issuer or agent keys into a folder of their own
  newkey    make a new key in the issuer's or agent's folder, and a request for it
  approve   trust a requested key, in the root's folder
  deliver   send the root's key list to the service again
  forget    delete a retired private key in the issuer's or agent's folder
  pin       in the agent's folder: trust the root key that the service has now

Lab mode keeps every key on one machine, under one account. Do not use it for real family data.
Run "gc-context lab COMMAND -h" for options.`

// labCommand writes results to out, and anything meant for a person who is asked
// to decide something to notes.
func labCommand(args []string, in io.Reader, out, notes io.Writer) error {
	if len(args) == 0 {
		return errors.New(labUsage)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	name := args[0]
	f := flag.NewFlagSet("gc-context lab "+name, flag.ContinueOnError)
	f.SetOutput(out)
	if name == "mcp" {
		f.SetOutput(notes) // Only MCP messages may appear on stdout.
	}
	home := f.String("home", "", "lab home folder")
	show := func(v any) error {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		return e.Encode(v)
	}
	// A change can be saved and still end in an error, for example when it did
	// not reach the service. Its key IDs are needed afterwards.
	showChange := func(c lab.Change, e error) error {
		if c.Version > 0 {
			if se := show(c); e == nil {
				return se
			}
		}
		return e
	}
	parse := func() error {
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if f.NArg() != 0 {
			return errors.New("unexpected extra arguments")
		}
		return nil
	}
	open := func() (*lab.Home, error) {
		if e := parse(); e != nil {
			return nil, e
		}
		if *home == "" {
			return nil, errors.New("-home is required")
		}
		return lab.Open(*home)
	}
	noHome := func() error {
		if e := parse(); e != nil {
			return e
		}
		if *home != "" {
			return errors.New("-home is not used here; the folders are fixed")
		}
		return nil
	}
	keysFlag := func(help string) *string { return f.String("keys", "", help) }
	agentFlag := func() *string {
		return f.String("agent-key-file", "", "the agent's key file, agent.key in the keys folder")
	}
	switch name {
	case "demo":
		if e := parse(); e != nil {
			return e
		}
		return lab.Demo(ctx, out)
	case "init":
		c := lab.Config{}
		keys := keysFlag("new folder for the key files, outside the home folder")
		f.StringVar(&c.Source, "source", "", "folder to read files from")
		f.StringVar(&c.Workspace, "workspace", "lab", "workspace name")
		f.StringVar(&c.Project, "project", "example", "project name")
		f.StringVar(&c.Platform, "platform", "linux", "agent platform")
		f.StringVar(&c.Principal, "agent", "lab-agent", "agent name")
		f.StringVar(&c.Socket, "socket", "", "where other accounts reach the service, for example /run/gc-context/context.sock")
		if e := parse(); e != nil {
			return e
		}
		if _, e := lab.Init(*home, *keys, c, time.Now()); e != nil {
			return e
		}
		fmt.Fprintln(out, "Lab home created. Keep the key files safe; without them the keys cannot be used.")
		return nil
	case "review":
		policy := f.String("policy", "", "policy file")
		short := f.Bool("json", false, "only print in short what differs from the last approval")
		color := f.Bool("color", false, "use color, also when this is not a terminal")
		h, e := open()
		if e != nil {
			return e
		}
		p, e := lab.LoadPolicy(*policy)
		if e != nil {
			return e
		}
		if *short {
			d, e := h.Compare(ctx, p)
			if e != nil {
				return e
			}
			return show(d)
		}
		r, e := h.Review(ctx, p)
		if e != nil {
			return e
		}
		return r.Print(out, *color || colorful(out))
	case "issue":
		policy := f.String("policy", "", "policy file")
		keys := keysFlag("folder with issuer.key")
		every := f.Duration("every", 0, "keep renewing at this interval while nothing has changed, for example 2m")
		code := f.String("reviewed", "", "for scripts: approve without asking, if this is the code that review printed")
		h, e := open()
		if e != nil {
			return e
		}
		if *every != 0 && (*every < 10*time.Second || *every >= lab.ManifestLife*time.Second) {
			return errors.New("-every must be at least 10s and less than 5m")
		}
		p, e := lab.LoadPolicy(*policy)
		if e != nil {
			return e
		}
		r, e := h.Review(ctx, p)
		if e != nil {
			return e
		}
		if e = confirm(ctx, in, notes, r, *code); e != nil {
			return e
		}
		i, e := h.Issue(ctx, *keys, p, time.Now(), r)
		for {
			if e != nil {
				return e
			}
			if e = show(i); e != nil || *every == 0 {
				return e
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(*every):
			}
			// Only what was approved above is renewed. Anything edited since
			// stops the renewal and needs a person.
			if p, e = lab.LoadPolicy(*policy); e == nil {
				i, e = h.Renew(ctx, *keys, p, time.Now(), i)
			}
		}
	case "serve":
		h, e := open()
		if e != nil {
			return e
		}
		return h.Serve(ctx, time.Now, func() {
			fmt.Fprintln(out, "Serving on a private local socket. Press Ctrl+C to stop.")
			tellSystemd("READY=1")
		})
	case "renew":
		policy := f.String("policy", "", "policy file")
		keys := keysFlag("folder with issuer.key")
		h, e := open()
		if e != nil {
			return e
		}
		p, e := lab.LoadPolicy(*policy)
		if e != nil {
			return e
		}
		i, e := h.RenewLast(ctx, *keys, p, time.Now())
		if e != nil {
			return e
		}
		return show(i)
	case "fetch":
		where := f.String("source", "", "file that says where the Drive is")
		secret := f.String("secret", "", "file with the secret of the account")
		policy := f.String("policy", "", "policy file")
		to := f.String("to", "", "folder for the copies, which nothing else may use")
		if e := noHome(); e != nil {
			return e
		}
		if *to == "" {
			return errors.New("-to is required")
		}
		b, e := lab.LoadRemote(*where, *secret)
		if e != nil {
			return e
		}
		p, e := lab.LoadPolicy(*policy)
		if e != nil {
			return e
		}
		// The group of the folder reads the copies. Nobody else does.
		syscall.Umask(0027)
		c, e := lab.Fetch(ctx, b, p, *to, time.Now)
		if e != nil {
			return e
		}
		if c.State != lab.FetchOK {
			return fmt.Errorf("the look into GoreeCloud Drive ended with: %s", c.State)
		}
		fmt.Fprintf(out, "%d files are as in GoreeCloud Drive.\n", len(c.Files))
		return nil
	case "connect":
		r := lab.Remote{Version: 1}
		f.StringVar(&r.Drive, "drive", "", "address of GoreeCloud Drive, for example https://drive.example.org")
		f.StringVar(&r.SignIn, "sign-in", "", "token address of GoreeCloud Identity, for example https://id.example.org/realms/home/protocol/openid-connect/token")
		f.StringVar(&r.Client, "account", "", "name of the account for programs in Identity")
		f.StringVar(&r.Folder, "folder", "", "ID of the one folder that is shared with it")
		f.StringVar(&r.Space, "whole-drive", "", "instead of -folder: ID of a Drive that Context may read completely")
		keyFile := f.String("key", "", "file with the key of the account, if it has a key instead of a secret")
		f.StringVar(&r.Issuer, "issuer", "", "with -key: name of the identity provider, for example https://id.example.org/realms/home")
		ca := f.String("ca", "", "file with your own certificate authority, if you use one")
		plan := f.Bool("plan", false, "only show what would be made")
		yes := f.Bool("yes", false, "for scripts: do not ask, and read the secret from the input")
		if e := noHome(); e != nil {
			return e
		}
		if (r.Folder == "") == (r.Space == "") {
			return errors.New("use either -folder or -whole-drive")
		}
		if r.Folder != "" {
			r.Space, _, _ = strings.Cut(r.Folder, "!")
		}
		if *ca != "" {
			raw, e := os.ReadFile(*ca)
			if e != nil {
				return errors.New("the certificate authority cannot be read")
			}
			r.CA = string(raw)
		}
		if (*keyFile == "") != (r.Issuer == "") {
			return errors.New("use -key and -issuer together")
		}
		// Everything but the secret is checked before anyone types it.
		secret := strings.Repeat("x", 32)
		if *keyFile != "" {
			var e error
			if secret, e = readKey(*keyFile); e != nil {
				return e
			}
		}
		if _, e := r.Open(secret); e != nil {
			return e
		}
		m, e := setup.Real()
		if e != nil {
			return e
		}
		what, e := m.PlanConnect(r, "")
		if e != nil {
			return e
		}
		if *plan {
			_, e = io.WriteString(out, what)
			return e
		}
		if !*yes {
			if e = askYes(ctx, in, notes, errNotChanged, "a script can use -yes", "connect it", func() error { _, e := io.WriteString(notes, what); return e }); e != nil {
				return e
			}
		}
		if *keyFile == "" {
			if secret, e = askSecret(ctx, in, notes, !*yes); e != nil {
				return e
			}
		}
		text, e := m.Connect(ctx, r, secret)
		if e != nil {
			return e
		}
		_, e = io.WriteString(out, text+keyNote(*keyFile))
		return e
	case "disconnect":
		yes := f.Bool("yes", false, "for scripts: do not ask")
		if e := noHome(); e != nil {
			return e
		}
		m, e := setup.Real()
		if e != nil {
			return e
		}
		if !*yes {
			if e = askYes(ctx, in, notes, errNotChanged, "a script can use -yes", "disconnect it", func() error {
				_, e := io.WriteString(notes, "This ends the connection to GoreeCloud Drive and deletes the secret and the copies here. Your files in Drive stay as they are.\n")
				return e
			}); e != nil {
				return e
			}
		}
		text, e := m.Disconnect(ctx)
		if e != nil {
			return e
		}
		_, e = io.WriteString(out, text)
		return e
	case "install":
		plan := f.Bool("plan", false, "only show what would be made")
		yes := f.Bool("yes", false, "for scripts: do not ask")
		if e := noHome(); e != nil {
			return e
		}
		if *plan {
			_, e := io.WriteString(out, setup.Plan())
			return e
		}
		m, e := setup.Real()
		if e != nil {
			return e
		}
		if !*yes {
			if e = askYes(ctx, in, notes, errNotChanged, "a script can use -yes", "set it up", func() error { _, e := io.WriteString(notes, setup.Plan()); return e }); e != nil {
				return e
			}
		}
		if e = m.Install(ctx, time.Now()); e != nil {
			return e
		}
		_, e = io.WriteString(out, setup.Next)
		return e
	case "update":
		plan := f.Bool("plan", false, "only show what would change")
		yes := f.Bool("yes", false, "for scripts: do not ask")
		back := f.Bool("back", false, "put the version from before the last update in place again")
		if e := noHome(); e != nil {
			return e
		}
		m, e := setup.Real()
		if e != nil {
			return e
		}
		describe, do, question := m.PlanUpdate, m.Update, "update it"
		if *back {
			describe, do, question = m.PlanBack, m.Back, "go back"
		}
		what, e := describe()
		if e != nil {
			return e
		}
		if *plan {
			_, e = io.WriteString(out, what)
			return e
		}
		if !*yes {
			if e = askYes(ctx, in, notes, errNotChanged, "a script can use -yes", question, func() error { _, e := io.WriteString(notes, what); return e }); e != nil {
				return e
			}
		} else if _, e = io.WriteString(notes, what); e != nil { // It may hold warnings.
			return e
		}
		result, e := do(ctx)
		if e != nil {
			return e
		}
		_, e = io.WriteString(out, result)
		return e
	case "backup":
		to := f.String("to", "", "new file for the backup, best on another drive")
		check := f.String("check", "", "instead: open this backup, check all of it and show what is in it")
		key := f.String("key", "", "backup key file; made if it is not there. Keep it away from the backup")
		if e := noHome(); e != nil {
			return e
		}
		if (*to == "") == (*check == "") {
			return errors.New("use either -to or -check")
		}
		if *check != "" {
			b, warn, e := setup.ReadBackup(*check, *key)
			if e != nil {
				return e
			}
			_, e = fmt.Fprintf(out, "This backup is complete and unchanged:\n%s%s", b.About(time.Now()), warn)
			return e
		}
		m, e := setup.Real()
		if e != nil {
			return e
		}
		what, e := m.Save(*to, *key, time.Now())
		if e != nil {
			return e
		}
		_, e = io.WriteString(out, what)
		return e
	case "restore":
		from := f.String("from", "", "backup file")
		key := f.String("key", "", "backup key file")
		plan := f.Bool("plan", false, "only show what is in the backup and what would be made")
		yes := f.Bool("yes", false, "for scripts: do not ask")
		if e := noHome(); e != nil {
			return e
		}
		b, warn, e := setup.ReadBackup(*from, *key)
		if e != nil {
			return e
		}
		m, e := setup.Real()
		if e != nil {
			return e
		}
		what, e := m.PlanRestore(b, time.Now())
		if e != nil {
			return e
		}
		if what += warn; *plan {
			_, e = io.WriteString(out, what)
			return e
		}
		if !*yes {
			if e = askYes(ctx, in, notes, errNotChanged, "a script can use -yes", "restore it", func() error { _, e := io.WriteString(notes, what); return e }); e != nil {
				return e
			}
		} else if _, e = io.WriteString(notes, what); e != nil { // It may hold warnings.
			return e
		}
		if e = m.Restore(ctx, b, time.Now()); e != nil {
			return e
		}
		_, e = io.WriteString(out, setup.AfterRestore)
		return e
	case "remove":
		plan := f.Bool("plan", false, "only show what would be removed")
		yes := f.Bool("yes", false, "for scripts: do not ask")
		all := f.Bool("delete-files", false, "also delete the files and policy that you added or changed")
		if e := noHome(); e != nil {
			return e
		}
		m, e := setup.Real()
		if e != nil {
			return e
		}
		what, e := m.PlanRemoval(*all)
		if e != nil {
			return e
		}
		if *plan {
			_, e = io.WriteString(out, what)
			return e
		}
		if !*yes {
			if e = askYes(ctx, in, notes, errNotChanged, "a script can use -yes", "remove it", func() error { _, e := io.WriteString(notes, what); return e }); e != nil {
				return e
			}
		}
		kept, e := m.Remove(ctx, *all)
		if e != nil {
			return e
		}
		fmt.Fprintln(out, "Context is removed. Its log entries stay in the system journal until they expire.")
		for _, p := range kept {
			fmt.Fprintf(out, "Kept: %q\n", p)
		}
		return nil
	case "ask":
		agent := agentFlag()
		destination := f.String("destination", "local", "where the answer will be used")
		budget := f.Int("budget", 4096, "largest answer in bytes of content")
		question := f.String("question", "", "find the parts of the files that match this; leave out for whole files")
		h, e := open()
		if e != nil {
			return e
		}
		if !compiler.ValidQuestion(*question) {
			return fmt.Errorf("-question must be ordinary text of at most %d bytes", compiler.MaxQuestion)
		}
		p, e := h.Ask(ctx, *agent, *destination, *question, *budget, time.Now())
		if e != nil {
			return e
		}
		return show(p)
	case "mcp":
		agent := agentFlag()
		destination := f.String("destination", "local", "where the answers will be used; the AI program cannot change it")
		budget := f.Int("budget", 4096, "largest answer in bytes of content")
		h, e := open()
		if e != nil {
			return e
		}
		context.AfterFunc(ctx, cancel) // A second signal ends a stuck process.
		return h.ServeMCP(ctx, *agent, *destination, *budget, in, out)
	case "rotate", "retire":
		keys := keysFlag("folder with root.key and the key file for the role")
		role := f.String("role", "", "catalog, acquisition, authority, agent or root")
		h, e := open()
		if e != nil {
			return e
		}
		change := h.Rotate
		if name == "retire" {
			change = h.Retire
		}
		return showChange(change(*keys, keystore.Role(*role), time.Now()))
	case "split":
		duty := f.String("duty", "", "root, issuer or agent")
		to := f.String("to", "", "new folder for that job")
		h, e := open()
		if e != nil {
			return e
		}
		if e = h.Split(*duty, *to); e != nil {
			return e
		}
		fmt.Fprintf(out, "The %s keys are in the new folder. Give it, and %s.key, to that job's account.\n", *duty, *duty)
		return nil
	case "newkey", "approve", "forget":
		keys := keysFlag("folder with this job's key file")
		role := f.String("role", "", "catalog, acquisition, authority or agent")
		var request, id *string
		if name == "approve" {
			request = f.String("request", "", "request file made by newkey")
		}
		if name == "forget" {
			id = f.String("key", "", "retired key, as printed by retire")
		}
		h, e := open()
		if e != nil {
			return e
		}
		r := keystore.Role(*role)
		switch name {
		case "newkey":
			q, e := h.NewKey(*keys, r)
			if e != nil {
				return e
			}
			return show(q)
		case "approve":
			q, e := lab.LoadKeyRequest(*request)
			if e != nil {
				return e
			}
			return showChange(h.Approve(*keys, r, q, time.Now()))
		}
		return h.Forget(ctx, *keys, r, *id)
	case "pin":
		root := f.String("root", "", "for scripts: agree without asking, if this is the root key that the service has")
		h, e := open()
		if e != nil {
			return e
		}
		p, e := h.NewPin(ctx)
		if e != nil {
			return e
		}
		if p.Old == p.New {
			fmt.Fprintln(out, "This account already trusts that root key. Nothing was changed.")
			return nil
		}
		if *root != "" && *root != p.New {
			return errors.New("the service has a different root key; nothing was changed")
		}
		if *root == "" {
			print := func() error {
				old := p.Old
				if old == "" {
					old = "none"
				}
				_, e := fmt.Fprintf(notes, "Trusted here so far: %s\nThe service has now:  %s\n\nWhoever holds this root key decides which answers count as genuine. Compare it with root_key in \"gc-context lab status\", run from the service's own folder.\n", old, p.New)
				return e
			}
			if e = askYes(ctx, in, notes, errNotChanged, "a script can use -root with the key it expects", "trust it", print); e != nil {
				return e
			}
		}
		if e = h.Accept(p, time.Now()); e != nil {
			return e
		}
		fmt.Fprintln(out, "Trusted from now on:", p.New)
		return nil
	case "deliver":
		h, e := open()
		if e != nil {
			return e
		}
		return h.Deliver()
	case "status":
		h, e := open()
		if e != nil {
			return e
		}
		s, e := h.Status(time.Now())
		if e != nil {
			return e
		}
		return show(s)
	}
	return errors.New(labUsage)
}

var errNotChanged = errors.New("nothing was changed")

// tellSystemd reports that the service is ready, if systemd started it.
func tellSystemd(state string) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	c, e := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if e != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write([]byte(state))
}
