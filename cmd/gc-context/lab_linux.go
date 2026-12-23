//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/lab"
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

For running each job under its own account:

  split     move the root, issuer or agent keys into a folder of their own
  newkey    make a new key in the issuer's or agent's folder, and a request for it
  approve   trust a requested key, in the root's folder
  deliver   send the root's key list to the service again
  forget    delete a retired private key in the issuer's or agent's folder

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
		h, e := open()
		if e != nil {
			return e
		}
		p, e := lab.LoadPolicy(*policy)
		if e != nil {
			return e
		}
		r, e := h.Review(ctx, p)
		if e != nil {
			return e
		}
		return r.Print(out, colorful(out))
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
		return h.Serve(ctx, time.Now, func() { fmt.Fprintln(out, "Serving on a private local socket. Press Ctrl+C to stop.") })
	case "ask":
		agent := agentFlag()
		destination := f.String("destination", "local", "where the answer will be used")
		budget := f.Int("budget", 4096, "largest answer in bytes of content")
		h, e := open()
		if e != nil {
			return e
		}
		p, e := h.Ask(ctx, *agent, *destination, *budget, time.Now())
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
