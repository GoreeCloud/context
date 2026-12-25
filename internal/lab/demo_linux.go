//go:build linux

package lab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/statefile"
)

// actions is everything the checks need someone to do. The demo does it all from
// one folder. The tests also do it from a folder, and an account, for each job.
type actions interface {
	write(name, text string) error
	issue() error
	ask(destination string, budget int) (compiler.Package, error)
	sign(destination, platform string) (question, error)
	send(question) (compiler.Package, error)
	rotate(keystore.Role) error
	retire(keystore.Role) error
	bundle() ([]byte, error)
	setBundle([]byte) error
	// separation proves that each job's key file is enough for that job and
	// useless for the others. It reports two checks.
	separation(passed func(string)) error
}

var demoFiles = map[string]string{"rule.md": "Store family files locally.\n", "preference.md": "Store files anywhere.\n", "status.md": "Backup finished.\n", "private.md": "Not for this agent.\n"}

func demoPolicy() Policy {
	return Policy{RequiredTopics: []string{"storage"}, Files: []File{
		{ID: "rule", Path: "rule.md", Kind: "instruction", Tier: "instructions", Topic: "storage", Value: "local", External: true},
		{ID: "preference", Path: "preference.md", Kind: "instruction", Tier: "preferences", Topic: "storage", Value: "anywhere"},
		{ID: "status", Path: "status.md", Kind: "knowledge"},
		{ID: "private", Path: "private.md", Kind: "memory"},
	}, Grants: []Grant{{Destination: "local", MaxBudget: 4096, Files: []string{"rule", "preference", "status"}}, {Destination: "cloud", External: true, MaxBudget: 4096, Files: []string{"rule", "status"}}}}
}

func demoConfig(files string) Config {
	return Config{Workspace: "demo", Project: "example", Platform: "linux", Principal: "demo-agent", Source: files}
}

// check runs the lifecycle after setup, with the service already running.
func check(a actions, passed func(string)) error {
	ask := func(dest string) (compiler.Package, error) { return a.ask(dest, 4096) }
	has := func(p compiler.Package, ids ...string) bool {
		if len(p.Entries) != len(ids) {
			return false
		}
		for i, id := range ids {
			if p.Entries[i].ID != id {
				return false
			}
		}
		return true
	}
	refused := func(p compiler.Package, e error) bool { return errors.Is(e, ErrRefused) && len(p.Entries) == 0 }

	p, e := ask("local")
	if e != nil {
		return e
	}
	if !has(p, "rule", "status") || !p.Entries[0].Required {
		return errors.New("demo check failed: wrong package")
	}
	passed("The agent got the mandatory rule and the status file; the weaker, conflicting preference was left out")
	if p, e = ask("cloud"); e != nil || !has(p, "rule") {
		return errors.New("demo check failed: local-only file handling")
	}
	passed("An external destination got only the file marked safe to send out")

	env, e := a.sign("local", "linux")
	if e != nil {
		return e
	}
	if _, e = a.send(env); e != nil {
		return e
	}
	if !refused(a.send(env)) {
		return errors.New("demo check failed: replay")
	}
	passed("Sending the same signed request twice was refused")
	if env, e = a.sign("local", "android"); e != nil {
		return e
	}
	if !refused(a.send(env)) {
		return errors.New("demo check failed: platform")
	}
	passed("A request for another platform was refused")
	if !refused(a.ask("local", 8)) {
		return errors.New("demo check failed: budget")
	}
	passed("A size limit too small for the mandatory rule was refused, not cut short")

	if e = a.separation(passed); e != nil {
		return e
	}

	if e = a.write("status.md", "Changed after approval.\n"); e != nil {
		return errors.New("the made-up files cannot be written")
	}
	if !refused(ask("local")) {
		return errors.New("demo check failed: changed file")
	}
	passed("A file edited after approval was refused")
	old, e := a.bundle()
	if e != nil {
		return errors.New("the published catalog cannot be read")
	}
	if e = a.issue(); e != nil {
		return e
	}
	if p, e = ask("local"); e != nil || !has(p, "rule", "status") || p.Entries[1].Content != "Changed after approval.\n" {
		return errors.New("demo check failed: reissue")
	}
	passed("After approval was renewed, the new text was served")

	if e = a.rotate(keystore.Catalog); e != nil {
		return e
	}
	if _, e = ask("local"); e != nil {
		return errors.New("demo check failed: overlap")
	}
	if a.retire(keystore.Catalog) == nil {
		return errors.New("demo check failed: early retirement")
	}
	if e = a.issue(); e != nil {
		return e
	}
	if e = a.retire(keystore.Catalog); e != nil {
		return e
	}
	if _, e = ask("local"); e != nil {
		return errors.New("demo check failed: rotation")
	}
	passed("The catalog key was replaced and the old one revoked, without stopping the service")
	if e = a.rotate(keystore.Root); e != nil {
		return e
	}
	if _, e = ask("local"); e != nil {
		return errors.New("demo check failed: root rotation")
	}
	passed("The root key was replaced, approved by both the old and the new one")

	latest, e := a.bundle()
	if e != nil || a.setBundle(old) != nil {
		return errors.New("the published catalog cannot be swapped")
	}
	// Depending on the account, the service or the one who asks notices first.
	if p, e = ask("local"); e == nil || len(p.Entries) != 0 {
		return errors.New("demo check failed: rollback")
	}
	if a.setBundle(latest) != nil {
		return errors.New("the published catalog cannot be restored")
	}
	if _, e = ask("local"); e != nil {
		return errors.New("demo check failed: recovery")
	}
	passed("Putting the old catalog back was refused; restoring the current one worked")
	var none question
	if !refused(a.send(none)) {
		return errors.New("demo check failed: unsigned request")
	}
	passed("An unsigned request was refused")
	return nil
}

// together does every job from one folder under one account.
type together struct {
	ctx               context.Context
	h                 *Home
	base, files, keys string
	policy            Policy
}

func (t together) agent() string { return agentDuty.file(t.keys) }
func (t together) write(name, text string) error {
	return os.WriteFile(filepath.Join(t.files, name), []byte(text), 0600)
}

// approve stands in for the person who would read the review and say yes.
func (t together) approve(keys string) error {
	r, e := t.h.Review(t.ctx, t.policy)
	if e != nil {
		return e
	}
	_, e = t.h.Issue(t.ctx, keys, t.policy, time.Now(), r)
	return e
}
func (t together) issue() error {
	return t.approve(t.keys)
}
func (t together) ask(destination string, budget int) (compiler.Package, error) {
	return t.h.Ask(t.ctx, t.agent(), destination, "", budget, time.Now())
}
func (t together) sign(destination, platform string) (question, error) {
	return t.h.sign(t.ctx, t.agent(), destination, platform, "", 4096, time.Now())
}
func (t together) send(q question) (compiler.Package, error) { return t.h.send(t.ctx, q) }
func (t together) rotate(r keystore.Role) error {
	_, e := t.h.Rotate(t.keys, r, time.Now())
	return e
}
func (t together) retire(r keystore.Role) error {
	_, e := t.h.Retire(t.keys, r, time.Now())
	return e
}
func (t together) bundle() ([]byte, error) { return readPrivate(t.h.sub(bundleName), maxBundle) }
func (t together) setBundle(raw []byte) error {
	return statefile.Write(t.h.dir, bundleName, raw, false)
}

func (t together) separation(passed func(string)) error {
	// Give each job only its own unlock file, then try to use it for another.
	alone := func(d duty, as ...duty) (string, error) {
		dir, e := os.MkdirTemp(t.base, "alone")
		if e != nil {
			return "", e
		}
		raw, e := readPrivate(d.file(t.keys), 128)
		if e != nil {
			return "", e
		}
		for _, x := range append(as, d) {
			if e = os.WriteFile(x.file(dir), raw, 0600); e != nil {
				return "", e
			}
		}
		return dir, nil
	}
	only, e := alone(agentDuty, rootDuty, issuerDuty)
	if e != nil {
		return errors.New("the temporary folder is not usable")
	}
	if _, e = t.h.Ask(t.ctx, agentDuty.file(only), "local", "", 4096, time.Now()); e != nil {
		return errors.New("demo check failed: agent key alone")
	}
	issueErr := t.approve(only)
	_, rotateErr := t.h.Rotate(only, keystore.Agent, time.Now())
	if issueErr == nil || rotateErr == nil {
		return errors.New("demo check failed: the agent's key file opened other keys")
	}
	passed("The agent's key file was enough to ask, and could not approve files or change keys")
	if only, e = alone(issuerDuty, rootDuty, agentDuty); e != nil {
		return errors.New("the temporary folder is not usable")
	}
	if e = t.approve(only); e != nil {
		return errors.New("demo check failed: issuer key alone")
	}
	_, askErr := t.h.Ask(t.ctx, agentDuty.file(only), "local", "", 4096, time.Now())
	_, rotateErr = t.h.Rotate(only, keystore.Catalog, time.Now())
	if askErr == nil || rotateErr == nil {
		return errors.New("demo check failed: the issuer's key file opened other keys")
	}
	passed("The issuer's key file was enough to approve files, and could not ask or change keys")
	return nil
}

// Demo runs the whole lifecycle with invented files in a temporary folder that
// it deletes afterwards. Every line it prints is a check that passed.
func Demo(ctx context.Context, out io.Writer) (err error) {
	base, e := os.MkdirTemp("", "gc-context-demo-")
	if e != nil {
		return errors.New("a temporary folder cannot be created")
	}
	defer os.RemoveAll(base)
	t := together{ctx: ctx, base: base, files: filepath.Join(base, "files"), keys: filepath.Join(base, "keys"), policy: demoPolicy()}
	if e = os.Mkdir(t.files, 0700); e != nil {
		return errors.New("the temporary folder is not usable")
	}
	for name, text := range demoFiles {
		if e = t.write(name, text); e != nil {
			return errors.New("the made-up files cannot be written")
		}
	}
	step := 0
	passed := func(text string) {
		step++
		fmt.Fprintf(out, "%2d. OK  %s\n", step, text)
	}
	if t.h, e = Init(filepath.Join(base, "home"), t.keys, demoConfig(t.files), time.Now()); e != nil {
		return e
	}
	passed("Created five encrypted keys, in separate stores for the root, the issuer and the agent")
	if e = t.issue(); e != nil {
		return e
	}
	passed("Classified four made-up files and signed a catalog")

	run, stop := context.WithCancel(ctx)
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- t.h.Serve(run, time.Now, func() { close(ready) }) }()
	defer func() {
		stop()
		if e := <-done; e != nil && err == nil {
			err = e
		}
	}()
	select {
	case <-ready:
	case e = <-done:
		done <- nil
		return e
	}
	passed("Started the service on a private socket, with no network port")
	if e = check(t, passed); e != nil {
		return e
	}
	fmt.Fprintf(out, "\nAll %d checks passed. The temporary files and keys are deleted.\n", step)
	return nil
}
