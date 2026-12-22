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
	"github.com/GoreeCloud/context/internal/trust"
)

// Demo runs the whole lifecycle with invented files in a temporary folder that
// it deletes afterwards. Every line it prints is a check that passed.
func Demo(ctx context.Context, out io.Writer) (err error) {
	base, e := os.MkdirTemp("", "gc-context-demo-")
	if e != nil {
		return errors.New("a temporary folder cannot be created")
	}
	defer os.RemoveAll(base)
	files := filepath.Join(base, "files")
	if e = os.Mkdir(files, 0700); e != nil {
		return errors.New("the temporary folder is not usable")
	}
	write := func(name, text string) error { return os.WriteFile(filepath.Join(files, name), []byte(text), 0600) }
	for name, text := range map[string]string{"rule.md": "Store family files locally.\n", "preference.md": "Store files anywhere.\n", "status.md": "Backup finished.\n", "private.md": "Not for this agent.\n"} {
		if e = write(name, text); e != nil {
			return errors.New("the made-up files cannot be written")
		}
	}
	policy := Policy{RequiredTopics: []string{"storage"}, Files: []File{
		{ID: "rule", Path: "rule.md", Kind: "instruction", Tier: "instructions", Topic: "storage", Value: "local", External: true},
		{ID: "preference", Path: "preference.md", Kind: "instruction", Tier: "preferences", Topic: "storage", Value: "anywhere"},
		{ID: "status", Path: "status.md", Kind: "knowledge"},
		{ID: "private", Path: "private.md", Kind: "memory"},
	}, Grants: []Grant{{Destination: "local", MaxBudget: 4096, Files: []string{"rule", "preference", "status"}}, {Destination: "cloud", External: true, MaxBudget: 4096, Files: []string{"rule", "status"}}}}
	keys := filepath.Join(base, "keys")
	agent := agentDuty.file(keys)
	step := 0
	passed := func(format string, a ...any) {
		step++
		fmt.Fprintf(out, "%2d. OK  %s\n", step, fmt.Sprintf(format, a...))
	}

	h, e := Init(filepath.Join(base, "home"), keys, Config{Workspace: "demo", Project: "example", Platform: "linux", Principal: "demo-agent", Source: files}, time.Now())
	if e != nil {
		return e
	}
	passed("Created five encrypted keys, in separate stores for the root, the issuer and the agent")
	issue := func() error { _, e := h.Issue(ctx, keys, policy, time.Now()); return e }
	if e = issue(); e != nil {
		return e
	}
	passed("Classified four made-up files and signed a catalog")

	run, stop := context.WithCancel(ctx)
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- h.Serve(run, time.Now, func() { close(ready) }) }()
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

	ask := func(dest string) (compiler.Package, error) { return h.Ask(ctx, agent, dest, 4096, time.Now()) }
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

	env, e := h.sign(ctx, agent, "local", "linux", 4096, time.Now())
	if e != nil {
		return e
	}
	if _, e = h.send(ctx, env); e != nil {
		return e
	}
	if !refused(h.send(ctx, env)) {
		return errors.New("demo check failed: replay")
	}
	passed("Sending the same signed request twice was refused")
	if env, e = h.sign(ctx, agent, "local", "android", 4096, time.Now()); e != nil {
		return e
	}
	if !refused(h.send(ctx, env)) {
		return errors.New("demo check failed: platform")
	}
	passed("A request for another platform was refused")
	if !refused(h.Ask(ctx, agent, "local", 8, time.Now())) {
		return errors.New("demo check failed: budget")
	}
	passed("A size limit too small for the mandatory rule was refused, not cut short")

	// Give each job only its own unlock file, then try to use it for another.
	alone := func(d duty, as ...duty) (string, error) {
		dir, e := os.MkdirTemp(base, "alone")
		if e != nil {
			return "", e
		}
		raw, e := readPrivate(d.file(keys), 128)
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
	if _, e = h.Ask(ctx, agentDuty.file(only), "local", 4096, time.Now()); e != nil {
		return errors.New("demo check failed: agent key alone")
	}
	_, issueErr := h.Issue(ctx, only, policy, time.Now())
	_, rotateErr := h.Rotate(only, keystore.Agent, time.Now())
	if issueErr == nil || rotateErr == nil {
		return errors.New("demo check failed: the agent's key file opened other keys")
	}
	passed("The agent's key file was enough to ask, and could not approve files or change keys")
	if only, e = alone(issuerDuty, rootDuty, agentDuty); e != nil {
		return errors.New("the temporary folder is not usable")
	}
	if _, e = h.Issue(ctx, only, policy, time.Now()); e != nil {
		return errors.New("demo check failed: issuer key alone")
	}
	_, askErr := h.Ask(ctx, agentDuty.file(only), "local", 4096, time.Now())
	_, rotateErr = h.Rotate(only, keystore.Catalog, time.Now())
	if askErr == nil || rotateErr == nil {
		return errors.New("demo check failed: the issuer's key file opened other keys")
	}
	passed("The issuer's key file was enough to approve files, and could not ask or change keys")

	if e = write("status.md", "Changed after approval.\n"); e != nil {
		return errors.New("the made-up files cannot be written")
	}
	if !refused(ask("local")) {
		return errors.New("demo check failed: changed file")
	}
	passed("A file edited after approval was refused")
	old, e := readPrivate(h.sub(bundleName), maxBundle)
	if e != nil {
		return errors.New("the published catalog cannot be read")
	}
	if e = issue(); e != nil {
		return e
	}
	if p, e = ask("local"); e != nil || !has(p, "rule", "status") || p.Entries[1].Content != "Changed after approval.\n" {
		return errors.New("demo check failed: reissue")
	}
	passed("After approval was renewed, the new text was served")

	if _, e = h.Rotate(keys, keystore.Catalog, time.Now()); e != nil {
		return e
	}
	if _, e = ask("local"); e != nil {
		return errors.New("demo check failed: overlap")
	}
	if _, e = h.Retire(keys, keystore.Catalog, time.Now()); e == nil {
		return errors.New("demo check failed: early retirement")
	}
	if e = issue(); e != nil {
		return e
	}
	if _, e = h.Retire(keys, keystore.Catalog, time.Now()); e != nil {
		return e
	}
	if _, e = ask("local"); e != nil {
		return errors.New("demo check failed: rotation")
	}
	passed("The catalog key was replaced and the old one revoked, without stopping the service")
	if _, e = h.Rotate(keys, keystore.Root, time.Now()); e != nil {
		return e
	}
	if _, e = ask("local"); e != nil {
		return errors.New("demo check failed: root rotation")
	}
	passed("The root key was replaced, approved by both the old and the new one")

	current, e := readPrivate(h.sub(bundleName), maxBundle)
	if e != nil || statefile.Write(h.dir, bundleName, old, false) != nil {
		return errors.New("the published catalog cannot be swapped")
	}
	if !refused(ask("local")) {
		return errors.New("demo check failed: rollback")
	}
	if statefile.Write(h.dir, bundleName, current, false) != nil {
		return errors.New("the published catalog cannot be restored")
	}
	if _, e = ask("local"); e != nil {
		return errors.New("demo check failed: recovery")
	}
	passed("Putting the old catalog back was refused; restoring the current one worked")
	var none trust.Envelope
	if !refused(h.send(ctx, none)) {
		return errors.New("demo check failed: unsigned request")
	}
	passed("An unsigned request was refused")
	fmt.Fprintf(out, "\nAll %d checks passed. The temporary files and keys are deleted.\n", step)
	return nil
}
