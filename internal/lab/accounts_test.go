//go:build linux

package lab

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/statefile"
	"github.com/GoreeCloud/context/internal/trust"
)

// job is one thing done from one job's folder. In the account tests it is done
// by a separate process under that job's account.
type job struct {
	Op, Home, Keys, Role, Name string
	Destination, Platform      string
	Budget                     int
	Env                        trust.Envelope
	Question                   question
	Raw                        []byte
	Paths                      []string
}
type outcome struct {
	Err      string
	Refused  bool
	Package  compiler.Package
	Env      trust.Envelope
	Question question
	Raw      []byte
	Change   Change
	Probes   []string
}

func do(j job) (o outcome) {
	fail := func(e error) {
		if e != nil {
			o.Err, o.Refused = e.Error(), errors.Is(e, ErrRefused)
		}
	}
	if j.Op == "probe" {
		for _, p := range j.Paths {
			o.Probes = append(o.Probes, probe(p))
		}
		return o
	}
	if j.Op == "place" {
		for _, p := range j.Paths {
			o.Probes = append(o.Probes, fmt.Sprint((&Home{cfg: Config{Socket: p}}).safePlace()))
		}
		return o
	}
	h, e := Open(j.Home)
	if e != nil {
		fail(e)
		return o
	}
	agent := agentDuty.file(j.Keys)
	switch j.Op {
	case "issue":
		_, e = unseen(ctx, h, j.Keys, demoPolicy(), time.Now())
	case "ask":
		o.Package, e = h.Ask(ctx, agent, j.Destination, "", j.Budget, time.Now())
	case "sign":
		o.Question, e = h.sign(ctx, agent, j.Destination, j.Platform, "", j.Budget, time.Now())
	case "send":
		o.Package, e = h.send(ctx, j.Question)
	case "rotate":
		o.Change, e = h.Rotate(j.Keys, keystore.Role(j.Role), time.Now())
	case "retire":
		o.Change, e = h.Retire(j.Keys, keystore.Role(j.Role), time.Now())
	case "newkey":
		o.Env, e = h.NewKey(j.Keys, keystore.Role(j.Role))
	case "approve":
		o.Change, e = h.Approve(j.Keys, keystore.Role(j.Role), j.Env, time.Now())
	case "forget":
		e = h.Forget(ctx, j.Keys, keystore.Role(j.Role), j.Name)
	case "deliver":
		e = h.Deliver()
	case "bundle":
		o.Raw, e = readPrivate(h.sub(bundleName), maxBundle)
	case "flood":
		flood(h.socket(), j.Name)
	case "setbundle":
		e = statefile.Write(h.dir, bundleName, j.Raw, false)
	default:
		e = errors.New("unknown job " + j.Op)
	}
	fail(e)
	return o
}

// flood does what a broken or hostile program could do, until it is stopped.
func flood(path, way string) {
	send := func(text string) net.Conn {
		c, e := net.Dial("unix", path)
		if e != nil {
			return nil
		}
		_, _ = c.Write([]byte(text))
		return c
	}
	post := func(to, body string, length int) string {
		return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", to, length, body)
	}
	garbage := `{"payload":"e30=","signature":"AAAA"}`
	for range 32 {
		go func() {
			var held []net.Conn
			for {
				var c net.Conn
				switch way {
				case "ask":
					c = send(post("/v1/compile", garbage, len(garbage)))
				case "look":
					c = send("GET /v1/keys HTTP/1.1\r\nHost: x\r\n\r\n")
				case "slow":
					c = send(post("/v1/publish", "{", 1000))
				default:
					c = send("")
				}
				if c == nil {
					continue
				}
				if way == "ask" || way == "look" {
					_, _ = c.Read(make([]byte, 64))
					_ = c.Close()
				} else if held = append(held, c); len(held) > 20 {
					_ = held[0].Close()
					held = held[1:]
				}
			}
		}()
	}
	select {}
}

// probe reports what this account can do with a path.
func probe(path string) string {
	st, e := os.Lstat(path)
	switch {
	case errors.Is(e, fs.ErrPermission):
		return "denied"
	case e != nil:
		return "error: " + e.Error()
	case st.Mode()&os.ModeSocket != 0:
		var c net.Conn
		if c, e = net.Dial("unix", path); e == nil {
			_ = c.Close()
		}
	case st.IsDir():
		if _, e = os.ReadDir(path); e == nil {
			// Listing is allowed. Is adding a file allowed as well?
			name := filepath.Join(path, "planted")
			if os.WriteFile(name, nil, 0600) == nil {
				_ = os.Remove(name)
				return "writable"
			}
		}
	default:
		_, e = os.ReadFile(path)
	}
	if errors.Is(e, fs.ErrPermission) {
		return "denied"
	}
	if e != nil {
		return "error: " + e.Error()
	}
	return "readable"
}

// apart does each job from that job's own folder.
type apart struct {
	base string
	// run does a job for whoever owns the folder.
	run func(who string, j job) outcome
}

func (a apart) folder(who string) string { return filepath.Join(a.base, who) }
func (a apart) keys(who string) string   { return filepath.Join(a.base, who+"-unlock") }
func (a apart) do(who string, j job) (outcome, error) {
	if j.Home == "" {
		j.Home = a.folder(who)
	}
	j.Keys = a.keys(who)
	o := a.run(who, j)
	if o.Refused {
		return o, ErrRefused
	}
	if o.Err != "" {
		return o, errors.New(o.Err)
	}
	return o, nil
}
func (a apart) write(name, text string) error {
	return os.WriteFile(filepath.Join(a.base, "files", name), []byte(text), 0600)
}
func (a apart) issue() error { _, e := a.do("issuer", job{Op: "issue"}); return e }
func (a apart) ask(destination string, budget int) (compiler.Package, error) {
	o, e := a.do("agent", job{Op: "ask", Destination: destination, Budget: budget})
	return o.Package, e
}
func (a apart) sign(destination, platform string) (question, error) {
	o, e := a.do("agent", job{Op: "sign", Destination: destination, Platform: platform, Budget: 4096})
	return o.Question, e
}
func (a apart) send(q question) (compiler.Package, error) {
	o, e := a.do("agent", job{Op: "send", Question: q})
	return o.Package, e
}
func (a apart) rotate(r keystore.Role) error {
	if r == keystore.Root {
		_, e := a.do("root", job{Op: "rotate", Role: "root"})
		return e
	}
	d, e := dutyOf(r)
	if e != nil {
		return e
	}
	o, e := a.do(string(d), job{Op: "newkey", Role: string(r)})
	if e != nil {
		return e
	}
	_, e = a.do("root", job{Op: "approve", Role: string(r), Env: o.Env})
	return e
}
func (a apart) retire(r keystore.Role) error {
	o, e := a.do("root", job{Op: "retire", Role: string(r)})
	if e != nil {
		return e
	}
	d, e := dutyOf(r)
	if e != nil || len(o.Change.RetiredKeys) != 1 {
		return fmt.Errorf("retired %v %v", o.Change.RetiredKeys, e)
	}
	_, e = a.do(string(d), job{Op: "forget", Role: string(r), Name: o.Change.RetiredKeys[0]})
	return e
}
func (a apart) bundle() ([]byte, error) {
	o, e := a.do("service", job{Op: "bundle"})
	return o.Raw, e
}
func (a apart) setBundle(raw []byte) error {
	_, e := a.do("service", job{Op: "setbundle", Raw: raw})
	return e
}

// separation tries every job from the agent's and the issuer's position, with
// their own key files and against every folder.
func (a apart) separation(passed func(string)) error {
	for _, x := range []struct {
		who, text string
		wrong     []job
	}{
		{"agent", "The agent's folder was enough to ask, and could not approve files or change keys", []job{{Op: "issue"}, {Op: "rotate", Role: "agent"}, {Op: "retire", Role: "agent"}, {Op: "newkey", Role: "catalog"}, {Op: "approve", Role: "agent"}}},
		{"issuer", "The issuer's folder was enough to approve files, and could not ask or change keys", []job{{Op: "ask", Destination: "local", Budget: 4096}, {Op: "rotate", Role: "catalog"}, {Op: "newkey", Role: "agent"}, {Op: "approve", Role: "catalog"}}},
	} {
		if _, e := a.ask("local", 4096); e != nil {
			return e
		}
		for _, j := range x.wrong {
			for _, home := range []string{"service", "root", "issuer", "agent"} {
				j.Home = a.folder(home)
				if o, e := a.do(x.who, j); e == nil || o.Refused {
					return fmt.Errorf("the %s could %s with the %s folder: %v", x.who, j.Op, home, e)
				}
			}
		}
		if e := a.issue(); e != nil {
			return e
		}
		passed(x.text)
	}
	return nil
}

// prepare makes the folders. own is called with each path, its owner and mode.
func prepare(t *testing.T, base string, own func(path, who, group string, mode os.FileMode)) {
	t.Helper()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	p := func(s string) string { return filepath.Join(base, s) }
	must(os.Mkdir(p("files"), 0700))
	for name, text := range demoFiles {
		must(os.WriteFile(p("files/"+name), []byte(text), 0600))
		own(p("files/"+name), "", "readers", 0640)
	}
	own(p("files"), "", "readers", 0750)
	must(os.Mkdir(p("run"), 0700))
	own(p("run"), "service", "callers", 0750)
	c := demoConfig(p("files"))
	c.Socket = p("run/context.sock")
	h, e := Init(p("service"), p("unlock"), c, time.Now())
	must(e)
	for _, d := range duties {
		must(h.Split(string(d), p(string(d))))
		must(os.Mkdir(p(string(d)+"-unlock"), 0700))
		must(os.Rename(d.file(p("unlock")), d.file(p(string(d)+"-unlock"))))
	}
	must(os.Remove(p("unlock")))
	for _, who := range []string{"service", "root", "issuer", "agent"} {
		for _, dir := range []string{who, who + "-unlock"} {
			if e := filepath.WalkDir(p(dir), func(path string, x fs.DirEntry, e error) error {
				if e == nil {
					own(path, who, who, 0)
				}
				return e
			}); e != nil && !(who == "service" && os.IsNotExist(e)) {
				t.Fatal(e)
			}
		}
	}
}

func steps(t *testing.T) (func(string), func() int) {
	n := 3 // Creating keys, approving files and starting the service.
	return func(s string) { n++; t.Logf("%2d. OK  %s", n, s) }, func() int { return n }
}

// The same checks as the demo, with one folder for each job.
func TestSeparateFolders(t *testing.T) {
	base, e := os.MkdirTemp("", "gcl")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	prepare(t, base, func(path, _, _ string, mode os.FileMode) {
		if mode != 0 {
			if e := os.Chmod(path, mode); e != nil {
				t.Fatal(e)
			}
		}
	})
	a := apart{base: base, run: func(_ string, j job) outcome { return do(j) }}
	h, e := Open(a.folder("service"))
	if e != nil {
		t.Fatal(e)
	}
	(&rig{t: t, h: h}).serve(time.Now)
	if e = a.issue(); e != nil {
		t.Fatal(e)
	}
	passed, count := steps(t)
	if e = check(a, passed); e != nil {
		t.Fatal(e)
	}
	if count() != 16 {
		t.Fatal(count(), "checks")
	}
}

const helperEnv = "GC_CONTEXT_TEST_JOB"

// TestAccountHelper is the program that the account test starts for each job.
func TestAccountHelper(t *testing.T) {
	raw := os.Getenv(helperEnv)
	if raw == "" {
		t.Skip("used by TestSeparateAccounts")
	}
	var j job
	if e := json.Unmarshal([]byte(raw), &j); e != nil {
		t.Fatal(e)
	}
	if os.Geteuid() == 0 {
		t.Fatal("a job must not run as uid 0")
	}
	if j.Op == "serve" {
		h, e := Open(j.Home)
		if e == nil {
			run, stop := signal.NotifyContext(ctx, syscall.SIGTERM)
			defer stop()
			e = h.Serve(run, time.Now, func() { fmt.Println("ready") })
		}
		if e != nil {
			fmt.Println(e)
			os.Exit(1)
		}
		os.Exit(0)
	}
	b, _ := json.Marshal(do(j))
	_, _ = os.Stdout.Write(append(b, '\n'))
	os.Exit(0)
}

// TestSeparateAccounts runs each job under its own account. It needs uid 0 to
// start them, so it runs only in a throwaway container that asks for it. See
// docs/LAB.md. The account numbers exist only inside that container.
func TestSeparateAccounts(t *testing.T) {
	if os.Getenv("GC_CONTEXT_DISPOSABLE_CONTAINER") != "yes" {
		t.Skip("needs a disposable container")
	}
	if os.Geteuid() != 0 || os.Getpid() != 1 {
		t.Fatal("run this as the first process of a disposable container")
	}
	syscall.Umask(022)
	uid := map[string]uint32{"": 2000, "service": 2001, "root": 2002, "issuer": 2003, "agent": 2004, "stranger": 2005, "noisy": 2006}
	gid := map[string]uint32{"readers": 3000, "callers": 3001}
	for who, id := range uid {
		if who != "" {
			gid[who] = id
		}
	}
	member := map[string][]uint32{"service": {gid["readers"]}, "issuer": {gid["readers"], gid["callers"]}, "root": {gid["callers"]}, "agent": {gid["callers"]}, "noisy": {gid["callers"]}}
	base, e := os.MkdirTemp("", "gca")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(base, 0755); e != nil {
		t.Fatal(e)
	}
	prepare(t, base, func(path, who, group string, mode os.FileMode) {
		if e := os.Lchown(path, int(uid[who]), int(gid[group])); e != nil {
			t.Fatal(e)
		}
		if mode != 0 {
			if e := os.Chmod(path, mode); e != nil {
				t.Fatal(e)
			}
		}
	})
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	command := func(who string, j job) *exec.Cmd {
		raw, _ := json.Marshal(j)
		c := exec.Command(self, "-test.run=^TestAccountHelper$")
		c.Env, c.Dir = []string{helperEnv + "=" + string(raw)}, "/"
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid[who], Gid: uid[who], Groups: member[who]}}
		return c
	}
	a := apart{base: base, run: func(who string, j job) outcome {
		var o outcome
		var stderr bytes.Buffer
		c := command(who, j)
		c.Stderr = &stderr
		b, e := c.Output()
		if e != nil || json.Unmarshal(b, &o) != nil {
			t.Fatalf("%s as %s: %v %s %s", j.Op, who, e, b, stderr.String())
		}
		return o
	}}
	service := command("service", job{Op: "serve", Home: a.folder("service")})
	pipe, e := service.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = service.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		_ = service.Process.Signal(syscall.SIGTERM)
		if e := service.Wait(); e != nil {
			t.Error("the service did not stop cleanly", e)
		}
	})
	if line, _ := bufio.NewReader(pipe).ReadString('\n'); line != "ready\n" {
		t.Fatal(line)
	}
	if e = a.issue(); e != nil {
		t.Fatal(e)
	}

	// What the operating system allows each account to touch.
	p := func(s string) string { return filepath.Join(base, s) }
	proc := fmt.Sprintf("/proc/%d/environ", service.Process.Pid)
	key := func(who string) string {
		m, _ := filepath.Glob(p(who + "/keys/" + who + "/*.key"))
		if len(m) == 0 {
			t.Fatal("no key files for", who)
		}
		return m[0]
	}
	allowed := map[string]map[string]string{
		p("service"):                  {"service": "writable"},
		p("service/config.json"):      {"service": "readable"},
		p("service/published.json"):   {"service": "readable"},
		p("service/anchor"):           {"service": "writable"},
		p("service/replay"):           {"service": "writable"},
		p("root"):                     {"root": "writable"},
		p("root/anchor/anchor.json"):  {"root": "readable"},
		key("root"):                   {"root": "readable"},
		p("root-unlock/root.key"):     {"root": "readable"},
		p("issuer"):                   {"issuer": "writable"},
		key("issuer"):                 {"issuer": "readable"},
		p("issuer-unlock/issuer.key"): {"issuer": "readable"},
		p("agent"):                    {"agent": "writable"},
		key("agent"):                  {"agent": "readable"},
		p("agent-unlock/agent.key"):   {"agent": "readable"},
		p("files"):                    {"service": "readable", "issuer": "readable"},
		p("files/rule.md"):            {"service": "readable", "issuer": "readable"},
		p("run"):                      {"service": "writable", "issuer": "readable", "root": "readable", "agent": "readable"},
		p("run/context.sock"):         {"service": "readable", "issuer": "readable", "root": "readable", "agent": "readable"},
		proc:                          {"service": "readable"},
	}
	var paths []string
	for path := range allowed {
		paths = append(paths, path)
	}
	denied := 0
	for _, who := range []string{"service", "root", "issuer", "agent", "stranger"} {
		o := a.run(who, job{Op: "probe", Paths: paths})
		for i, path := range paths {
			want := allowed[path][who]
			if want == "" {
				want = "denied"
				denied++
			}
			if o.Probes[i] != want {
				t.Errorf("%s and %s: %s, want %s", who, strings.TrimPrefix(path, base), o.Probes[i], want)
			}
		}
	}
	t.Logf("the operating system refused all %d attempts to reach another job's files", denied)

	// An outsider who makes the socket's folder first must not pass for the
	// service, wherever it is.
	outsider := func(path string) string {
		if e := os.Mkdir(path, 0755); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(path, int(uid["stranger"]), int(uid["stranger"])); e != nil {
			t.Fatal(e)
		}
		return path
	}
	fake := outsider(filepath.Join(os.TempDir(), "fake"))
	places := []string{p("run/context.sock"), filepath.Join(fake, "s"), filepath.Join(outsider(filepath.Join(fake, "run")), "s")}
	for _, who := range []string{"service", "root", "issuer", "agent"} {
		if o := a.run(who, job{Op: "place", Paths: places}); strings.Join(o.Probes, " ") != "true false false" {
			t.Errorf("%s would trust %v: %v", who, places, o.Probes)
		}
	}

	passed, count := steps(t)
	if e = check(a, passed); e != nil {
		t.Fatal(e)
	}
	if count() != 16 || denied < 70 {
		t.Fatal(count(), "checks,", denied, "denials")
	}
	t.Log("all 16 lab checks passed with a separate account for each job")

	// Another account may reach the service, and floods it.
	noisy := p("noisy")
	if e = errors.Join(os.Mkdir(noisy, 0700), os.Chown(noisy, int(uid["noisy"]), int(uid["noisy"]))); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(p("agent/" + configName))
	if e == nil {
		e = errors.Join(os.WriteFile(filepath.Join(noisy, configName), raw, 0600), os.Chown(filepath.Join(noisy, configName), int(uid["noisy"]), int(uid["noisy"])))
	}
	if e != nil {
		t.Fatal(e)
	}
	time.Sleep(2 * time.Second) // The checks above used up some of the allowances.
	for _, way := range []string{"ask", "look", "slow", "open"} {
		c := command("noisy", job{Op: "flood", Home: noisy, Name: way})
		if e = c.Start(); e != nil {
			t.Fatal(e)
		}
		ended := make(chan error, 1)
		go func() { ended <- c.Wait() }()
		time.Sleep(500 * time.Millisecond)
		slowest := time.Duration(0)
		for i := range 4 {
			start := time.Now()
			if _, e := a.ask("local", 4096); e != nil {
				t.Errorf("flood %q: question %d: %v", way, i, e)
			}
			slowest = max(slowest, time.Since(start))
			time.Sleep(400 * time.Millisecond)
		}
		if e = a.issue(); e != nil {
			t.Errorf("flood %q: approving: %v", way, e)
		}
		select {
		case e = <-ended:
			t.Fatalf("flood %q ended early: %v", way, e)
		default:
		}
		_ = c.Process.Kill()
		<-ended
		t.Logf("flood %q: 4 questions answered, the slowest in %v, and files approved", way, slowest.Round(time.Millisecond))
	}
}
