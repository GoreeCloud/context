//go:build linux

package lab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// paused is a limiter whose clock stands still and that does not wait.
func paused() (*fair, *time.Time) {
	now := time.Unix(1000, 0)
	f := newFair()
	f.now, f.wait = func() time.Time { return now }, time.Millisecond
	return f, &now
}

// spend does pieces of work until one is refused.
func spend(f *fair, uid int, k kind) int {
	for n := 0; ; n++ {
		end, ok := f.begin(ctx, uid, k)
		if !ok {
			return n
		}
		end()
	}
}

func TestEachAccountHasItsOwnAllowance(t *testing.T) {
	f, now := paused()
	for k, a := range allowances {
		if n := spend(f, 1, kind(k)); n != int(a.burst) {
			t.Fatal(k, n)
		}
	}
	// Another account, and each kind of work, has the full allowance.
	if n := spend(f, 2, asking); n != int(allowances[asking].burst) {
		t.Fatal(n)
	}
	*now = now.Add(3 * time.Second)
	for k, a := range allowances {
		if n := spend(f, 1, kind(k)); n != int(3*a.perSecond) {
			t.Fatal(k, n)
		}
	}
	// A clock that goes back gives nothing away and takes nothing.
	end, _ := f.begin(ctx, 5, asking)
	end()
	*now = now.Add(-time.Hour)
	if n, m := spend(f, 1, asking), spend(f, 5, asking); n != 0 || m != int(allowances[asking].burst)-1 {
		t.Fatal(n, m)
	}
	*now = now.Add(24 * time.Hour)
	if n := spend(f, 1, asking); n != int(allowances[asking].burst) {
		t.Fatal("saved up", n)
	}
}

func TestWorkAtTheSameMoment(t *testing.T) {
	f, _ := paused()
	var ends []func()
	for range allowances[asking].parallel {
		end, ok := f.begin(ctx, 1, asking)
		if !ok {
			t.Fatal("refused too early")
		}
		ends = append(ends, end)
	}
	if _, ok := f.begin(ctx, 1, asking); ok {
		t.Fatal("no limit")
	}
	for _, x := range []struct {
		uid int
		k   kind
	}{{2, asking}, {1, looking}, {1, writing}} {
		end, ok := f.begin(ctx, x.uid, x.k)
		if !ok {
			t.Fatal("held up by other work:", x)
		}
		end()
	}
	// A free place is never missed, however short the waiting time is.
	f.wait = 0
	for range 200 {
		end, ok := f.begin(ctx, 3, looking)
		if !ok {
			t.Fatal("a free place was missed")
		}
		end()
	}
	// Waiting ends when a place is free, or when the caller goes away.
	f.wait = time.Minute
	gone, stop := context.WithCancel(ctx)
	time.AfterFunc(20*time.Millisecond, stop)
	if _, ok := f.begin(gone, 1, asking); ok || gone.Err() == nil {
		t.Fatal("did not wait, or not for the caller")
	}
	time.AfterFunc(20*time.Millisecond, ends[0])
	end, ok := f.begin(ctx, 1, asking)
	if !ok {
		t.Fatal("a free place was not used")
	}
	end()
	ends[1]()
	// ends[0] runs beside this and may not be done yet.
	for i := 0; ; i++ {
		f.mu.Lock()
		u := *f.accounts[1]
		f.mu.Unlock()
		if u.busy == 0 && len(u.slots[asking]) == 0 {
			break
		}
		if i == 200 {
			t.Fatal("places were lost", u)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestQuietAccountsAreForgotten(t *testing.T) {
	f, now := paused()
	end, _ := f.begin(ctx, 1, asking)
	f.connect(2)
	spend(f, 3, asking)
	*now = now.Add(time.Second)
	f.connect(4)
	if len(f.accounts) != 4 {
		t.Fatal("forgot an account whose allowance is not full", len(f.accounts))
	}
	*now = now.Add(time.Hour)
	f.disconnect(4)
	if f.accounts[1] == nil || f.accounts[2] == nil || f.accounts[3] != nil {
		t.Fatal("wrong ones forgotten", f.accounts)
	}
	end()
	f.disconnect(2)
	*now = now.Add(time.Hour)
	if f.connect(5); len(f.accounts) != 1 {
		t.Fatal(f.accounts)
	}
}

func TestConnectionsAreLimited(t *testing.T) {
	f, _ := paused()
	for range maxConnections {
		if !f.connect(1) {
			t.Fatal("refused too early")
		}
	}
	if f.connect(1) || !f.connect(2) {
		t.Fatal("wrong account refused")
	}
	f.disconnect(1)
	if !f.connect(1) || f.connect(1) {
		t.Fatal("a closed connection still counts, or counts twice")
	}
	for uid := 3; uid <= maxAccounts; uid++ {
		if !f.connect(uid) {
			t.Fatal(uid)
		}
	}
	if f.connect(99) {
		t.Fatal("no limit on accounts")
	}
	if !f.connect(2) {
		t.Fatal("an account that is already there was refused")
	}
	f.disconnect(3)
	if !f.connect(99) {
		t.Fatal("no room after one left")
	}
}

// Six accounts that never stop asking must leave room in the list of used
// requests, or they would lock everyone out.
func TestUsedRequestsFit(t *testing.T) {
	a := allowances[asking]
	if n := 6 * (a.burst + a.perSecond*300); n > 4096 {
		t.Fatal(n)
	}
}

func TestClosingTwiceCountsOnce(t *testing.T) {
	f, _ := paused()
	f.connect(1)
	f.connect(1)
	a, b := net.Pipe()
	defer b.Close()
	c := &fairConn{Conn: a, uid: 1, f: f}
	_, _ = c.Close(), c.Close()
	if f.accounts[1].connections != 1 {
		t.Fatal(f.accounts[1].connections)
	}
}

func TestPeer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	l, e := net.Listen("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c, e := net.Dial("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	s, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	if uid, ok := peer(s); !ok || uid != os.Geteuid() {
		t.Fatal(uid, ok)
	}
	_ = s.Close()
	if _, ok := peer(s); ok {
		t.Fatal("a closed connection has an account")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, ok := peer(a); ok {
		t.Fatal("not a local socket")
	}
}

// The running service: too many connections are answered, not left hanging, and
// closing them makes room again.
func TestServiceTurnsAwayTooMany(t *testing.T) {
	r := setup(t)
	r.issue()
	r.serve(time.Now)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for range maxConnections {
		c, e := net.Dial("unix", r.h.socket())
		if e != nil {
			t.Fatal(e)
		}
		held = append(held, c)
	}
	for i := range maxRefusals + 5 {
		c, e := net.Dial("unix", r.h.socket())
		if e != nil {
			t.Fatal(e)
		}
		if i == 0 { // The answer waits for the question.
			_ = c.SetDeadline(time.Now().Add(refusalTime / 4))
			if n, e := c.Read(make([]byte, 1)); n != 0 || !isTimeout(e) {
				t.Fatal(n, e)
			}
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, e = io.WriteString(c, "GET /v1/keys HTTP/1.1\r\nHost: x\r\n\r\n"); e != nil {
			t.Fatal(e)
		}
		raw, e := io.ReadAll(c)
		_ = c.Close()
		if e != nil || !strings.HasPrefix(string(raw), "HTTP/1.1 429 ") || !strings.Contains(string(raw), "\r\nRetry-After: 1\r\n") {
			t.Fatalf("%d %q %v", i, raw, e)
		}
	}
	var e error
	for range 20 {
		if e = r.ask(); !errors.Is(e, ErrBusy) || errors.Is(e, ErrRefused) {
			t.Fatal(e)
		}
	}
	// More than can be answered: closed, which is still not "not running".
	var more []net.Conn
	for range 2 * maxRefusals {
		c, e := net.Dial("unix", r.h.socket())
		if e != nil {
			t.Fatal(e)
		}
		more = append(more, c)
	}
	if e = r.ask(); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	for i, c := range more {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, e := io.ReadAll(c); isTimeout(e) {
			t.Fatal("left hanging:", i)
		}
	}
	for _, c := range append(held, more...) {
		_ = c.Close()
	}
	held = nil
	for i := 0; ; i++ {
		if e = r.ask(); e == nil {
			break
		}
		if i == 100 {
			t.Fatal(e)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func isTimeout(e error) bool {
	var t net.Error
	return errors.As(e, &t) && t.Timeout()
}

// A renewal between signing and answering must not look like a refusal.
func TestAskingDuringARenewal(t *testing.T) {
	r := setup(t)
	r.issue()
	r.serve(time.Now)
	signed, renewals, destination, text := 0, 0, "local", 0
	sign := func(ctx context.Context) (question, error) {
		env, e := r.h.sign(ctx, r.agent, destination, "linux", "", 100, time.Now())
		if signed++; signed <= renewals {
			text++ // Two approvals of the same files in one second are the same.
			r.write("note.md", fmt.Sprint("note text ", text))
			r.issue()
		}
		return env, e
	}
	for _, x := range []struct {
		renewals    int
		destination string
		signed      int
		ok          bool
	}{{0, "local", 1, true}, {1, "local", 2, true}, {9, "local", 2, false}, {0, "elsewhere", 1, false}, {1, "elsewhere", 2, false}} {
		signed, renewals, destination = 0, x.renewals, x.destination
		p, e := r.h.exchange(ctx, sign)
		if (e == nil) != x.ok || (len(p.Entries) > 0) != x.ok || signed != x.signed || !x.ok && !errors.Is(e, ErrRefused) {
			t.Errorf("%+v: signed %d, %v", x, signed, e)
		}
	}
	// The same for an assistant.
	signed, renewals, destination = 0, 1, "local"
	got := r.h.mcpServer(100, func(ctx context.Context, _ string, _ int) (question, error) { return sign(ctx) }).Tools[0].Call(ctx, map[string]json.RawMessage{})
	if got.IsError || signed != 2 {
		t.Fatal(got, signed)
	}
}

func TestBusyIsNotARefusal(t *testing.T) {
	r := setup(t)
	r.issue()
	s, e := r.h.handler(time.Now)
	if e != nil {
		t.Fatal(e)
	}
	s.fair, _ = paused()
	r.answer(s)
	for i := range int(allowances[asking].burst) {
		if e = r.ask(); e != nil {
			t.Fatal(i, e)
		}
	}
	if e = r.ask(); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	if s.fair.accounts[os.Geteuid()] == nil || s.fair.accounts[-1] != nil {
		t.Fatal("the requests were counted for the wrong account")
	}
	// The assistant hears that it may try again, not that nothing is there.
	sign := func(context.Context, string, int) (question, error) { return question{}, nil }
	got := r.h.mcpServer(100, sign).Tools[0].Call(ctx, map[string]json.RawMessage{})
	if !got.IsError || !strings.Contains(got.Text, "Context is busy") || strings.Contains(got.Text, "refused") {
		t.Fatal(got)
	}
	// Everything else goes on, and unknown addresses are counted too.
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/v1/current", nil))
	if w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	spend(s.fair, -1, looking)
	for _, path := range []string{"/v1/current", "/v1/keys", "/other"} {
		w = httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
			t.Fatal(path, w.Code)
		}
	}
}

// answer runs a service with changed limits on the lab's own socket.
func (r *rig) answer(s *service) {
	r.t.Helper()
	l, e := r.h.listen()
	if e != nil {
		r.t.Fatal(e)
	}
	srv := s.server()
	go func() { _ = srv.Serve(s.fair.listener(l)) }()
	r.t.Cleanup(func() { _ = srv.Close(); _ = s.files.Close() })
}

// The queue in front of the socket is full, as during a flood of connections.
func TestDialWaitsForTheQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	fd, e := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(fd)
	if e = errors.Join(syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}), syscall.Listen(fd, 0)); e != nil {
		t.Fatal(e)
	}
	c, e := dial(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for i := range 200 { // The time can also run out in the middle of a try.
		soon, stop := context.WithTimeout(ctx, time.Duration(5+i%10)*time.Millisecond)
		_, e = dial(soon, path)
		stop()
		if !isQueueFull(e) {
			t.Fatal("the queue is not full, or that is not said:", e)
		}
	}
	time.AfterFunc(100*time.Millisecond, func() {
		if n, _, e := syscall.Accept(fd); e == nil {
			_ = syscall.Close(n)
		}
	})
	again, e := dial(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	_ = again.Close()
	// The same, as a program sees it: busy, not "not running".
	r := setup(t)
	full, e := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(full)
	if e = errors.Join(syscall.Bind(full, &syscall.SockaddrUnix{Name: r.h.socket()}), syscall.Listen(full, 0)); e != nil {
		t.Fatal(e)
	}
	first, e := net.Dial("unix", r.h.socket())
	if e != nil {
		t.Fatal(e)
	}
	defer first.Close()
	var out current
	if e = r.h.call(ctx, http.MethodGet, "/v1/current", nil, &out); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	// Nobody listens: no waiting.
	start := time.Now()
	if _, e = dial(ctx, path+"x"); e == nil || time.Since(start) > time.Second {
		t.Fatal(e)
	}
}
