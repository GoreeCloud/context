//go:build linux

package lab

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"syscall"
	"time"
)

// Each operating system account that reaches the service has an allowance of its
// own, so that one busy or broken program cannot keep the others waiting. The
// kernel says which account it is; a caller cannot claim to be another one.
// Programs under the same account share one allowance.
//
// These numbers also keep the service inside its unit's limits: every piece of
// work may block one thread, and TasksMax ends a service that needs more.
const (
	maxAccounts    = 8 // With open connections at the same moment.
	maxConnections = 32
	maxRefusals    = 64 // Answered at the same moment. More are only closed.
	refusalTime    = 200 * time.Millisecond
	longestWait    = 5 * time.Second
)

type kind int

const (
	asking  kind = iota // Compile a package.
	looking             // Read public keys or the current pointer.
	writing             // Deliver a signed document.
	kinds
)

type allowance struct {
	parallel  int     // At the same moment. More wait for a short time.
	burst     float64 // At once, after a quiet time.
	perSecond float64 // For as long as it takes.
}

// The list of used requests holds 4096 for up to five minutes each. Six accounts
// that ask as fast as they may, without a pause, cannot fill it.
var allowances = [kinds]allowance{asking: {2, 60, 2}, looking: {2, 240, 8}, writing: {1, 30, 1}}

type usage struct {
	connections int
	busy        int // Pieces of work running or waiting.
	slots       [kinds]chan struct{}
	left        [kinds]float64
	at          time.Time
}

type fair struct {
	mu       sync.Mutex
	accounts map[int]*usage
	now      func() time.Time
	wait     time.Duration
}

func newFair() *fair { return &fair{accounts: map[int]*usage{}, now: time.Now, wait: longestWait} }

// of returns an account's usage, with its allowance topped up. Accounts that are
// quiet and full again are forgotten.
func (f *fair) of(uid int) *usage {
	now := f.now()
	for id, u := range f.accounts {
		full := true
		for k, a := range allowances {
			u.left[k] = min(a.burst, u.left[k]+a.perSecond*max(0, now.Sub(u.at).Seconds()))
			full = full && u.left[k] == a.burst
		}
		u.at = now
		if full && u.connections == 0 && u.busy == 0 && id != uid {
			delete(f.accounts, id)
		}
	}
	u := f.accounts[uid]
	if u == nil {
		u = &usage{at: now}
		for k, a := range allowances {
			u.slots[k], u.left[k] = make(chan struct{}, a.parallel), a.burst
		}
		f.accounts[uid] = u
	}
	return u
}

func (f *fair) connect(uid int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	others := 0
	for id, u := range f.accounts {
		if id != uid && u.connections > 0 {
			others++
		}
	}
	u := f.of(uid)
	if others >= maxAccounts || u.connections >= maxConnections {
		return false
	}
	u.connections++
	return true
}

func (f *fair) disconnect(uid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.of(uid).connections--
}

// begin asks for permission to do one piece of work. If it is given, end must be
// called.
func (f *fair) begin(ctx context.Context, uid int, k kind) (end func(), ok bool) {
	f.mu.Lock()
	u := f.of(uid)
	if u.left[k] < 1 {
		f.mu.Unlock()
		return nil, false
	}
	u.left[k]--
	u.busy++
	f.mu.Unlock()
	done := func() {
		f.mu.Lock()
		u.busy--
		f.mu.Unlock()
	}
	end = func() { <-u.slots[k]; done() }
	t := time.NewTimer(f.wait)
	defer t.Stop()
	select {
	case u.slots[k] <- struct{}{}:
		return end, true
	case <-t.C:
	case <-ctx.Done():
	}
	// If both happened at once, the choice above was random. A free place counts.
	select {
	case u.slots[k] <- struct{}{}:
		return end, true
	default:
	}
	done()
	return nil, false
}

// fairListener accepts connections within each account's allowance and answers
// the others that they have to wait.
type fairListener struct {
	net.Listener
	f       *fair
	refusal chan struct{}
}

func (f *fair) listener(l net.Listener) fairListener {
	return fairListener{l, f, make(chan struct{}, maxRefusals)}
}

type fairConn struct {
	net.Conn
	uid  int
	once sync.Once
	f    *fair
}

func (c *fairConn) Close() error {
	e := c.Conn.Close()
	c.once.Do(func() { c.f.disconnect(c.uid) })
	return e
}

func (l fairListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		uid, ok := peer(c)
		if ok && l.f.connect(uid) {
			return &fairConn{Conn: c, uid: uid, f: l.f}, nil
		}
		select {
		case l.refusal <- struct{}{}:
			go func() {
				refuse(c)
				<-l.refusal
			}()
		default:
			_ = c.Close()
		}
	}
}

// refuse answers that there is too much at the moment. The request is read
// first: an answer that comes before the question, or a connection that is
// closed with half a question in it, looks like a broken service.
func refuse(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(refusalTime))
	_, _ = c.Read(make([]byte, 4096))
	_ = c.SetDeadline(time.Now().Add(refusalTime))
	if _, e := io.WriteString(c, "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n"); e != nil {
		return
	}
	if u, ok := c.(*net.UnixConn); ok {
		_ = u.CloseWrite()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(c, maxBundle))
}

// peer returns the account at the other end, as the kernel recorded it when the
// connection was made.
func peer(c net.Conn) (int, bool) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, e := u.SyscallConn()
	if e != nil {
		return 0, false
	}
	var who *syscall.Ucred
	if ce := raw.Control(func(fd uintptr) {
		who, e = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); ce != nil || e != nil || who == nil {
		return 0, false
	}
	return int(who.Uid), true
}

type accountKey struct{}

func withAccount(ctx context.Context, c net.Conn) context.Context {
	if f, ok := c.(*fairConn); ok {
		return context.WithValue(ctx, accountKey{}, f.uid)
	}
	return ctx
}

// account is who sent a request. Everything that did not come through the
// listener shares one allowance.
func account(r *http.Request) int {
	if uid, ok := r.Context().Value(accountKey{}).(int); ok {
		return uid
	}
	return -1
}

func tooBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	reply(w, http.StatusTooManyRequests, map[string]string{"error": "busy"})
}

// dial reaches the service. The queue in front of a socket can be full for a
// moment, even though the service would let this account in.
func dial(ctx context.Context, path string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, longestWait)
	defer cancel()
	for {
		var d net.Dialer
		c, e := d.DialContext(ctx, "unix", path)
		if e == nil {
			return c, nil
		}
		if !isQueueFull(e) {
			var t net.Error
			if errors.As(e, &t) && t.Timeout() {
				return nil, syscall.EAGAIN // Only a full queue makes a local socket slow.
			}
			return nil, e
		}
		select {
		case <-ctx.Done():
			return nil, e
		case <-time.After(time.Duration(1+rand.IntN(20)) * time.Millisecond):
		}
	}
}
