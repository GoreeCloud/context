// Package mcp is a small Model Context Protocol server for local tools. It
// speaks only the stateless 2026-07-28 revision over newline-delimited
// messages, as in the stdio transport. It has no initialize handshake, session,
// HTTP listener or legacy fallback.
//
// Specification: https://modelcontextprotocol.io/specification/2026-07-28
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GoreeCloud/context/internal/strictjson"
)

// Version is the only protocol revision served.
const Version = "2026-07-28"

const (
	maxLine     = 256 * 1024
	maxParallel = 4
	cacheMillis = 3600000
	// defaultDrain is how long accepted calls may take to finish after the
	// input closes.
	defaultDrain = 5 * time.Second

	metaPrefix = "io.modelcontextprotocol/"

	codeParse       = -32700
	codeRequest     = -32600
	codeMethod      = -32601
	codeParams      = -32602
	codeInternal    = -32603
	codeUnsupported = -32022
)

// Result is what a tool returns. A failed call is a normal result with IsError
// set, so the model can read why.
type Result struct {
	Text       string
	Structured any
	IsError    bool
}

type Tool struct {
	Name, Title, Description string
	Input, Output            json.RawMessage
	// Call must validate its arguments and stop when ctx ends.
	Call func(ctx context.Context, arguments map[string]json.RawMessage) Result
}

type Server struct {
	Name, Version, Instructions string
	Tools                       []Tool
	PerMinute                   int // Limit on tool calls, for the whole process.

	drain time.Duration // Zero means defaultDrain. Tests shorten it.
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// running is one accepted call. Its address tells a call apart from a later one
// that reuses the same ID after a cancellation.
type running struct{ stop context.CancelFunc }

type object map[string]json.RawMessage

type conn struct {
	s      *Server
	out    io.Writer
	outMu  sync.Mutex // Guards out. Held during a write, which a client can stall.
	broken atomic.Bool
	mu     sync.Mutex // Guards active and calls. Never held during a write.
	active map[string]*running
	calls  []time.Time
	slots  chan struct{}
	wg     sync.WaitGroup
}

// Serve handles messages until in ends or ctx is done. Each request is judged
// on its own content; nothing is remembered from earlier ones except limits.
//
// It returns when ctx is done even if the client has stopped reading. A write
// may then still be waiting, so the caller should exit or close out.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &conn{s: s, out: out, active: map[string]*running{}, slots: make(chan struct{}, maxParallel)}
	ended := make(chan error, 1)
	go func() { ended <- c.loop(ctx, in) }()
	select {
	case e := <-ended:
		return e
	case <-ctx.Done():
		return nil
	}
}

func (c *conn) loop(ctx context.Context, in io.Reader) error {
	type item struct {
		line []byte
		long bool
		err  error
	}
	lines := make(chan item)
	go func() {
		r := bufio.NewReaderSize(in, 64*1024)
		for {
			line, long, err := readLine(r)
			select {
			case lines <- item{line, long, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case i := <-lines:
			if i.long {
				c.fail(nil, codeRequest, "Message too large", nil)
			} else if len(bytes.TrimSpace(i.line)) != 0 {
				c.message(ctx, i.line)
			}
			if c.broken.Load() {
				return errors.New("the client stopped reading")
			}
			if i.err == nil {
				continue
			}
			// Input closed: let calls already accepted finish, briefly.
			drain := c.s.drain
			if drain == 0 {
				drain = defaultDrain
			}
			done := make(chan struct{})
			go func() { c.wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(drain):
			case <-ctx.Done():
			}
			if i.err == io.EOF {
				return nil
			}
			return errors.New("input failed")
		}
	}
}

// readLine returns one line, or long when it exceeded the limit. The rest of a
// long line is discarded without being stored.
func readLine(r *bufio.Reader) (line []byte, long bool, err error) {
	for {
		part, e := r.ReadSlice('\n')
		if !long {
			if len(line)+len(part) > maxLine {
				line, long = nil, true
			} else {
				line = append(line, part...)
			}
		}
		if e == bufio.ErrBufferFull {
			continue
		}
		return line, long, e
	}
}

func (c *conn) write(v any) {
	raw, e := json.Marshal(v)
	if e != nil {
		return
	}
	c.outMu.Lock()
	defer c.outMu.Unlock()
	if _, e = c.out.Write(append(raw, '\n')); e != nil {
		c.broken.Store(true)
	}
}

func (c *conn) fail(id json.RawMessage, code int, message string, data any) {
	m := map[string]any{"jsonrpc": "2.0", "error": rpcError{code, message, data}}
	if id != nil {
		m["id"] = id
	}
	c.write(m)
}

func (c *conn) complete(id json.RawMessage, result map[string]any) {
	result["resultType"] = "complete"
	result["_meta"] = map[string]any{metaPrefix + "serverInfo": map[string]string{"name": c.s.Name, "version": c.s.Version}}
	c.write(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func decode(raw json.RawMessage) (object, bool) {
	var o object
	if json.Unmarshal(raw, &o) != nil || o == nil {
		return nil, false
	}
	return o, true
}

func text(raw json.RawMessage) (string, bool) {
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return "", false
	}
	return *s, true
}

var integer = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,15})$`)

// identify returns a comparison key for a request ID: a string or an integer.
func identify(raw json.RawMessage) (string, bool) {
	if len(raw) > 512 {
		return "", false
	}
	if s, ok := text(raw); ok {
		return "s" + s, true
	}
	if integer.Match(raw) {
		return "n" + string(raw), true
	}
	return "", false
}

func (c *conn) message(ctx context.Context, line []byte) {
	if !strictjson.Valid(line) {
		if json.Valid(line) {
			c.fail(nil, codeRequest, "Invalid request: duplicate names, deep nesting or invalid text", nil)
		} else {
			c.fail(nil, codeParse, "Parse error", nil)
		}
		return
	}
	m, ok := decode(line)
	if !ok {
		c.fail(nil, codeRequest, "Invalid request", nil)
		return
	}
	id, has := m["id"]
	key, valid := "", true
	if has {
		key, valid = identify(id)
	}
	version, _ := text(m["jsonrpc"])
	method, named := text(m["method"])
	if !valid || version != "2.0" {
		c.fail(nil, codeRequest, "Invalid request", nil)
		return
	}
	if !named {
		// Clients must not send responses. Never answer one.
		if m["result"] == nil && m["error"] == nil {
			if !has {
				id = nil
			}
			c.fail(id, codeRequest, "Invalid request", nil)
		}
		return
	}
	if !has {
		if method == "notifications/cancelled" {
			c.cancel(m["params"])
		}
		return
	}
	c.request(ctx, id, key, method, m["params"])
}

func (c *conn) cancel(params json.RawMessage) {
	p, ok := decode(params)
	if !ok {
		return
	}
	key, ok := identify(p["requestId"])
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.active[key]; ok {
		delete(c.active, key) // Its result will not be sent.
		r.stop()
	}
}

func (c *conn) request(ctx context.Context, id json.RawMessage, key, method string, params json.RawMessage) {
	p, ok := decode(params)
	if method == "initialize" {
		// The only diagnostic an older client can show its user.
		asked, _ := text(p["protocolVersion"])
		c.unsupported(id, asked)
		return
	}
	if !ok {
		c.fail(id, codeParams, "Missing params._meta", nil)
		return
	}
	meta, ok := decode(p["_meta"])
	if !ok {
		c.fail(id, codeParams, "Missing params._meta", nil)
		return
	}
	asked, ok := text(meta[metaPrefix+"protocolVersion"])
	if !ok {
		c.fail(id, codeParams, "Missing _meta "+metaPrefix+"protocolVersion", nil)
		return
	}
	if asked != Version {
		c.unsupported(id, asked)
		return
	}
	if _, ok = decode(meta[metaPrefix+"clientCapabilities"]); !ok {
		c.fail(id, codeParams, "Missing _meta "+metaPrefix+"clientCapabilities", nil)
		return
	}
	switch method {
	case "server/discover":
		c.complete(id, map[string]any{"supportedVersions": []string{Version}, "capabilities": map[string]any{"tools": map[string]any{}}, "instructions": c.s.Instructions, "ttlMs": cacheMillis, "cacheScope": "private"})
	case "tools/list":
		if raw, ok := p["cursor"]; ok && string(raw) != "null" {
			c.fail(id, codeParams, "Unknown cursor", nil)
			return
		}
		c.complete(id, map[string]any{"tools": c.s.list(), "ttlMs": cacheMillis, "cacheScope": "private"})
	case "tools/call":
		c.call(ctx, id, key, p)
	default:
		c.fail(id, codeMethod, "Method not found", nil)
	}
}

func (c *conn) unsupported(id json.RawMessage, asked string) {
	if len(asked) > 64 {
		asked = asked[:64]
	}
	c.fail(id, codeUnsupported, "Unsupported protocol version. This server supports only MCP "+Version, map[string]any{"supported": []string{Version}, "requested": asked})
}

func (s *Server) list() []map[string]any {
	out := []map[string]any{}
	for _, t := range s.Tools {
		m := map[string]any{"name": t.Name, "title": t.Title, "description": t.Description, "inputSchema": t.Input, "annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false}}
		if t.Output != nil {
			m["outputSchema"] = t.Output
		}
		out = append(out, m)
	}
	return out
}

// admit applies the per-minute limit. The caller holds c.mu.
func (c *conn) admit(now time.Time) bool {
	kept := c.calls[:0]
	for _, t := range c.calls {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	c.calls = kept
	if len(c.calls) >= c.s.PerMinute {
		return false
	}
	c.calls = append(c.calls, now)
	return true
}

func toolResult(r Result) map[string]any {
	m := map[string]any{"content": []map[string]string{{"type": "text", "text": r.Text}}, "isError": r.IsError}
	if r.Structured != nil {
		m["structuredContent"] = r.Structured
	}
	return m
}

func (c *conn) call(ctx context.Context, id json.RawMessage, key string, p object) {
	name, _ := text(p["name"])
	var tool *Tool
	for i := range c.s.Tools {
		if c.s.Tools[i].Name == name {
			tool = &c.s.Tools[i]
		}
	}
	if tool == nil {
		c.fail(id, codeParams, "Unknown tool", nil)
		return
	}
	arguments := object{}
	if raw, ok := p["arguments"]; ok {
		if arguments, ok = decode(raw); !ok {
			c.fail(id, codeParams, "arguments must be an object", nil)
			return
		}
	}
	c.mu.Lock()
	if _, busy := c.active[key]; busy {
		c.mu.Unlock()
		c.fail(nil, codeRequest, "Request ID is already in use", nil)
		return
	}
	limited := !c.admit(time.Now())
	if !limited {
		select {
		case c.slots <- struct{}{}:
		default:
			limited = true
		}
	}
	if limited {
		c.mu.Unlock()
		c.complete(id, toolResult(Result{Text: "Too many requests. Try again later.", IsError: true}))
		return
	}
	run, stop := context.WithCancel(ctx)
	mine := &running{stop}
	c.active[key] = mine
	c.wg.Add(1)
	c.mu.Unlock()
	go func() {
		defer c.wg.Done()
		defer func() { <-c.slots }()
		defer stop()
		r, ok := invoke(run, tool, arguments)
		c.mu.Lock()
		wanted := c.active[key] == mine
		if wanted {
			delete(c.active, key)
		}
		c.mu.Unlock()
		switch {
		case !wanted:
		case !ok:
			c.fail(id, codeInternal, "Internal error", nil)
		default:
			c.complete(id, toolResult(r))
		}
	}()
}

// invoke keeps a failing tool from ending the server or leaking details.
func invoke(ctx context.Context, t *Tool, arguments object) (r Result, ok bool) {
	defer func() {
		if recover() != nil {
			r, ok = Result{}, false
		}
	}()
	return t.Call(ctx, arguments), true
}
