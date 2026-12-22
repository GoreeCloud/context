package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const good = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

type answer struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  map[string]any  `json:"result"`
	Error   *struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	} `json:"error"`
}

// peer is one independent connection.
type peer struct {
	t    *testing.T
	in   *io.PipeWriter
	out  *bufio.Reader
	done chan error
}

func connect(t *testing.T, s *Server) *peer {
	t.Helper()
	ir, iw := io.Pipe()
	or, ow := io.Pipe()
	p := &peer{t: t, in: iw, out: bufio.NewReader(or), done: make(chan error, 1)}
	go func() { e := s.Serve(context.Background(), ir, ow); _ = ow.Close(); p.done <- e }()
	t.Cleanup(func() { _ = iw.Close(); _ = or.Close() })
	return p
}
func (p *peer) send(line string) {
	p.t.Helper()
	if _, e := io.WriteString(p.in, line+"\n"); e != nil {
		p.t.Fatal(e)
	}
}
func (p *peer) read() answer {
	p.t.Helper()
	type got struct {
		b []byte
		e error
	}
	c := make(chan got, 1)
	go func() { b, e := p.out.ReadBytes('\n'); c <- got{b, e} }()
	select {
	case g := <-c:
		var a answer
		if g.e != nil || json.Unmarshal(g.b, &a) != nil || a.JSONRPC != "2.0" || (a.Result == nil) == (a.Error == nil) {
			p.t.Fatalf("bad message %q %v", g.b, g.e)
		}
		return a
	case <-time.After(5 * time.Second):
		p.t.Fatal("no answer")
		panic("unreachable")
	}
}
func (p *peer) ask(line string) answer { p.t.Helper(); p.send(line); return p.read() }

func request(id, method, extra string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":%q,"params":{%s%s}}`, id, method, good, extra)
}

func server(calls *atomic.Int32, call func(context.Context) Result) *Server {
	return &Server{Name: "test", Version: "1", Instructions: "how", PerMinute: 1000, Tools: []Tool{{Name: "echo", Title: "Echo", Description: "d", Input: json.RawMessage(`{"type":"object"}`), Output: json.RawMessage(`{"type":"object"}`), Call: func(ctx context.Context, a map[string]json.RawMessage) Result {
		calls.Add(1)
		if call != nil {
			return call(ctx)
		}
		return Result{Text: string(a["x"]), Structured: a}
	}}}}
}

func TestRoundTrip(t *testing.T) {
	var n atomic.Int32
	p := connect(t, server(&n, nil))
	// The first message is a tool call: no handshake or discovery is needed.
	a := p.ask(request(`"a1"`, "tools/call", `,"name":"echo","arguments":{"x":7}`))
	if string(a.ID) != `"a1"` || a.Error != nil || a.Result["resultType"] != "complete" || a.Result["isError"] != false {
		t.Fatalf("%+v", a)
	}
	c := a.Result["content"].([]any)[0].(map[string]any)
	if c["type"] != "text" || c["text"] != "7" || a.Result["structuredContent"].(map[string]any)["x"] != 7.0 {
		t.Fatalf("%+v", a)
	}
	info := a.Result["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any)
	if info["name"] != "test" || info["version"] != "1" {
		t.Fatalf("%+v", a)
	}
	a = p.ask(request("2", "server/discover", ""))
	if v := a.Result["supportedVersions"].([]any); string(a.ID) != "2" || len(v) != 1 || v[0] != "2026-07-28" || a.Result["ttlMs"].(float64) < 0 || a.Result["cacheScope"] != "private" || a.Result["instructions"] != "how" || a.Result["resultType"] != "complete" {
		t.Fatalf("%+v", a)
	}
	if caps := a.Result["capabilities"].(map[string]any); len(caps) != 1 || len(caps["tools"].(map[string]any)) != 0 {
		t.Fatalf("claims more than it does: %v", caps)
	}
	a = p.ask(request("3", "tools/list", ""))
	tools := a.Result["tools"].([]any)
	if tool := tools[0].(map[string]any); len(tools) != 1 || tool["name"] != "echo" || tool["inputSchema"] == nil || tool["outputSchema"] == nil || a.Result["ttlMs"].(float64) < 0 || a.Result["cacheScope"] != "private" || a.Result["resultType"] != "complete" {
		t.Fatalf("%+v", a)
	}
	// Closing the input ends the server cleanly.
	_ = p.in.Close()
	if e := <-p.done; e != nil {
		t.Fatal(e)
	}
}

func TestEachRequestStandsAlone(t *testing.T) {
	var n atomic.Int32
	s := server(&n, nil)
	one, two := connect(t, s), connect(t, s)
	for i, p := range []*peer{one, two, one} {
		if a := p.ask(request("1", "tools/call", `,"name":"echo"`)); a.Error != nil {
			t.Fatal(i, a.Error)
		}
	}
	// A good request does not vouch for a later one on the same connection.
	if a := one.ask(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`); a.Error == nil || a.Error.Code != -32602 {
		t.Fatalf("%+v", a)
	}
	if n.Load() != 3 {
		t.Fatal(n.Load())
	}
}

func TestRefusedMessages(t *testing.T) {
	var n atomic.Int32
	p := connect(t, server(&n, nil))
	call := func(meta string) string {
		return `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","_meta":` + meta + `}}`
	}
	const ver, caps = `"io.modelcontextprotocol/protocolVersion"`, `"io.modelcontextprotocol/clientCapabilities"`
	for name, c := range map[string]struct {
		line string
		code int
		id   string
	}{
		"not JSON":               {"{", -32700, ""},
		"two documents":          {"{} {}", -32700, ""},
		"batch":                  {"[" + request("9", "tools/list", "") + "]", -32600, ""},
		"duplicate name":         {`{"jsonrpc":"2.0","id":9,"id":8,"method":"tools/list"}`, -32600, ""},
		"duplicate name in call": {request("9", "tools/call", `,"name":"echo","name":"echo"`), -32600, ""},
		"null":                   {"null", -32600, ""},
		"null id":                {request("null", "tools/list", ""), -32600, ""},
		"fractional id":          {request("1.5", "tools/list", ""), -32600, ""},
		"object id":              {request("{}", "tools/list", ""), -32600, ""},
		"long id":                {request(`"`+strings.Repeat("a", 600)+`"`, "tools/list", ""), -32600, ""},
		"old JSON-RPC":           {strings.Replace(request("9", "tools/list", ""), `"2.0"`, `"1.0"`, 1), -32600, ""},
		"no method":              {`{"jsonrpc":"2.0","id":9}`, -32600, "9"},
		"no params":              {`{"jsonrpc":"2.0","id":9,"method":"tools/call"}`, -32602, "9"},
		"params list":            {`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":[]}`, -32602, "9"},
		"no _meta":               {`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo"}}`, -32602, "9"},
		"null _meta":             {call("null"), -32602, "9"},
		"no version":             {call(`{` + caps + `:{}}`), -32602, "9"},
		"version not text":       {call(`{` + ver + `:20260728,` + caps + `:{}}`), -32602, "9"},
		"no capabilities":        {call(`{` + ver + `:"2026-07-28"}`), -32602, "9"},
		"null capabilities":      {call(`{` + ver + `:"2026-07-28",` + caps + `:null}`), -32602, "9"},
		"capabilities list":      {call(`{` + ver + `:"2026-07-28",` + caps + `:[]}`), -32602, "9"},
		"wrong case":             {call(`{"io.modelcontextprotocol/ProtocolVersion":"2026-07-28",` + caps + `:{}}`), -32602, "9"},
		"older version":          {call(`{` + ver + `:"2025-11-25",` + caps + `:{}}`), -32022, "9"},
		"unknown version":        {call(`{` + ver + `:"1900-01-01",` + caps + `:{}}`), -32022, "9"},
		"legacy initialize":      {`{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`, -32022, "9"},
		"modern initialize":      {request("9", "initialize", ""), -32022, "9"},
		"bare initialize":        {`{"jsonrpc":"2.0","id":9,"method":"initialize"}`, -32022, "9"},
		"unknown method":         {request("9", "resources/list", ""), -32601, "9"},
		"unknown tool":           {request("9", "tools/call", `,"name":"Echo"`), -32602, "9"},
		"no tool name":           {request("9", "tools/call", ""), -32602, "9"},
		"argument list":          {request("9", "tools/call", `,"name":"echo","arguments":[]`), -32602, "9"},
		"null arguments":         {request("9", "tools/call", `,"name":"echo","arguments":null`), -32602, "9"},
		"cursor":                 {request("9", "tools/list", `,"cursor":"x"`), -32602, "9"},
		"too large":              {request("9", "tools/call", `,"name":"echo","arguments":{"x":"`+strings.Repeat("a", maxLine)+`"}`), -32600, ""},
		"notification with id":   {request("9", "notifications/cancelled", ""), -32601, "9"},
	} {
		a := p.ask(c.line)
		if a.Error == nil || a.Error.Code != c.code || string(a.ID) != c.id {
			t.Errorf("%s: %+v %+v", name, a, a.Error)
			continue
		}
		if c.code == -32022 {
			v, _ := a.Error.Data["supported"].([]any)
			if len(v) != 1 || v[0] != "2026-07-28" || !strings.Contains(a.Error.Message, "2026-07-28") {
				t.Errorf("%s: %+v", name, a.Error)
			}
		}
	}
	if n.Load() != 0 {
		t.Fatal("a refused message reached the tool")
	}
	if a := p.ask(request("1", "tools/call", `,"name":"echo"`)); a.Error != nil {
		t.Fatal("refusals broke the connection")
	}
}

func TestSilence(t *testing.T) {
	var n atomic.Int32
	p := connect(t, server(&n, nil))
	for _, line := range []string{
		"", "  ",
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{` + good + `,"name":"echo"}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"none"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x"}}`,
	} {
		p.send(line)
	}
	// The next answer must belong to this request, so nothing above was answered.
	if a := p.ask(request("77", "tools/list", "")); string(a.ID) != "77" {
		t.Fatalf("%+v", a)
	}
	if n.Load() != 0 {
		t.Fatal("a notification ran a tool")
	}
}

func TestCancellation(t *testing.T) {
	var n atomic.Int32
	started, late, release := make(chan struct{}, 9), make(chan struct{}), make(chan struct{})
	ended := make(chan struct{}, 9)
	p := connect(t, server(&n, func(ctx context.Context) Result {
		me := n.Load()
		started <- struct{}{}
		if me == 1 {
			<-ctx.Done()
			ended <- struct{}{}
			<-late // Finish late, while a new call holds the same ID.
			return Result{Text: "old"}
		}
		<-release
		return Result{Text: "new"}
	}))
	p.send(request("5", "tools/call", `,"name":"echo"`))
	<-started
	// Another request is served while the first one runs, but not with its ID.
	if a := p.ask(request("5", "tools/call", `,"name":"echo"`)); a.Error == nil || a.Error.Code != -32600 || a.ID != nil {
		t.Fatalf("%+v", a)
	}
	// The same digits as text are a different ID.
	p.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"5"}}`)
	select {
	case <-ended:
		t.Fatal("cancelled by a different ID")
	case <-time.After(50 * time.Millisecond):
	}
	p.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}}`)
	<-ended
	p.send(request("5", "tools/call", `,"name":"echo"`))
	<-started
	// The old call ends first. Its answer must not go out under the new call's ID.
	close(late)
	time.Sleep(50 * time.Millisecond)
	close(release)
	a := p.read()
	if text := a.Result["content"].([]any)[0].(map[string]any)["text"]; string(a.ID) != "5" || text != "new" {
		t.Fatalf("%+v", a)
	}
	if a = p.ask(request("6", "tools/list", "")); string(a.ID) != "6" {
		t.Fatalf("a cancelled call was answered: %+v", a)
	}
}

func TestLimits(t *testing.T) {
	var n atomic.Int32
	hold := make(chan struct{})
	s := server(&n, func(context.Context) Result { <-hold; return Result{Text: "x"} })
	p := connect(t, s)
	for i := 0; i < maxParallel; i++ {
		p.send(request(fmt.Sprint(i), "tools/call", `,"name":"echo"`))
	}
	if a := p.ask(request("90", "tools/call", `,"name":"echo"`)); string(a.ID) != "90" || a.Result["isError"] != true {
		t.Fatalf("%+v", a)
	}
	close(hold)
	for i := 0; i < maxParallel; i++ {
		if a := p.read(); a.Result["isError"] != false {
			t.Fatalf("%+v", a)
		}
	}
	s = server(&n, nil)
	s.PerMinute = 2
	p = connect(t, s)
	for i, want := range []bool{false, false, true, true} {
		if a := p.ask(request(fmt.Sprint(i), "tools/call", `,"name":"echo"`)); a.Result["isError"] != want {
			t.Fatalf("%d %+v", i, a)
		}
	}
	c := &conn{s: s}
	now := time.Now()
	if !c.admit(now) || !c.admit(now) || c.admit(now.Add(59*time.Second)) || !c.admit(now.Add(time.Minute)) {
		t.Fatal("the limit does not last one minute")
	}
}

func TestFailingToolIsContained(t *testing.T) {
	var n atomic.Int32
	p := connect(t, server(&n, func(context.Context) Result { panic("secret detail") }))
	a := p.ask(request("1", "tools/call", `,"name":"echo"`))
	if a.Error == nil || a.Error.Code != -32603 || strings.Contains(a.Error.Message, "secret") || string(a.ID) != "1" {
		t.Fatalf("%+v", a)
	}
	if a = p.ask(request("2", "tools/list", "")); a.Error != nil {
		t.Fatal("the server did not survive")
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errors.New("closed") }
func (failing) Read([]byte) (int, error)  { return 0, errors.New("broken") }

func TestEndings(t *testing.T) {
	var n atomic.Int32
	s := server(&n, func(context.Context) Result { time.Sleep(30 * time.Millisecond); return Result{Text: "x"} })
	// Work accepted before the input closed is still answered.
	var out strings.Builder
	if e := s.Serve(context.Background(), strings.NewReader(request("1", "tools/call", `,"name":"echo"`)), &out); e != nil || strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), `"complete"`) {
		t.Fatal(e, out.String())
	}
	endless := io.MultiReader(strings.NewReader(request("1", "tools/list", "")+"\n"), blocked{})
	if s.Serve(context.Background(), endless, failing{}) == nil {
		t.Fatal("kept going after the client left")
	}
	if s.Serve(context.Background(), failing{}, io.Discard) == nil {
		t.Fatal("a failed input looked normal")
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if e := s.Serve(stopped, blocked{}, io.Discard); e != nil {
		t.Fatal(e)
	}
}

// stalled is a client that keeps the connection open but never reads.
type stalled struct{ entered chan struct{} }

func (s stalled) Write([]byte) (int, error) {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	select {}
}

func TestStalledClientCannotKeepTheServer(t *testing.T) {
	defer func(d time.Duration) { drain = d }(drain)
	drain = 50 * time.Millisecond
	var n atomic.Int32
	finish := func(name string, done chan error) {
		t.Helper()
		select {
		case e := <-done:
			if e != nil {
				t.Errorf("%s: %v", name, e)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: still running", name)
		}
	}
	serve := func(ctx context.Context, in io.Reader, out stalled) chan error {
		done := make(chan error, 1)
		go func() { done <- server(&n, nil).Serve(ctx, in, out) }()
		<-out.entered
		return done
	}
	// A tool answer is stuck and the input closes.
	pr, pw := io.Pipe()
	out := stalled{make(chan struct{}, 1)}
	go func() { _, _ = io.WriteString(pw, request("1", "tools/call", `,"name":"echo"`)+"\n") }()
	done := serve(context.Background(), pr, out)
	_ = pw.Close()
	finish("input closed", done)
	// An answer written by the reading loop itself is stuck and a stop is asked.
	ctx, stop := context.WithCancel(context.Background())
	done = serve(ctx, io.MultiReader(strings.NewReader(request("1", "tools/list", "")+"\n"), blocked{}), stalled{make(chan struct{}, 1)})
	stop()
	finish("stop asked", done)
}

func TestCancelWorksWhileAnAnswerIsStuck(t *testing.T) {
	var n atomic.Int32
	waiting, cancelled := make(chan struct{}), make(chan struct{})
	s := server(&n, func(ctx context.Context) Result {
		if n.Load() == 1 {
			close(waiting)
			<-ctx.Done()
			close(cancelled)
		}
		return Result{Text: "x"}
	})
	pr, pw := io.Pipe()
	out := stalled{make(chan struct{}, 1)}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() { _ = s.Serve(ctx, pr, out) }()
	send := func(line string) {
		if _, e := io.WriteString(pw, line+"\n"); e != nil {
			t.Error(e)
		}
	}
	send(request("1", "tools/call", `,"name":"echo"`))
	<-waiting
	send(request("2", "tools/call", `,"name":"echo"`))
	<-out.entered
	send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the cancel was not handled")
	}
}

type blocked struct{}

func (blocked) Read([]byte) (int, error) { select {} }

func FuzzServe(f *testing.F) {
	for _, s := range []string{request("1", "tools/call", `,"name":"echo","arguments":{"x":1}`), request(`"a"`, "server/discover", ""), `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, "[]", "{\n{}"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		var n atomic.Int32
		var out strings.Builder
		if e := server(&n, nil).Serve(context.Background(), strings.NewReader(string(in)), &out); e != nil {
			t.Fatal(e)
		}
		for _, l := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
			var a answer
			if l != "" && (json.Unmarshal([]byte(l), &a) != nil || a.JSONRPC != "2.0" || (a.Result == nil) == (a.Error == nil)) {
				t.Fatalf("bad output %q", l)
			}
		}
		if n.Load() > 0 && !strings.Contains(string(in), "2026-07-28") && !strings.Contains(string(in), `\u`) {
			t.Fatal("tool ran without the version")
		}
	})
}
