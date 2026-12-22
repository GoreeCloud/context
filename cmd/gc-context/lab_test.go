//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The published example must work with the documented commands.
func TestLabCommands(t *testing.T) {
	base, e := os.MkdirTemp("", "gcc")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	home, keys := filepath.Join(base, "home"), filepath.Join(base, "keys")
	agent := filepath.Join(keys, "agent.key")
	var all strings.Builder
	call := func(args ...string) (string, error) {
		var out bytes.Buffer
		defer func() { all.WriteString(out.String()) }()
		e := labCommand(args, strings.NewReader(""), &out)
		return out.String(), e
	}
	if _, e = call("init", "-home", home, "-keys", keys, "-source", "../../examples/lab/files"); e != nil {
		t.Fatal(e)
	}
	out, e := call("issue", "-home", home, "-keys", keys, "-policy", "../../examples/lab/policy.json")
	var issued struct{ Files, Grants int }
	if e != nil || json.Unmarshal([]byte(out), &issued) != nil || issued.Files != 3 || issued.Grants != 2 {
		t.Fatal(out, e)
	}
	if out, e = call("status", "-home", home); e != nil || !strings.Contains(out, `"servable": true`) {
		t.Fatal(out, e)
	}
	if out, e = call("rotate", "-home", home, "-keys", keys, "-role", "agent"); e != nil || !strings.Contains(out, "2") {
		t.Fatal(out, e)
	}
	if _, e = call("ask", "-home", home, "-agent-key-file", agent); e == nil {
		t.Fatal("asked without a running service")
	}
	for _, name := range []string{"root.key", "issuer.key", "agent.key"} {
		secret, e := os.ReadFile(filepath.Join(keys, name))
		if e != nil || strings.Contains(all.String(), strings.TrimSpace(string(secret))) {
			t.Fatal("key file missing or printed", name)
		}
	}
	for _, bad := range [][]string{{}, {"nope"}, {"status"}, {"status", "-home", base}, {"status", "-home", home, "extra"}, {"issue", "-home", home, "-keys", keys, "-policy", "none"}, {"ask", "-home", home, "-keys", keys}, {"mcp", "-home", home, "-keys", keys}, {"serve", "-home", home, "-keys", keys}, {"issue", "-home", home, "-agent-key-file", agent}, {"issue", "-home", home, "-every", "1s"}, {"issue", "-home", home, "-every", "5m"}, {"rotate", "-home", home, "-keys", keys, "-role", "x"}} {
		if _, e := call(bad...); e == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if out, e = call("demo"); e != nil || !strings.Contains(out, "All 16 checks passed") {
		t.Fatal(out, e)
	}
}

// Nothing but MCP messages may reach standard output, even on bad options.
func TestLabMCPCommand(t *testing.T) {
	base, e := os.MkdirTemp("", "gcc")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	home, keys := filepath.Join(base, "home"), filepath.Join(base, "keys")
	agent := filepath.Join(keys, "agent.key")
	call := func(in string, args ...string) (string, error) {
		var out bytes.Buffer
		e := labCommand(args, strings.NewReader(in), &out)
		return out.String(), e
	}
	if _, e = call("", "init", "-home", home, "-keys", keys, "-source", "../../examples/lab/files"); e != nil {
		t.Fatal(e)
	}
	in := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	out, e := call(in, "mcp", "-home", home, "-agent-key-file", agent)
	if e != nil || !strings.Contains(out, `"supportedVersions":["2026-07-28"]`) || strings.Count(out, "\n") != 1 {
		t.Fatal(out, e)
	}
	for _, bad := range [][]string{{"-nope"}, {"-h"}, {"-home", home}, {"-home", home, "-agent-key-file", agent, "-budget", "0"}, {"-home", home, "-agent-key-file", agent, "extra"}} {
		if out, e = call(in, append([]string{"mcp"}, bad...)...); e == nil || out != "" {
			t.Errorf("%v: %q %v", bad, out, e)
		}
	}
}
