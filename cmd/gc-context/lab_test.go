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
	home, key := filepath.Join(base, "home"), filepath.Join(base, "key")
	call := func(args ...string) (string, error) {
		var out bytes.Buffer
		e := labCommand(args, strings.NewReader(""), &out)
		return out.String(), e
	}
	if _, e = call("init", "-home", home, "-wrapping-key-file", key, "-source", "../../examples/lab/files"); e != nil {
		t.Fatal(e)
	}
	out, e := call("issue", "-home", home, "-wrapping-key-file", key, "-policy", "../../examples/lab/policy.json")
	var issued struct{ Files, Grants int }
	if e != nil || json.Unmarshal([]byte(out), &issued) != nil || issued.Files != 3 || issued.Grants != 2 {
		t.Fatal(out, e)
	}
	if out, e = call("status", "-home", home); e != nil || !strings.Contains(out, `"servable": true`) {
		t.Fatal(out, e)
	}
	if out, e = call("rotate", "-home", home, "-wrapping-key-file", key, "-role", "agent"); e != nil || !strings.Contains(out, "2") {
		t.Fatal(out, e)
	}
	if _, e = call("ask", "-home", home, "-wrapping-key-file", key); e == nil {
		t.Fatal("asked without a running service")
	}
	secret, e := os.ReadFile(key)
	if e != nil || strings.Contains(out, strings.TrimSpace(string(secret))) {
		t.Fatal("wrapping key printed")
	}
	for _, bad := range [][]string{{}, {"nope"}, {"status"}, {"status", "-home", base}, {"status", "-home", home, "extra"}, {"issue", "-home", home, "-wrapping-key-file", key, "-policy", "none"}, {"issue", "-home", home, "-every", "1s"}, {"issue", "-home", home, "-every", "5m"}, {"rotate", "-home", home, "-wrapping-key-file", key, "-role", "x"}} {
		if _, e := call(bad...); e == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if out, e = call("demo"); e != nil || !strings.Contains(out, "All 14 checks passed") {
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
	home, key := filepath.Join(base, "home"), filepath.Join(base, "key")
	call := func(in string, args ...string) (string, error) {
		var out bytes.Buffer
		e := labCommand(args, strings.NewReader(in), &out)
		return out.String(), e
	}
	if _, e = call("", "init", "-home", home, "-wrapping-key-file", key, "-source", "../../examples/lab/files"); e != nil {
		t.Fatal(e)
	}
	in := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	out, e := call(in, "mcp", "-home", home, "-wrapping-key-file", key)
	if e != nil || !strings.Contains(out, `"supportedVersions":["2026-07-28"]`) || strings.Count(out, "\n") != 1 {
		t.Fatal(out, e)
	}
	for _, bad := range [][]string{{"-nope"}, {"-h"}, {"-home", home}, {"-home", home, "-wrapping-key-file", key, "-budget", "0"}, {"-home", home, "-wrapping-key-file", key, "extra"}} {
		if out, e = call(in, append([]string{"mcp"}, bad...)...); e == nil || out != "" {
			t.Errorf("%v: %q %v", bad, out, e)
		}
	}
}
