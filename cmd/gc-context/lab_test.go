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
		e := labCommand(args, &out)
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
