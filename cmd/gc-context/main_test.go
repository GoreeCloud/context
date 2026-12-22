package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestFixture(t *testing.T) {
	raw := `{"policy":{"workspace":"w","project":"p","allowed_sources":["docs"],"required":[{"source":"docs","id":"d","revision":"r1"}],"content_budget":20},"records":[{"source":"docs","id":"d","revision":"r1","workspace":"w","project":"p","kind":"instruction","content":"exact"}]}`
	var out bytes.Buffer
	if err := run([]string{"compile-fixture"}, strings.NewReader(raw), &out); err != nil || !strings.Contains(out.String(), "\"content\":\"exact\"") {
		t.Fatalf("%v %s", err, out.String())
	}
	for _, bad := range []string{raw + "{}", strings.Replace(raw, "\"revision\":\"r1\"", "\"revision\":\"wrong\"", 1), strings.Replace(raw, "\"policy\":", "\"extra\":1,\"policy\":", 1), strings.Repeat(" ", maxInput+1)} {
		out.Reset()
		if err := run([]string{"compile-fixture"}, strings.NewReader(bad), &out); err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid fixture")
		}
	}
}

func TestResolvedFixture(t *testing.T) {
	raw, err := os.ReadFile("../../examples/resolved-fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"compile-resolved-fixture"}, bytes.NewReader(raw), &out); err != nil || !strings.Contains(out.String(), "\"content_bytes\":56") {
		t.Fatalf("%v %s", err, out.String())
	}
	for _, bad := range []string{strings.Replace(string(raw), "\"budget\": 64", "\"budget\": 64, \"BUDGET\": 64", 1), strings.Replace(string(raw), "Tests passed in fixture.", "tampered", 1), strings.Replace(string(raw), "\"destination\": \"local\"", "\"destination\": \"other\"", 1)} {
		out.Reset()
		if err := run([]string{"compile-resolved-fixture"}, strings.NewReader(bad), &out); err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid resolved fixture")
		}
	}
}
