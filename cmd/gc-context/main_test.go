package main

import (
	"bytes"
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
