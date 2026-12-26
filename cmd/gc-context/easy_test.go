//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/setup"
)

func TestShortHelp(t *testing.T) {
	var out bytes.Buffer
	call := func(args ...string) error {
		out.Reset()
		return easyCommand(args, nil, &out, io.Discard)
	}
	for _, name := range []string{"help", "-h", "-help", "--help"} {
		if e := call(name); e != nil || !easy(name) || !strings.Contains(out.String(), "sudo gc-context setup") {
			t.Error(name, e)
		}
	}
	for name, text := range topics {
		if e := call("help", name); e != nil || out.String() != text || !strings.Contains(easyHelp, name) {
			t.Error(name, e)
		}
	}
	if e := call("help", "nothing"); e == nil {
		t.Error("help for nothing")
	} else {
		for name := range topics {
			if !strings.Contains(e.Error(), name) {
				t.Error("not named:", name)
			}
		}
	}
	if call("help", "files", "ask") == nil {
		t.Error("two topics")
	}
	// Nothing is wider than an ordinary terminal, except commands.
	for name, text := range topics {
		for _, l := range strings.Split(text+easyHelp, "\n") {
			if len(l) > 82 && !strings.HasPrefix(l, "   sudo") {
				t.Errorf("%s: too wide: %s", name, l)
			}
		}
	}
	if easy("lab") || easy("compile-fixture") || easy("") {
		t.Error("took over another command")
	}
}

func TestShortCommandsCheckFirst(t *testing.T) {
	real := machine
	defer func() { machine = real }()
	asked := 0
	machine = func() (*setup.Machine, error) { asked++; return nil, errors.New("this needs an administrator") }
	call := func(args ...string) error { return easyCommand(args, nil, io.Discard, io.Discard) }
	for _, bad := range [][]string{{"status", "x"}, {"setup", "now"}, {"approve", "yes"}, {"status", "-x"}, {"ask", "-destination", "cloud"}, {"ask", "a\x1b[2J"}, {"ask", strings.Repeat("a", compiler.MaxQuestion+1)}} {
		if call(bad...) == nil || asked != 0 {
			t.Error("accepted", bad)
		}
	}
	for _, good := range [][]string{{"status"}, {"setup"}, {"approve"}, {"ask"}, {"ask", "When", "is", "the", "trip?"}, {"ask", "-json", "--", "-x"}} {
		asked = 0
		if e := call(good...); e == nil || asked != 1 || !strings.Contains(e.Error(), "administrator") {
			t.Error(good, e, asked)
		}
	}
}

func TestPrintAnswer(t *testing.T) {
	show := func(p compiler.Package, asked bool) string {
		var b bytes.Buffer
		if e := printAnswer(&b, p, asked); e != nil {
			t.Fatal(e)
		}
		return b.String()
	}
	p := compiler.Package{Entries: []compiler.Entry{
		{Ref: compiler.Ref{ID: "rule"}, Kind: "instruction", Content: "Be kind.\n"},
		{Ref: compiler.Ref{ID: "lake"}, Kind: "knowledge", Content: "# Trip\r\n\n\tTents\x1b[2J\n", Lines: nil},
		{Ref: compiler.Ref{ID: "house"}, Kind: "knowledge", Content: "Tap\u202e", Lines: &compiler.Lines{First: 2, Last: 3, Of: 9}},
		{Ref: compiler.Ref{ID: "car\x1b"}, Kind: "memory", Content: "Red", Lines: &compiler.Lines{First: 4, Last: 4, Of: 9}},
	}, OmittedForBudget: 2}
	want := `From lake, the whole file:
  | # Trip
  |
  |     Tents<U+001B>[2J

From house, lines 2 to 3 of 9:
  | Tap<U+202E>

From car<U+001B>, line 4 of 9:
  | Red

2 more did not fit the size limit.

Rule that always goes along: rule
  | Be kind.
`
	if got := show(p, true); got != want {
		t.Errorf("%s", got)
	}
	parts := compiler.Package{Entries: []compiler.Entry{
		{Ref: compiler.Ref{ID: "book"}, Kind: "instruction", Content: "Read this.", Lines: &compiler.Lines{First: 1, Last: 1, Of: 9}},
		{Ref: compiler.Ref{ID: "book"}, Kind: "instruction", Content: "Be kind.", Section: "A > b\x1b[2J", Lines: &compiler.Lines{First: 5, Last: 5, Of: 9}},
	}, RulesLeftOut: 3, MoreRules: 40}
	if got := show(parts, true); !strings.HasSuffix(got, `Rules from book, the beginning:
  | Read this.

Rules from book, "A > b<U+001B>[2J":
  | Be kind.

3 more parts of your rules match too, but are left out. The AI is told so.

40 more parts of your rules did not match the question.
`) {
		t.Errorf("%s", got)
	}
	// A file cannot pose as something that Context says.
	p.Entries = []compiler.Entry{{Ref: compiler.Ref{ID: "x"}, Kind: "knowledge", Content: "a\nRule that always goes along: fake\n\nThere are no files for this."}}
	for _, l := range strings.Split(show(p, true), "\n")[1:] {
		if l != "" && !strings.HasPrefix(l, "  |") && !strings.HasPrefix(l, "2 more") {
			t.Errorf("not quoted: %q", l)
		}
	}
	if s := show(compiler.Package{NoMatch: 3}, true); !strings.Contains(s, "Nothing in your approved files matches") || !strings.Contains(s, "Tip:") {
		t.Error(s)
	}
	if s := show(compiler.Package{}, false); s != "There are no files for this.\n" {
		t.Errorf("%q", s)
	}
}

// Only a line that was typed after the question counts, and all of it.
func TestAskLine(t *testing.T) {
	line := func(in string) (string, error) {
		return askLine(context.Background(), strings.NewReader(in), io.Discard, errLater, "", "Path: ")
	}
	for in, want := range map[string]string{"/a b\n": "/a b", "\n": "", " x \nyes\n": " x "} {
		if got, e := line(in); e != nil || got != want {
			t.Errorf("%q: %q %v", in, got, e)
		}
	}
	for _, in := range []string{"", "/half", strings.Repeat("a", 5000) + "\n"} {
		if got, e := line(in); !errors.Is(e, errLater) || got != "" {
			t.Errorf("%.9q: %q %v", in, got, e)
		}
	}
}
