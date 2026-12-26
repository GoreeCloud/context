package sections

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const doc = `intro
# One
text
## A ##
a
### Deep
deep

## B
` + "```sh\n# not a heading\n````\n~~~\n# still not\n```\n~~~\n" + `b
    # an example
   ## C#
c
#No
####### No
#
last
# One and more
`

func TestSplit(t *testing.T) {
	all := Split(doc)
	var got []string
	at, line := 0, 1
	for i, x := range all {
		if x.Start != at || x.First != line {
			t.Fatalf("section %d does not follow the one before: %+v", i, x)
		}
		at, line = x.End, x.Last+1
		if n := strings.Count(doc[x.Start:x.End], "\n"); n != x.Last-x.First+1 {
			t.Errorf("section %d has %d lines: %+v", i, n, x)
		}
		got = append(got, fmt.Sprintf("%d %s", x.Level, Path(all, i)))
	}
	if at != len(doc) {
		t.Fatal("something is lost")
	}
	// The code block ends with its own sign only, at least as long as it began.
	want := []string{"0 ", "1 One", "2 One > A", "3 One > A > Deep", "2 One > B"}
	if len(got) < 5 || !slices.Equal(got[:5], want) {
		t.Fatalf("%q", got)
	}
	rest := []string{"2 One > C#", "1 ", "1 One and more"}
	if !slices.Equal(got[5:], rest) {
		t.Fatalf("%q", got[5:])
	}
}

func TestSmallDocuments(t *testing.T) {
	for s, want := range map[string]int{"": 1, "x": 1, "# a": 2, "\n\n# a\n": 2, "# a\r\ntext\r\n## b\r\n": 3, "```\n# a\n# b\n": 1, "~~~\n# a\n~~~\n# b": 2, "``` a`b\n# c\n": 2, "#": 2, "#\ttab": 2, "Title\n=====\n": 1} {
		all := Split(s)
		if len(all) != want || all[0].Parent != -1 || all[len(all)-1].End != len(s) {
			t.Errorf("%q: %+v", s, all)
		}
	}
	if x := Split("## b\n# a\n### c\n## d"); x[1].Parent != 0 || x[2].Parent != 0 || x[3].Parent != 2 || x[4].Parent != 2 {
		t.Errorf("%+v", x)
	}
}

func TestUnder(t *testing.T) {
	all := Split("# 1. Files\n## Backup\n### Keys\n## Backups at home\n# 10. Privacy, and more\n## Same\n# 2\n## Same\n")
	for name, want := range map[string][]int{"1. Files": {1, 2, 3, 4}, "1. F": {1, 2, 3, 4}, "Backup": {2, 3}, "Backups": {4}, "10. Privacy": {5, 6}, " Keys ": {3}, "2": {7, 8}} {
		if got, e := Under(all, name); e != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %v %v", name, got, e)
		}
	}
	for name, want := range map[string]error{"": ErrMissing, "  ": ErrMissing, "privacy": ErrMissing, "Same": ErrTwice, "Back": ErrTwice, "1": ErrTwice, "Sam": ErrTwice} {
		if got, e := Under(all, name); !errors.Is(e, want) || got != nil {
			t.Errorf("%q: %v %v", name, got, e)
		}
	}
}

func FuzzSplit(f *testing.F) {
	for _, s := range []string{doc, "", "#", "```", "# a\n~~~~\n# b\n~~~\n", "\r\n# \u2028x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		all := Split(s)
		at := 0
		for i, x := range all {
			if x.Start != at || x.End < at || x.Parent >= i || i > 0 && (x.Parent < 0 || all[x.Parent].Level >= x.Level || x.End == x.Start) {
				t.Fatalf("%d %+v", i, x)
			}
			at = x.End
			if b := Below(all, i); b[0] != i || b[len(b)-1] >= len(all) {
				t.Fatal(b)
			}
		}
		if at != len(s) {
			t.Fatal("something is lost")
		}
	})
}

func TestCodeBlocks(t *testing.T) {
	for s, want := range map[string]int{
		"````\n# a\n```\n# b\n": 1, "```\n# a\n\n# b\n": 1, // Too short to end it.
		"``\n# a\n": 2, "~~\n# a\n": 2, // Too short to begin one.
		"```\n# a\n`````\n# b": 2, // Longer is fine.
		"```\n# a\n~~~\n# b":   1,
	} {
		if all := Split(s); len(all) != want {
			t.Errorf("%q: %+v", s, all)
		}
	}
}
