// Package sections divides a Markdown document at its headings. Nothing is
// lost: the sections, one after the other, are the document. A document that it
// does not understand well ends up with fewer and longer sections, never with a
// heading that is not one.
package sections

import (
	"errors"
	"fmt"
	"strings"
)

// Section is a heading with the text up to the next heading of any level. The
// first one has no heading: it is the text above all headings and may be empty.
type Section struct {
	Title       string
	Level       int // 0 for the first one, otherwise the number of # signs.
	Start, End  int // In bytes.
	First, Last int // Lines, counted from 1. Last is before First when it is empty.
	Parent      int // The section it belongs to. -1 for the first one.
}

// Split returns at least one section.
func Split(s string) []Section {
	out := []Section{{First: 1, Parent: -1}}
	line, fence := 0, ""
	for at := 0; at < len(s); {
		line++
		end := len(s)
		if i := strings.IndexByte(s[at:], '\n'); i >= 0 {
			end = at + i + 1
		}
		row := strings.TrimRight(s[at:end], " \t\r\n")
		if fence != "" {
			if closes(row, fence) {
				fence = ""
			}
		} else if fence = opens(row); fence == "" {
			if level, title := heading(row); level > 0 {
				last := &out[len(out)-1]
				last.End, last.Last = at, line-1
				up := len(out) - 1
				for out[up].Level >= level {
					up = out[up].Parent
				}
				out = append(out, Section{Title: title, Level: level, Start: at, First: line, Parent: up})
			}
		}
		at = end
	}
	last := &out[len(out)-1]
	last.End, last.Last = len(s), line
	return out
}

// indent takes away up to three spaces. With more, a line is a quoted example.
func indent(row string) string {
	for range 3 {
		row = strings.TrimPrefix(row, " ")
	}
	return row
}

func heading(row string) (int, string) {
	row = indent(row)
	rest := strings.TrimLeft(row, "#")
	n := len(row) - len(rest)
	if n < 1 || n > 6 || rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return 0, ""
	}
	title := strings.TrimSpace(rest)
	// Signs at the end are decoration if a space is before them.
	if cut := strings.TrimRight(title, "#"); cut == "" || cut != title && strings.HasSuffix(cut, " ") {
		title = strings.TrimSpace(cut)
	}
	return n, title
}

// opens returns the signs that start a block of code.
func opens(row string) string {
	row = indent(row)
	for _, c := range []string{"`", "~"} {
		if n := len(row) - len(strings.TrimLeft(row, c)); n >= 3 && (c == "~" || !strings.Contains(row[n:], "`")) {
			return row[:n]
		}
	}
	return ""
}

func closes(row, fence string) bool {
	row = indent(row)
	return len(row) >= len(fence) && strings.Trim(row, fence[:1]) == ""
}

var (
	ErrMissing = errors.New("there is no section with that heading")
	ErrTwice   = errors.New("more than one section has that heading")
)

// Under returns the section with this heading and everything below it, in
// order. The beginning of a heading is enough if no other one starts like that.
func Under(all []Section, name string) ([]int, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, ErrMissing
	}
	exact, begins := -1, -1
	for i, x := range all {
		if i == 0 {
			continue
		}
		if x.Title == name {
			if exact >= 0 {
				return nil, fmt.Errorf("%w: %q", ErrTwice, name)
			}
			exact = i
		}
		if strings.HasPrefix(x.Title, name) {
			if begins >= 0 {
				begins = len(all) // Not clear, unless one is exact.
				continue
			}
			begins = i
		}
	}
	if exact < 0 {
		if begins < 0 {
			return nil, fmt.Errorf("%w: %q", ErrMissing, name)
		}
		if begins == len(all) {
			return nil, fmt.Errorf("%w: %q", ErrTwice, name)
		}
		exact = begins
	}
	return Below(all, exact), nil
}

// Below returns a section and everything below it, in order.
func Below(all []Section, i int) []int {
	out := []int{i}
	for j := i + 1; j < len(all) && all[j].Level > all[i].Level; j++ {
		out = append(out, j)
	}
	return out
}

// Path names a section with the headings above it.
func Path(all []Section, i int) string {
	var out []string
	for ; i > 0; i = all[i].Parent {
		out = append([]string{all[i].Title}, out...)
	}
	return strings.Join(out, " > ")
}
