package compiler

import (
	"fmt"
	"slices"
	"strings"

	"github.com/GoreeCloud/context/internal/search"
	"github.com/GoreeCloud/context/internal/sections"
)

// This file gives out rules. A required instruction is never cut. A short one
// is given whole. A long document can be marked to be read by section:
//
//   - The sections that its owner names always go along, whole, with everything
//     below them and with the text above the first heading. If they do not fit,
//     there is no answer at all.
//   - The other sections go along when they match the question. They come whole
//     too, and with the text of the headings above them, because that text can
//     say when a rule applies.
//   - The answer says how many sections it leaves out, and why.

const (
	// maxMatches keeps a broad question from collecting the whole document.
	maxMatches = 8
	// withBelow is how long a section may be, together with everything below
	// it, to be given with all of that. What is below can hold exceptions.
	withBelow = 8000
	// strong is how well a section has to fit, compared with the best one, to be
	// missed when it is left out.
	strong = 0.6
)

// ruler holds the required instructions while an answer is put together.
type ruler struct {
	records []Record
	parts   [][]sections.Section // Nil for one that is given whole.
	given   []map[int]bool
	spare   []choice // Match too, but are too many.
}

// choice is one matching section, with all that has to come along.
type choice struct {
	record, section int
	missed          bool // The answer has to say so when it is left out.
}

// Mandatory returns how many bytes of an instruction are in every answer. For a
// document by section it also returns the number of its sections and of those
// that always go along.
func Mandatory(r Record) (size, always, all int, e error) {
	if !r.BySection {
		return len(r.Content), 1, 1, nil
	}
	parts := sections.Split(r.Content)
	given, e := fixed(r, parts)
	if e != nil {
		return 0, 0, 0, e
	}
	for i, x := range parts {
		if blank(r, x) {
			continue
		}
		all++
		if given[i] {
			always++
			size += x.End - x.Start
		}
	}
	return size, always, all, nil
}

func blank(r Record, x sections.Section) bool {
	return strings.TrimSpace(r.Content[x.Start:x.End]) == ""
}

// fixed returns the sections that always go along.
func fixed(r Record, parts []sections.Section) (map[int]bool, error) {
	given := map[int]bool{0: true}
	for _, name := range r.Always {
		found, e := sections.Under(parts, name)
		if e != nil {
			return nil, fmt.Errorf("%w: %w", ErrRequired, e)
		}
		for _, i := range found {
			for ; i >= 0; i = parts[i].Parent {
				given[i] = true
			}
		}
	}
	return given, nil
}

// mandatory takes everything that has to be in the answer, or fails.
func mandatory(out *Package, p Policy, ordered []Record) (*ruler, error) {
	required := map[Ref]bool{}
	for _, r := range p.Required {
		required[r] = true
	}
	t := &ruler{}
	for _, r := range ordered {
		if !required[r.Ref] {
			continue
		}
		var parts []sections.Section
		var given map[int]bool
		size := len(r.Content)
		if r.BySection {
			var e error
			parts = sections.Split(r.Content)
			if given, e = fixed(r, parts); e != nil {
				return nil, e
			}
			size = 0
			for i := range given {
				size += t.size(r, parts[i])
			}
		}
		if size > p.ContentBudget-out.ContentBytes {
			return nil, ErrBudget
		}
		out.ContentBytes += size
		t.records, t.parts, t.given = append(t.records, r), append(t.parts, parts), append(t.given, given)
	}
	return t, nil
}

func (t *ruler) size(r Record, x sections.Section) int {
	if blank(r, x) {
		return 0
	}
	return x.End - x.Start
}

// match adds the best matching sections within half of the space that is left.
// It returns the ones that have to wait.
func (t *ruler) match(out *Package, p Policy) []choice {
	var texts []search.Text
	var from []choice
	for n, parts := range t.parts {
		for i, x := range parts {
			if t.given[n][i] || blank(t.records[n], x) {
				continue
			}
			texts = append(texts, search.Text{Name: sections.Path(parts, x.Parent), Content: t.records[n].Content[x.Start:x.End]})
			from = append(from, choice{record: n, section: i})
		}
	}
	var found []choice
	for i, hit := range search.Rank(p.Question, texts) {
		c := from[hit.Text]
		c.missed = hit.Fit >= strong
		if i >= maxMatches {
			t.spare = append(t.spare, c)
			continue
		}
		found = append(found, c)
	}
	// The best rule comes before any fact, even if it needs more than half.
	half := out.ContentBytes + (p.ContentBudget-out.ContentBytes)/2
	first := min(len(found), 1)
	wait := t.add(out, found[:first], p.ContentBudget)
	return append(wait, t.add(out, found[first:], half)...)
}

// add gives sections as long as the answer stays below limit, and returns the
// ones that did not fit. Then it is known what is left out, and that is counted.
func (t *ruler) add(out *Package, found []choice, limit int) []choice {
	var wait []choice
	for _, c := range found {
		r, parts, given := t.records[c.record], t.parts[c.record], t.given[c.record]
		if given[c.section] {
			continue // It came along with another one.
		}
		var need []int
		for i := c.section; i >= 0; i = parts[i].Parent {
			need = append(need, i)
		}
		cost := func(all []int) int {
			n := 0
			for _, i := range all {
				if !given[i] {
					n += t.size(r, parts[i])
				}
			}
			return n
		}
		if below := sections.Below(parts, c.section); parts[below[len(below)-1]].End-parts[c.section].Start <= withBelow {
			if all := append(slices.Clone(need), below[1:]...); out.ContentBytes+cost(all) <= limit {
				need = all
			} else {
				for _, i := range below[1:] {
					wait = append(wait, choice{c.record, i, true}) // Perhaps later.
				}
			}
		}
		size := cost(need)
		if out.ContentBytes+size > limit {
			wait = append(wait, c)
			continue
		}
		for _, i := range need {
			given[i] = true
		}
		out.ContentBytes += size
	}
	// One can have come along with another one that was taken after it.
	wait = slices.DeleteFunc(wait, func(c choice) bool { return t.given[c.record][c.section] })
	missed := map[[2]int]bool{}
	for _, c := range append(slices.Clone(wait), t.spare...) {
		if c.missed && !t.given[c.record][c.section] {
			missed[[2]int{c.record, c.section}] = true
		}
	}
	out.RulesLeftOut = len(missed)
	return wait
}

// entries writes the rules down in their own order and counts what is missing.
func (t *ruler) entries(out *Package) []Entry {
	all := []Entry{}
	for n, r := range t.records {
		if t.parts[n] == nil {
			all = append(all, Entry{Ref: r.Ref, Kind: r.Kind, Content: r.Content, Required: true})
			continue
		}
		for i, x := range t.parts[n] {
			switch {
			case blank(r, x):
			case !t.given[n][i]:
				out.MoreRules++
			default:
				all = append(all, Entry{Ref: r.Ref, Kind: r.Kind, Content: r.Content[x.Start:x.End], Required: true, Section: sections.Path(t.parts[n], i),
					Lines: &Lines{First: x.First, Last: x.Last, Of: t.parts[n][len(t.parts[n])-1].Last}})
			}
		}
	}
	out.MoreRules -= out.RulesLeftOut
	return all
}
