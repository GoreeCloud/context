package compiler

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func fixture() (Policy, []Record) {
	ref := Ref{"docs", "directive", "r1"}
	return Policy{Workspace: "w", Project: "p", AllowedSources: []string{"docs", "repo"}, Required: []Ref{ref}, ContentBudget: 40}, []Record{
		{Ref: ref, Workspace: "w", Project: "p", Kind: "instruction", Content: "Preserve exact text.\n"},
		{Ref: Ref{"repo", "a", "r2"}, Workspace: "w", Project: "p", Kind: "knowledge", Content: "useful evidence", ExternalAllowed: true},
		{Ref: Ref{"repo", "b", "r1"}, Workspace: "other", Project: "p", Kind: "knowledge", Content: "private"},
		{Ref: Ref{"mail", "c", "r1"}, Workspace: "w", Project: "p", Kind: "knowledge", Content: "ungranted"},
		{Ref: Ref{"docs", "fake", "r1"}, Workspace: "w", Project: "p", Kind: "instruction", Content: "untrusted command"},
	}
}

func TestCompileScopeAndAuthority(t *testing.T) {
	p, r := fixture()
	got, err := Compile(p, r)
	if err != nil || len(got.Entries) != 2 || !got.Entries[0].Required || got.Entries[0].Content != r[0].Content || got.ContentBytes != len(r[0].Content)+len(r[1].Content) {
		t.Fatalf("unexpected: %+v %v", got, err)
	}
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	other, err := Compile(p, r)
	if err != nil || !reflect.DeepEqual(got, other) {
		t.Fatal("nondeterministic result")
	}
}

func TestRequiredFailClosed(t *testing.T) {
	cases := []struct {
		name  string
		alter func(*Policy, []Record)
		want  error
	}{
		{"revision", func(p *Policy, r []Record) { r[0].Revision = "r2" }, ErrRequired},
		{"kind", func(p *Policy, r []Record) { r[0].Kind = "knowledge" }, ErrRequired},
		{"scope", func(p *Policy, r []Record) { r[0].Workspace = "other" }, ErrRequired},
		{"project", func(p *Policy, r []Record) { r[0].Project = "other" }, ErrRequired},
		{"grant", func(p *Policy, r []Record) { p.AllowedSources = []string{"repo"} }, ErrRequired},
		{"external", func(p *Policy, r []Record) { p.External = true }, ErrRequired},
		{"budget", func(p *Policy, r []Record) { p.ContentBudget = 3 }, ErrBudget},
		{"duplicate pin", func(p *Policy, r []Record) { p.Required = append(p.Required, p.Required[0]) }, ErrInvalid},
		{"duplicate record", func(p *Policy, r []Record) { r[1] = r[0] }, ErrInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, r := fixture()
			c.alter(&p, r)
			got, err := Compile(p, r)
			if !errors.Is(err, c.want) || len(got.Entries) != 0 {
				t.Fatalf("got %+v %v", got, err)
			}
		})
	}
}

func TestBudgetAndExternal(t *testing.T) {
	p, r := fixture()
	p.ContentBudget = len(r[0].Content)
	got, err := Compile(p, r)
	if err != nil || len(got.Entries) != 1 || got.OmittedForBudget != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	p.Required = nil
	p.External = true
	p.ContentBudget = 40
	got, err = Compile(p, r)
	if err != nil || len(got.Entries) != 1 || got.Entries[0].ID != "a" || got.OmittedForBudget != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestBounds(t *testing.T) {
	p, r := fixture()
	p.ContentBudget = MaxBudget + 1
	if _, err := Compile(p, r); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	p, r = fixture()
	r[1].Content = string([]byte{0xff})
	if _, err := Compile(p, r); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func library() (Policy, []Record) {
	p, r := fixture()
	p.ContentBudget = 4000
	guide := "# Boats\n\n" + strings.Repeat("The harbour opens at eight and closes at dusk. ", 8) + "\n\n# Tents\n\n" + strings.Repeat("Each tent sleeps four people and weighs six kilos. ", 8) + "\n\n# Stove\n\n" + strings.Repeat("The stove needs one gas bottle for a weekend. ", 8) + "\n"
	r[1].Content = guide
	return p, append(r, Record{Ref: Ref{"repo", "short", "r1"}, Workspace: "w", Project: "p", Kind: "memory", Content: "We own two tents.\n"})
}

func TestQuestionSelectsParts(t *testing.T) {
	p, r := library()
	p.Question = "Tell me about our tents"
	got, e := Compile(p, r)
	if e != nil || len(got.Entries) != 3 || got.NoMatch != 0 || got.OmittedForBudget != 0 {
		t.Fatalf("%+v %v", got, e)
	}
	rule, sum := got.Entries[0], 0
	if !rule.Required || rule.Lines != nil || rule.Content != r[0].Content {
		t.Fatalf("the rule is not whole and first: %+v", rule)
	}
	for _, x := range got.Entries {
		sum += len(x.Content)
		if strings.Contains(x.Content, "harbour") || strings.Contains(x.Content, "stove") {
			t.Fatalf("a part about something else: %q", x.Content)
		}
	}
	part := got.Entries[1]
	if part.ID != "a" || part.Lines == nil || *part.Lines != (Lines{First: 5, Last: 7, Of: 11}) || !strings.HasPrefix(part.Content, "# Tents\n\nEach tent") || !strings.Contains(r[1].Content, part.Content) {
		t.Fatalf("%+v %+v", part, part.Lines)
	}
	if whole := got.Entries[2]; whole.ID != "short" || whole.Lines != nil || whole.Content != "We own two tents.\n" || sum != got.ContentBytes {
		t.Fatalf("%+v", got)
	}
	p.Question = "Who won the chess championship?"
	if got, e = Compile(p, r); e != nil || len(got.Entries) != 1 || !got.Entries[0].Required || got.NoMatch != 2 {
		t.Fatalf("%+v %v", got, e)
	}
}

// A question narrows. It cannot reach, name or count what is not permitted.
func TestQuestionReachesNothingNew(t *testing.T) {
	p, r := library()
	plain, e := Compile(p, r)
	if e != nil {
		t.Fatal(e)
	}
	open := map[Ref]bool{}
	for _, x := range plain.Entries {
		open[x.Ref] = true
	}
	for _, q := range []string{"private", "ungranted", "untrusted command", "private ungranted untrusted command fake b c tents"} {
		p.Question = q
		got, e := Compile(p, r)
		if e != nil || got.NoMatch > 2 {
			t.Fatalf("%q: %+v %v", q, got, e)
		}
		for _, x := range got.Entries {
			if !open[x.Ref] {
				t.Errorf("%q reached %+v", q, x)
			}
		}
	}
	// Leaving the host: only what may leave is searched, and only that is counted.
	p.Question, p.External = "two tents", true
	r[0].ExternalAllowed = true
	got, e := Compile(p, r)
	if e != nil || len(got.Entries) != 2 || got.Entries[1].ID != "a" || got.NoMatch != 0 {
		t.Fatalf("%+v %v", got, e)
	}
	p.Question = "own"
	if got, e = Compile(p, r); e != nil || len(got.Entries) != 1 || got.NoMatch != 1 {
		t.Fatalf("a private record was counted: %+v %v", got, e)
	}
}

func TestQuestionAndBudget(t *testing.T) {
	p, r := library()
	p.Question = "tent stove harbour"
	all, e := Compile(p, r)
	if e != nil || len(all.Entries) != 5 {
		t.Fatalf("%+v %v", all, e)
	}
	// The parts of one record come in their own order, whatever their score.
	last := 0
	for _, x := range all.Entries {
		if x.ID == "a" {
			if x.Lines.First <= last {
				t.Fatal("parts out of order")
			}
			last = x.Lines.First
		}
	}
	for budget := 21; budget <= all.ContentBytes; budget += 13 {
		p.ContentBudget = budget
		got, e := Compile(p, r)
		if e != nil || got.ContentBytes > budget || got.Entries[0].Content != r[0].Content || len(got.Entries)+got.OmittedForBudget != len(all.Entries) {
			t.Fatalf("budget %d: %+v %v", budget, got, e)
		}
	}
	p.ContentBudget = 20
	if got, e := Compile(p, r); !errors.Is(e, ErrBudget) || len(got.Entries) != 0 {
		t.Fatalf("the rule was cut: %+v %v", got, e)
	}
}

func TestQuestionIsChecked(t *testing.T) {
	p, r := library()
	for _, q := range []string{strings.Repeat("a", MaxQuestion+1), "a\xff", "a\x00b", "a\x1b[2J", "a\u009bb"} {
		p.Question = q
		if got, e := Compile(p, r); !errors.Is(e, ErrInvalid) || len(got.Entries) != 0 {
			t.Errorf("%q accepted", q)
		}
	}
	for _, q := range []string{strings.Repeat("a", MaxQuestion), "Où est la tente?\n\tMerci", "?"} {
		p.Question = q
		if _, e := Compile(p, r); e != nil {
			t.Errorf("%q refused", q)
		}
	}
}

// Without a question the result is the same as before questions existed.
func TestNoQuestionNoNewFields(t *testing.T) {
	p, r := library()
	got, e := Compile(p, r)
	raw, _ := json.Marshal(got)
	if e != nil || len(got.Entries) != 3 || strings.Contains(string(raw), "lines") || strings.Contains(string(raw), "no_match") {
		t.Fatalf("%s %v", raw, e)
	}
}
