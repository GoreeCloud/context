package compiler

import (
	"errors"
	"reflect"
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
