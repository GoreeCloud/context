//go:build linux

package lab

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAskWithAQuestion(t *testing.T) {
	r := setup(t)
	// Far more than one answer may hold, so whole files cannot be sent.
	var long strings.Builder
	for _, x := range []string{"harbour", "tent", "stove", "canoe", "bicycle"} {
		long.WriteString("# " + strings.ToUpper(x[:1]) + x[1:] + "\n\n" + strings.Repeat("The "+x+" is kept in the "+x+" shed. ", 12) + "\n\n")
	}
	r.write("note.md", long.String())
	r.write("other.md", "Grandma likes postcards.\n")
	r.policy.Files = append(r.policy.Files, File{ID: "other", Path: "other.md", Kind: "memory"})
	r.policy.Grants[0].Files = append(r.policy.Grants[0].Files, "other")
	r.policy.Grants[0].MaxBudget = 700
	r.issue()
	r.serve(time.Now)

	before := r.tool("local", 700, "{}")
	if p := before.Result.StructuredContent; p == nil || len(p.Entries) != 2 || p.OmittedForBudget != 1 {
		t.Fatalf("the long file should not fit: %+v", before)
	}
	const marker = "Whereabouts of our stove, zanzibarquery?"
	a := r.tool("local", 700, `{"question":"`+marker+`"}`)
	p := a.Result.StructuredContent
	if a.Result.IsError || p == nil || len(p.Entries) != 2 || p.Entries[0].ID != "rule" || p.Entries[0].Content != "rule text" || p.Entries[1].ID != "note" || p.Entries[1].Lines == nil || p.Entries[1].Lines.First != 9 || p.NoMatch != 1 {
		t.Fatalf("%+v", a)
	}
	text := a.Result.Content[0].Text
	for _, want := range []string{"[file: note]\n(lines 9 to 11 of 20)\n> # Stove\n", "Only the parts of the files that match the question are shown.", "[rule: rule]\nrule text"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in %q", want, text)
		}
	}
	if strings.Contains(text, "canoe") || strings.Contains(text, "postcards") || strings.Contains(text, "zanzibarquery") {
		t.Errorf("%q", text)
	}
	// Every file matches, but one only in part. The answer must say so.
	a = r.tool("local", 700, `{"question":"stove postcards"}`)
	if p = a.Result.StructuredContent; p == nil || len(p.Entries) != 3 || p.NoMatch != 0 || !strings.Contains(a.Result.Content[0].Text, "Only the parts of the files that match the question are shown.") {
		t.Fatalf("%+v", a)
	}
	a = r.tool("local", 700, `{"question":"chess championship"}`)
	if p = a.Result.StructuredContent; a.Result.IsError || p == nil || len(p.Entries) != 1 || p.NoMatch != 2 || !strings.Contains(a.Result.Content[0].Text, "nothing in them matches the question") {
		t.Fatalf("%+v", a)
	}
	// The service keeps no question.
	e := filepath.WalkDir(r.base, func(path string, d fs.DirEntry, e error) error {
		if e != nil || !d.Type().IsRegular() {
			return e
		}
		raw, e := os.ReadFile(path)
		if strings.Contains(string(raw), "zanzibarquery") {
			t.Errorf("%s holds the question", path)
		}
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
}
