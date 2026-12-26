package compiler

import (
	"errors"
	"fmt"
	"github.com/GoreeCloud/context/internal/search"
	"github.com/GoreeCloud/context/internal/sections"
	"strings"
	"testing"
)

const book = `Rules of the house. They count for everyone.

# House rules

Ask when something is unclear.

## Backups

Save a backup every night.

### When the drive is full

Delete nothing. Tell the owner.

## Photos

This part counts only for the shared album.

### Sharing

Never send photos to strangers.

## Money

Ask before you spend anything.
`

func rules(question string, budget int, always ...string) (Policy, []Record) {
	r := []Record{
		{Ref: Ref{"docs", "book", "1"}, Workspace: "w", Project: "p", Kind: "instruction", Content: book, BySection: true, Always: always},
		{Ref: Ref{"docs", "note", "1"}, Workspace: "w", Project: "p", Kind: "knowledge", Content: "The backup drive is in the cellar.\n"},
	}
	return Policy{Workspace: "w", Project: "p", AllowedSources: []string{"docs"}, Required: []Ref{r[0].Ref}, ContentBudget: budget, Question: question}, r
}

func given(t *testing.T, p Policy, r []Record) (string, Package) {
	t.Helper()
	out, e := Compile(p, r)
	if e != nil {
		t.Fatal(e)
	}
	var names []string
	n := 0
	for _, x := range out.Entries {
		n += len(x.Content)
		name := x.ID
		if x.Kind == "instruction" {
			name = "[" + x.Section + "]"
			if !x.Required || x.Lines == nil || !strings.Contains(book, x.Content) || !strings.HasSuffix(x.Content, "\n") {
				t.Errorf("not a whole section: %+v", x)
			}
			if got := strings.Join(strings.SplitAfter(book, "\n")[x.Lines.First-1:x.Lines.Last], ""); got != x.Content || x.Lines.Of != strings.Count(book, "\n") {
				t.Errorf("wrong lines: %+v", x.Lines)
			}
		}
		names = append(names, name)
	}
	if n != out.ContentBytes || n > p.ContentBudget {
		t.Fatalf("%d bytes, said %d, allowed %d", n, out.ContentBytes, p.ContentBudget)
	}
	return strings.Join(names, " "), out
}

func TestRulesBySection(t *testing.T) {
	const top, house = "[]", "[House rules]"
	for _, x := range []struct {
		question   string
		always     []string
		want       string
		more, left int
	}{
		// Without a question, only what always goes along.
		{"", nil, top + " note", 6, 0},
		{"", []string{"Money"}, top + " " + house + " [House rules > Money] note", 4, 0},
		// Everything below comes along, and the text of the headings above.
		{"", []string{"Backups"}, top + " " + house + " [House rules > Backups] [House rules > Backups > When the drive is full] note", 3, 0},
		{"", []string{"Sharing", "Mon"}, top + " " + house + " [House rules > Photos] [House rules > Photos > Sharing] [House rules > Money] note", 2, 0},
		{"", []string{"House rules"}, top + " " + house + " [House rules > Backups] [House rules > Backups > When the drive is full] [House rules > Photos] [House rules > Photos > Sharing] [House rules > Money] note", 0, 0},
		// With one, also what matches, with the condition that is written above it.
		{"Can I send it to strangers?", nil, top + " " + house + " [House rules > Photos] [House rules > Photos > Sharing]", 3, 0},
		{"May I spend this?", []string{"Sharing"}, top + " " + house + " [House rules > Photos] [House rules > Photos > Sharing] [House rules > Money]", 2, 0},
		{"zebra", nil, top, 6, 0},
	} {
		p, r := rules(x.question, 4096, x.always...)
		got, out := given(t, p, r)
		if got != x.want || out.MoreRules != x.more || out.RulesLeftOut != x.left {
			t.Errorf("%q %q:\n got %s, %d more, %d left out\nwant %s", x.question, x.always, got, out.MoreRules, out.RulesLeftOut, x.want)
		}
	}
}

// Whatever the limit is: what must be in there is whole, or there is nothing.
func TestMandatoryRulesAreNeverCut(t *testing.T) {
	p, r := rules("backup drive photos money", 4096, "Backups")
	size, always, all, e := Mandatory(r[0])
	if e != nil || always != 4 || all != 7 {
		t.Fatal(size, always, all, e)
	}
	most := 0
	for budget := 1; budget <= len(book)+200; budget++ {
		p.ContentBudget = budget
		out, e := Compile(p, r)
		if budget < size {
			if !errors.Is(e, ErrBudget) || len(out.Entries) != 0 {
				t.Fatalf("limit %d, needed %d: %+v %v", budget, size, out, e)
			}
			continue
		}
		names, out := given(t, p, r)
		if !strings.HasPrefix(names, "[] [House rules] [House rules > Backups] [House rules > Backups > When the drive is full]") {
			t.Fatalf("limit %d: %s", budget, names)
		}
		n := strings.Count(names, "[") + out.MoreRules + out.RulesLeftOut
		if n != all {
			t.Fatalf("limit %d: %d of %d sections are accounted for: %+v", budget, n, all, out)
		}
		most = max(most, strings.Count(names, "["))
	}
	if most != all {
		t.Errorf("with enough space, %d of %d", most, all)
	}
}

func TestMissingSectionFails(t *testing.T) {
	for _, name := range []string{"Holidays", "", "a"} {
		p, r := rules("", 4096, "Money", name)
		if out, e := Compile(p, r); !errors.Is(e, ErrRequired) || len(out.Entries) != 0 {
			t.Errorf("%q: %+v %v", name, out, e)
		}
		if _, _, _, e := Mandatory(r[0]); !errors.Is(e, ErrRequired) {
			t.Errorf("%q: %v", name, e)
		}
	}
	p, r := rules("", 4096)
	r[1].BySection = true
	if _, e := Compile(p, r); !errors.Is(e, ErrInvalid) {
		t.Error("reference information by section")
	}
	p, r = rules("", 4096, "Money")
	r[0].BySection = false
	if _, e := Compile(p, r); !errors.Is(e, ErrInvalid) {
		t.Error("named sections of a document that is given whole")
	}
	if n, a, b, e := Mandatory(Record{Content: "abc"}); n != 3 || a != 1 || b != 1 || e != nil {
		t.Error(n, a, b, e)
	}
	// One that nobody requires is not given in any form.
	p, r = rules("backup", 4096)
	p.Required = nil
	if got, out := given(t, p, r); got != "note" || out.MoreRules != 0 {
		t.Error(got)
	}
}

// Rules that match may take half of the space, so that the answer still holds
// what the question is about. What is left over goes to them again.
func TestRulesAndFactsShareTheSpace(t *testing.T) {
	var doc strings.Builder
	doc.WriteString("# Rules\n")
	for i := range 6 {
		fmt.Fprintf(&doc, "## Rule %d\n%s\n", i, strings.Repeat("Boats need a light at night. ", 20))
	}
	fact := strings.Repeat("The boats leave at eight. ", 20) + "\n"
	r := []Record{{Ref: Ref{"d", "r", "1"}, Workspace: "w", Project: "p", Kind: "instruction", Content: doc.String(), BySection: true},
		{Ref: Ref{"d", "k", "1"}, Workspace: "w", Project: "p", Kind: "knowledge", Content: fact}}
	p := Policy{Workspace: "w", Project: "p", AllowedSources: []string{"d"}, Required: []Ref{r[0].Ref}, Question: "When do boats leave at night with a light?"}
	for _, x := range []struct{ budget, rules, left, facts int }{{1100, 1, 5, 0}, {1300, 1, 5, 1}, {2500, 3, 3, 1}, {5000, 6, 0, 1}} {
		p.ContentBudget = x.budget
		out, e := Compile(p, r)
		n, facts := 0, 0
		for _, y := range out.Entries {
			if y.Kind == "knowledge" {
				facts++
			} else if y.Section != "Rules" {
				n++
			}
		}
		if e != nil || n != x.rules || out.RulesLeftOut != x.left || facts != x.facts || out.MoreRules+x.left+n != 6 && out.MoreRules+x.left+n != 7 {
			t.Errorf("limit %d: %d rules, %d left out, %d more, %d facts, %v", x.budget, n, out.RulesLeftOut, out.MoreRules, facts, e)
		}
	}
}

func TestBroadQuestion(t *testing.T) {
	var doc strings.Builder
	for i := range 30 {
		fmt.Fprintf(&doc, "# Part %d\nEvery boat needs a light.\n", i)
	}
	r := []Record{{Ref: Ref{"d", "r", "1"}, Workspace: "w", Project: "p", Kind: "instruction", Content: doc.String(), BySection: true}}
	p := Policy{Workspace: "w", Project: "p", AllowedSources: []string{"d"}, Required: []Ref{r[0].Ref}, Question: "boat light", ContentBudget: MaxBudget}
	if out, e := Compile(p, r); e != nil || len(out.Entries) != maxMatches || out.RulesLeftOut != 30-maxMatches || out.MoreRules != 0 {
		t.Fatalf("%d %+v %v", len(out.Entries), out.RulesLeftOut, e)
	}
	// Exceptions below a long section are not forgotten silently: they count.
	long := "# Boats\nEvery boat needs a light.\n## Exceptions\n" + strings.Repeat("Small ones do not. ", 500) + "\n"
	r[0].Content = long
	if out, e := Compile(p, r); e != nil || len(out.Entries) != 1 || out.MoreRules != 1 {
		t.Fatalf("%+v %v", out.MoreRules, e)
	}
	r[0].Content = strings.Replace(long, strings.Repeat("Small ones do not. ", 499), "", 1)
	if out, e := Compile(p, r); e != nil || len(out.Entries) != 2 || out.MoreRules != 0 {
		t.Fatalf("%+v %v", out.MoreRules, e)
	}
}

func compiled(t *testing.T, doc, fact, question string, budget int) (string, Package) {
	t.Helper()
	r := []Record{{Ref: Ref{"d", "r", "1"}, Workspace: "w", Project: "p", Kind: "instruction", Content: doc, BySection: true},
		{Ref: Ref{"d", "k", "1"}, Workspace: "w", Project: "p", Kind: "knowledge", Content: fact}}
	out, e := Compile(Policy{Workspace: "w", Project: "p", AllowedSources: []string{"d"}, Required: []Ref{r[0].Ref}, Question: question, ContentBudget: budget}, r)
	if e != nil {
		t.Fatal(e)
	}
	var names []string
	for _, x := range out.Entries {
		names = append(names, x.Section)
	}
	return strings.Join(names, "|"), out
}

// A question about two things gets a rule for each, even if there is much more
// about one of them.
func TestTwoThings(t *testing.T) {
	var doc strings.Builder
	for i := range 12 {
		fmt.Fprintf(&doc, "# Backups %d\nSave the backup. Check the backup. Never lose a backup.\n", i)
	}
	for i := range 40 {
		fmt.Fprintf(&doc, "# Part %d\nSomething else about lamps and doors.\n", i)
	}
	doc.WriteString("# Printer\nThe printer is upstairs, next to the window with the plants.\n")
	if got, _ := compiled(t, doc.String(), "x", "What about backups and the printer?", 4096); !strings.HasPrefix(got, "Backups") || !strings.HasSuffix(got, "|Printer") {
		t.Fatal(got)
	}
}

func TestWhatIsBelowARule(t *testing.T) {
	doc := "# Boats\n" + strings.Repeat("Every boat needs a light. ", 20) + "\n## Exceptions\n" + strings.Repeat("Small ones do not. ", 40) + "\n# Trains\nBe early.\n"
	fact := strings.Repeat("The boat has a light. ", 10)
	// The best rule comes before a fact, also when it needs more than half.
	got, out := compiled(t, doc, fact, "boat light", 700)
	if got != "Boats" || out.RulesLeftOut != 1 || out.MoreRules != 1 || out.OmittedForBudget != 1 {
		t.Fatalf("%s %+v", got, out)
	}
	// With a little more space the fact fits too, and what is missing is said.
	if got, out = compiled(t, doc, fact, "boat light", 900); got != "Boats|" || out.RulesLeftOut != 1 {
		t.Fatalf("%s %+v", got, out)
	}
	if got, out = compiled(t, doc, fact, "boat light", 2000); got != "Boats|Boats > Exceptions|" || out.RulesLeftOut != 0 || out.MoreRules != 1 {
		t.Fatalf("%s %+v", got, out)
	}
}

// Weak matches that are left out are not reported as missing.
func TestOnlyGoodMatchesAreMissed(t *testing.T) {
	var doc strings.Builder
	doc.WriteString("# Boat light\nThe boat light is on at night.\n")
	for i := range 20 {
		fmt.Fprintf(&doc, "# Part %d\nA boat, %s\n", i, strings.Repeat("and many other words. ", 8))
	}
	got, out := compiled(t, doc.String(), "x", "Is the boat light on at night?", 120)
	if got != "Boat light" || out.RulesLeftOut != 0 || out.MoreRules != 20 {
		t.Fatalf("%s %+v", got, out)
	}
}

// Something that fits a little is not reported either, and what came along with
// something else is not missing.
func TestWhatCountsAsMissing(t *testing.T) {
	var doc strings.Builder
	doc.WriteString("# Boat\nThe boat light is on at night.\n")
	for i := range 20 {
		fmt.Fprintf(&doc, "# Part %d\nNothing about that, %s\n", i, strings.Repeat("but many other words. ", 5))
	}
	doc.WriteString("# Lamp\nA light at night, " + strings.Repeat("and many other words. ", 3) + "\n")
	var texts []search.Text
	for _, x := range sections.Split(doc.String()) {
		texts = append(texts, search.Text{Content: doc.String()[x.Start:x.End]})
	}
	if hits := search.Rank("boat light night", texts); len(hits) != 2 || hits[1].Fit >= strong {
		t.Fatalf("this does not test it: %+v", hits)
	}
	got, out := compiled(t, doc.String(), "x", "boat light night", 100)
	if got != "Boat" || out.RulesLeftOut != 0 || out.MoreRules != 21 {
		t.Fatalf("%s %+v", got, out)
	}
	doc.Reset()
	for i := range maxMatches {
		fmt.Fprintf(&doc, "# Part %d\nEvery boat needs a light.\n", i)
	}
	doc.WriteString("## Below\nEvery boat needs a light, and a bell too.\n")
	if got, out = compiled(t, doc.String(), "x", "boat light", 4096); !strings.HasSuffix(got, "|Part 7|Part 7 > Below") || out.RulesLeftOut != 0 || out.MoreRules != 0 {
		t.Fatalf("%s %+v", got, out)
	}
}

// A section is found by the headings above it too.
func TestHeadingsAboveHelp(t *testing.T) {
	doc := "# Boat\n## Winter\nIt stays inside.\n" + "# Piano\n## Winter\nIt stays inside.\n## Tuning\n" + strings.Repeat("Nothing more. ", 700)
	if got, _ := compiled(t, doc, "x", "piano winter", 60); got != "Piano|Piano > Winter" {
		t.Fatal(got)
	}
}

// Several rules come before the facts take the rest.
func TestSeveralRulesComeBeforeFacts(t *testing.T) {
	var doc strings.Builder
	for _, n := range []string{"One", "Two", "Three"} {
		doc.WriteString("# " + n + "\nEvery boat needs a light. " + strings.Repeat("It works. ", 12) + "\n")
	}
	fact := strings.Repeat("The boat light is new. "+strings.Repeat("It works. ", 27)+"\n\n", 4)
	got, out := compiled(t, doc.String(), fact, "boat light", 1350)
	if !strings.HasPrefix(got, "One|Two|Three|") || out.RulesLeftOut != 0 || out.OmittedForBudget == 0 {
		t.Fatalf("%s %d %d", got, out.RulesLeftOut, out.OmittedForBudget)
	}
}

func TestLongestRecord(t *testing.T) {
	text := "# A\none\n# B\n"
	text += strings.Repeat("b", 1024*1024-len(text))
	r := Record{Ref: Ref{"d", "r", "1"}, Workspace: "w", Project: "p", Kind: "instruction", Content: text, BySection: true, Always: []string{"A"}}
	p := Policy{Workspace: "w", Project: "p", AllowedSources: []string{"d"}, Required: []Ref{r.Ref}, ContentBudget: 100}
	if out, e := Compile(p, []Record{r}); e != nil || len(out.Entries) != 1 {
		t.Fatal(e)
	}
	r.Content += "b"
	if _, e := Compile(p, []Record{r}); e == nil {
		t.Fatal("longer than allowed")
	}
}
