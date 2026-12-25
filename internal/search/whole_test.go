package search_test

import (
	"strings"
	"testing"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/search"
)

// Questions that ask for two things. The second one shares no word with its part
// of the file, so matching alone leaves it out.
var twoThings = []struct {
	ask     string
	answers []string
}{
	{"When is our Cedar Lake trip, and what should we bring?", []string{"14 to 16 August", "sleeping bags"}},
	{"When is swimming, and what is not allowed without a cap?", []string{"every Tuesday", "into the pool"}},
	{"Which day does the vet give Biscuit his booster, and who has a key to our home?", []string{"every June", "Mrs Petrov"}},
	{"When do we prune the apple tree, and what fuel does the mower use?", []string{"February", "petrol"}},
	{"When does the home insurance end, and are our bikes covered?", []string{"31 May", "1200"}},
	{"When is the car check, and what tyre pressure is right?", []string{"March", "2.3"}},
}

func compile(t *testing.T, ask string, budget int) compiler.Package {
	t.Helper()
	p := compiler.Policy{Workspace: "w", Project: "p", AllowedSources: []string{"s"}, ContentBudget: budget, Question: ask}
	var all []compiler.Record
	for _, x := range search.Corpus {
		all = append(all, compiler.Record{Ref: compiler.Ref{Source: "s", ID: x.Name, Revision: "1"}, Workspace: "w", Project: "p", Kind: "knowledge", Content: x.Content})
	}
	out, e := compiler.Compile(p, all)
	if e != nil {
		t.Fatal(e)
	}
	n := 0
	for _, x := range out.Entries {
		n += len(x.Content)
	}
	if n != out.ContentBytes || n > budget {
		t.Fatalf("%q: %d bytes, said %d, allowed %d", ask, n, out.ContentBytes, budget)
	}
	return out
}

func holds(p compiler.Package, answer string) bool {
	for _, x := range p.Entries {
		if strings.Contains(x.Content, answer) {
			return true
		}
	}
	return false
}

// What the asker gets in the end, with the usual size limit.
func TestAnswersInTheEnd(t *testing.T) {
	whole := 0
	for _, x := range search.Corpus {
		whole += len(x.Content)
	}
	for _, x := range []struct {
		about string
		all   []search.Question
		least int
	}{{"questions that share words with the files", search.Questions, 30}, {"questions in other words", search.OtherWords, 4}} {
		found, bytes := 0, 0
		for _, q := range x.all {
			p := compile(t, q.Ask(), 4096)
			bytes += p.ContentBytes
			if holds(p, q.Answer()) {
				found++
			}
		}
		t.Logf("%s: %d of %d, on average %d of %d bytes", x.about, found, len(x.all), bytes/len(x.all), whole)
		if found < x.least {
			t.Errorf("%s: only %d", x.about, found)
		}
		if bytes/len(x.all) > 1400 {
			t.Errorf("%s: too much was sent", x.about)
		}
	}
	both := 0
	for _, q := range twoThings {
		p := compile(t, q.ask, 4096)
		if holds(p, q.answers[0]) && holds(p, q.answers[1]) {
			both++
		} else {
			t.Logf("not both: %s", q.ask)
		}
	}
	t.Logf("questions for two things: %d of %d", both, len(twoThings))
	if both < len(twoThings) {
		t.Errorf("only %d questions for two things", both)
	}
}
