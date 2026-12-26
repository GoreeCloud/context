package search

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func names(texts []Text, found []Passage) string {
	var out []string
	for _, p := range found {
		out = append(out, texts[p.Text].Name)
	}
	return strings.Join(out, " ")
}

func TestFind(t *testing.T) {
	texts := []Text{
		{"trip", "Cedar Lake trip\nDates: 14 to 16 August.\nBring: two tents and rain coats.\n"},
		{"car", "The car is serviced in March. The garage opens at eight.\n"},
		{"cake", "Birthday cake: flour, eggs, sugar. Bake for forty minutes.\n"},
	}
	for question, want := range map[string]string{
		"When is our trip?":               "trip",
		"what should we BRING to a lake":  "trip",
		"how long do I bake the cakes":    "cake",
		"Who services the cars?":          "car",
		"what is the capital of Portugal": "",
		"what should we do about it?":     "",
		"?!":                              "",
		"":                                "",
	} {
		if got := names(texts, Find(question, texts)); got != want {
			t.Errorf("%q found %q, want %q", question, got, want)
		}
	}
	if Find("trip", nil) != nil || Find("trip", []Text{{"empty", " \n\n"}}) != nil {
		t.Error("found something in nothing")
	}
}

func TestSameAnswerEveryTime(t *testing.T) {
	// Many words, because the order of adding many numbers can show.
	var ask strings.Builder
	for _, q := range questions {
		ask.WriteString(q.ask + " ")
	}
	first := Find(ask.String(), corpus)
	for i := 0; i < 50; i++ {
		if !reflect.DeepEqual(first, Find(ask.String(), corpus)) {
			t.Fatal("the order changed")
		}
	}
}

// Every passage must be an exact piece of its text, on the lines it names.
func TestPassagesAreExact(t *testing.T) {
	long := strings.Repeat("The boiler is checked every spring by the plumber. ", 60)
	accents := strings.Repeat("é", 2000)
	texts := append([]Text{{"long", "# House\n\n" + long + "\n\n# Garden\n\nThe boiler shed is green.\n"}, {"accents", accents + " boiler " + accents}, {"windows", "boiler\r\nroom\r\n"}}, corpus...)
	for _, x := range texts {
		covered := 0
		for _, p := range cut(x) {
			lines := strings.Split(x.Content, "\n")
			if !strings.HasPrefix(strings.TrimSpace(x.Content[p.Start:])+"\n", strings.TrimSpace(p.Content)) || !strings.Contains(x.Content, p.Content) {
				t.Fatalf("%s: not an exact piece: %q", x.Name, p.Content)
			}
			if p.First < 1 || p.Last < p.First || p.Last > p.Of || p.Of > len(lines) {
				t.Fatalf("%s: lines %d to %d of %d", x.Name, p.First, p.Last, p.Of)
			}
			if !strings.Contains(strings.Join(lines[p.First-1:p.Last], "\n"), strings.TrimSpace(p.Content)) {
				t.Fatalf("%s: lines %d to %d do not hold %q", x.Name, p.First, p.Last, p.Content)
			}
			if !p.Whole && len(p.Content) > passageBytes {
				t.Fatalf("%s: a passage of %d bytes", x.Name, len(p.Content))
			}
			covered += len(strings.Join(strings.Fields(p.Content), ""))
		}
		if want := len(strings.Join(strings.Fields(x.Content), "")); covered != want {
			t.Fatalf("%s: passages hold %d of %d bytes", x.Name, covered, want)
		}
	}
}

func TestOneTextCannotFillTheAnswer(t *testing.T) {
	stuffed := strings.Repeat("# trip\n\ntrip trip trip trip "+strings.Repeat("word ", 120)+"\n\n", 30)
	texts := []Text{{"stuffed", stuffed}, {"plan", "The trip to the lake is in August.\n"}}
	n := 0
	for _, p := range Find("trip lake", texts) {
		if p.Text == 0 {
			n++
		}
	}
	if got := Find("trip lake", texts); n > perText || len(got) == 0 || texts[got[0].Text].Name != "plan" {
		t.Fatalf("%d parts of the stuffed text; order %q", n, names(texts, got))
	}
	if got := Find("trip", texts[:1]); len(got) != perText {
		t.Fatalf("%d parts of one text", len(got))
	}
	many := make([]Text, 40)
	for i := range many {
		many[i] = Text{"n", "trip"}
	}
	if got := len(Find("trip", many)); got != MaxPassages {
		t.Fatal(got)
	}
}

func TestHeadingsAndNamesHelp(t *testing.T) {
	filler := strings.Repeat("Nothing special here to read at all today. ", 12) + "\n\n"
	texts := []Text{{"house", "# Boiler\n\nServiced by Mr Lind.\n\n" + filler + "# Roof\n\nServiced by Mrs Berg.\n\n" + filler}, {"wifi-codes", "Ask Dana.\n"}}
	got := Find("who looks after the roof", texts)
	if len(got) != 1 || !strings.Contains(got[0].Content, "Berg") || strings.Contains(got[0].Content, "Lind") {
		t.Fatalf("%+v", got)
	}
	short := []Text{{"house", "# Boiler\n\nServiced by Mr Lind.\n\n# Roof\n\nServiced by Mrs Berg.\n"}}
	if got = Find("roof", short); len(got) != 1 || got[0].Content != "# Roof\n\nServiced by Mrs Berg." {
		t.Fatalf("%+v", got)
	}
	if got = Find("wifi", texts); len(got) != 1 || got[0].Text != 1 || !got[0].Whole {
		t.Fatalf("%+v", got)
	}
}

// Without these two rules a stray common word brings in unrelated files.
func TestStrayWords(t *testing.T) {
	texts := []Text{
		{"boiler", "If the boiler pressure falls, open the grey valve.\n"},
		{"work", "There was a lot of pressure at work this week, and little sleep.\n"},
	}
	for i := 0; i < 6; i++ {
		texts = append(texts, Text{"tyres", "Tyre pressure pressure pressure.\n"})
	}
	if got := Find("boiler valve pressure", texts); names(texts, got) != "boiler" {
		t.Errorf("found %q", names(texts, got))
	}
	// One rare word, repeated, against three of the four asked words.
	texts = []Text{
		{"rare", "zebra zebra zebra\n"},
		{"both", "The blue lantern hangs in the shed next to the ladder and the rope.\n"},
		{"x1", "blue\n"}, {"x2", "lantern\n"}, {"x3", "blue paint\n"}, {"x4", "lantern oil\n"}, {"x5", "shed\n"}, {"x6", "shed door\n"},
	}
	if got := Find("Is the blue lantern in the zebra shed?", texts); len(got) == 0 || texts[got[0].Text].Name != "both" {
		t.Errorf("found %q", names(texts, got))
	}
}

func TestWords(t *testing.T) {
	for in, want := range map[string]string{
		"Packing, packed & PACKS the pack": "pack pack pack pack",
		"planned planning plans plan":      "plan plan plan plan",
		"baking bake bakes":                "bak bak bak",
		"batteries battery":                "battery battery",
		"glass bus this class":             "glass bus class",
		"what's Ärzte's 7 o'clock":         "ärzt 7 clock",
		"ring string bed red":              "ring string bed red",
	} {
		if got := strings.Join(words(in), " "); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// answered counts the questions whose answer is in the passages that fit in
// 2,000 bytes, and the bytes they take on average.
func answered(t *testing.T, list []question) (good, sent int) {
	for _, q := range list {
		var all string
		for _, p := range Find(q.ask, corpus) {
			if len(all)+len(p.Content) <= 2000 {
				all += p.Content + "\n"
			}
		}
		sent += len(all)
		if strings.Contains(all, q.answer) {
			good++
		} else {
			t.Logf("missed: %q (%s)", q.ask, q.answer)
		}
	}
	return good, sent / len(list)
}

// Quality on made-up household files. The bars are below today's results, so a
// small change of the rules passes and a real loss does not. The second list
// avoids the words of the files on purpose. A search for words cannot do well
// there, and the low number is kept here so that nobody forgets it.
func TestQuality(t *testing.T) {
	total := 0
	for _, x := range corpus {
		total += len(x.Content)
	}
	for _, c := range []struct {
		name string
		list []question
		bar  int
	}{{"questions that share words with the files", questions, 28}, {"questions in other words", otherWords, 3}} {
		good, sent := answered(t, c.list)
		t.Logf("%s: %d of %d answers found; %d bytes sent on average, of %d", c.name, good, len(c.list), sent, total)
		if good < c.bar {
			t.Errorf("%s: search got worse", c.name)
		}
	}
	for _, ask := range []string{"What is the capital of Portugal?", "Who won the chess championship?", "How tall is Mount Everest?"} {
		if got := Find(ask, corpus); len(got) != 0 {
			t.Errorf("%q found %q", ask, names(corpus, got))
		}
	}
}

func TestRank(t *testing.T) {
	texts := []Text{{"a", "Tents and more tents. A tent for two."}, {"b", "The stove needs gas."}, {"c", "Tents again, and tents."}, {"d", "Nothing about that."}, {"tent", "A bag, with many other words about bags and how to close them well in the rain when it is cold outside."}}
	got := Rank("tent and stove", texts)
	if len(got) < 3 || got[0].Fit != 1 {
		t.Fatalf("%+v", got)
	}
	first := map[int]bool{got[0].Text: true, got[1].Text: true}
	if !first[1] || first[3] {
		t.Errorf("the stove has to be one of the first two: %+v", got)
	}
	seen := map[int]bool{}
	for _, h := range got {
		if seen[h.Text] || h.Text == 3 || h.Fit <= 0 || h.Fit > 1 {
			t.Errorf("%+v", got)
		}
		seen[h.Text] = true
	}
	for range 20 {
		if again := Rank("tent and stove", texts); fmt.Sprint(again) != fmt.Sprint(got) {
			t.Fatal("not the same answer every time")
		}
	}
	if len(Rank("", texts))+len(Rank("zebra", texts))+len(Rank("tent", nil)) != 0 {
		t.Error("something was found")
	}
}

// The second thing comes before more of the first one, even if it fits less.
func TestRankTakesTurns(t *testing.T) {
	texts := []Text{{"", "Tent, tent, tent."}, {"", "Tent, tent, tent."}, {"", "The stove is " + strings.Repeat("next to something else, ", 2) + "there."}}
	for range 15 {
		texts = append(texts, Text{"", "Nothing about that."})
	}
	got := Rank("tent and stove", texts)
	if len(got) != 3 || got[0].Text != 0 || got[1].Text != 2 || got[2].Text != 1 || got[1].Fit >= got[2].Fit {
		t.Fatalf("%+v", got)
	}
}
