// Package search finds the parts of already permitted texts that share words
// with a question. It makes no access decision: a caller must only pass texts
// that the asker may read. It uses no model, keeps nothing, and gives the same
// answer for the same input.
package search

import (
	"math"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// passageBytes is about one paragraph, enough to keep a fact next to the
	// words that name it.
	passageBytes = 700
	// A paragraph shorter than this is joined with the next one.
	enough = 250
	// MaxPassages and perText keep one long or repetitive text from filling
	// the answer.
	MaxPassages = 12
	perText     = 4
	// A passage must reach this part of the best score, so a stray word does
	// not bring in a text about something else.
	worth = 0.3
	// Words in the name or heading above a passage count half.
	nameWeight = 0.5
)

// Text is one permitted text. Name helps to find it.
type Text struct{ Name, Content string }

// Passage is an exact piece of Texts[Text].Content. Lines count from 1.
type Passage struct {
	Text            int
	Content         string
	First, Last, Of int
	Whole           bool
	Start           int // Where Content begins, in bytes.
	score           float64
	count           map[string]float64
	size            float64
	found           []string // The words of the question that it has.
}

// piece is a line, or a part of a very long one.
type piece struct {
	start, end, line int
	heading, blank   bool
}

// Find returns the passages that fit the question best, best first. It returns
// none when no word of the question is found.
func Find(question string, texts []Text) []Passage {
	all, best := scored(question, texts)
	var out []Passage
	used := map[int]int{}
	for _, p := range all {
		if p.score == 0 || p.score < worth*best || len(out) == MaxPassages {
			break
		}
		if used[p.Text] == perText {
			continue
		}
		used[p.Text]++
		out = append(out, p)
	}
	return out
}

// Hit is a text that fits the question. Fit compares it with the best one, which
// has 1.
type Hit struct {
	Text int
	Fit  float64
}

// Rank returns the texts that fit the question. A text counts as much as its best
// passage. Like Find, it leaves out texts that share only a stray word with the
// question. The best one comes first. After it, texts with a word of the question
// that no earlier one has go before the others, so that a question for two things
// does not get the same thing twice before the other one.
func Rank(question string, texts []Text) []Hit {
	all, best := scored(question, texts)
	var hits []Hit
	at := map[int]int{}
	has := map[int]map[string]bool{}
	for _, p := range all {
		if p.score == 0 || p.score < worth*best {
			break
		}
		if _, ok := at[p.Text]; !ok {
			at[p.Text], has[p.Text] = len(hits), map[string]bool{}
			hits = append(hits, Hit{p.Text, p.score / best})
		}
		for _, w := range p.found {
			has[p.Text][w] = true
		}
	}
	var out []Hit
	seen := map[string]bool{}
	for len(hits) > 0 {
		next := 0
	search:
		for i, h := range hits {
			for w := range has[h.Text] {
				if !seen[w] {
					next = i
					break search
				}
			}
		}
		h := hits[next]
		for w := range has[h.Text] {
			seen[w] = true
		}
		out, hits = append(out, h), append(hits[:next], hits[next+1:]...)
	}
	return out
}

// scored returns all passages, best first, and the best score.
func scored(question string, texts []Text) ([]Passage, float64) {
	asked := map[string]bool{}
	for _, w := range words(question) {
		asked[w] = true
	}
	if len(asked) == 0 {
		return nil, 0
	}
	var all []Passage
	total := 0.0
	in := map[string]float64{}
	for i, t := range texts {
		for _, p := range cut(t) {
			p.Text = i
			for w := range p.count {
				if asked[w] {
					in[w]++
				}
			}
			total += p.size
			all = append(all, p)
		}
	}
	if len(all) == 0 {
		return nil, 0
	}
	// BM25: rare words count more, repeating a word counts less each time.
	const k, b = 1.2, 0.5
	n, average := float64(len(all)), math.Max(total/float64(len(all)), 1)
	order := make([]string, 0, len(asked))
	for w := range asked {
		order = append(order, w) // Adding in one order keeps the sums equal.
	}
	sort.Strings(order)
	best := 0.0
	for i := range all {
		p := &all[i]
		for _, w := range order {
			c := p.count[w]
			if c == 0 {
				continue
			}
			p.found = append(p.found, w)
			p.score += math.Log(1+(n-in[w]+0.5)/(in[w]+0.5)) * c * (k + 1) / (c + k*(1-b+b*p.size/average))
		}
		// A passage with all the words beats one that repeats a single word.
		p.score *= float64(len(p.found)) / float64(len(asked))
		best = math.Max(best, p.score)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].score > all[j].score })
	return all, best
}

// cut divides a text into passages of whole lines. Only a line that is longer
// than a passage is divided, after a sentence or a word.
func cut(t Text) []Passage {
	s := t.Content
	var pieces []piece
	line := 0
	for at := 0; at < len(s); {
		line++
		end := len(s)
		if i := strings.IndexByte(s[at:], '\n'); i >= 0 {
			end = at + i + 1
		}
		for at < end {
			stop := end
			if stop-at > passageBytes {
				stop = at + divide(s[at:at+passageBytes])
			}
			row := strings.TrimSpace(s[at:stop])
			pieces = append(pieces, piece{start: at, end: stop, line: line, heading: heading(row), blank: row == ""})
			at = stop
		}
	}
	var out []Passage
	title := ""
	var now []piece
	flush := func() {
		for len(now) > 0 && now[0].blank {
			now = now[1:]
		}
		for len(now) > 0 && now[len(now)-1].blank {
			now = now[:len(now)-1]
		}
		if len(now) > 0 {
			first, last := now[0], now[len(now)-1]
			p := Passage{Start: first.start, First: first.line, Last: last.line, Of: line}
			p.Content = strings.TrimSpace(s[first.start:last.end])
			p.count = map[string]float64{}
			for _, w := range words(p.Content) {
				p.count[w]++
				p.size++
			}
			for _, w := range words(t.Name + " " + title) {
				p.count[w] += nameWeight
			}
			out = append(out, p)
		}
		now = nil
	}
	size, onlyHeadings := 0, true
	for _, q := range pieces {
		n := q.end - q.start
		if len(now) > 0 && (size+n > passageBytes || q.heading && !onlyHeadings || q.blank && size >= enough) {
			flush()
			size, onlyHeadings = 0, true
		}
		if q.heading {
			title = strings.TrimLeft(strings.TrimSpace(s[q.start:q.end]), "# ")
		} else if !q.blank {
			onlyHeadings = false
		}
		now = append(now, q)
		size += n
	}
	flush()
	if len(out) == 1 {
		out[0].Whole, out[0].Content, out[0].Start, out[0].First, out[0].Last = true, s, 0, 1, line
	}
	return out
}

func heading(row string) bool {
	rest := strings.TrimLeft(row, "#")
	return len(rest) < len(row) && len(row)-len(rest) <= 6 && strings.HasPrefix(rest, " ")
}

// divide returns where to end the first part of a long line.
func divide(s string) int {
	for _, end := range []string{". ", "! ", "? ", "; ", ", ", " "} {
		if i := strings.LastIndex(s, end); i >= len(s)/2 {
			return i + len(end)
		}
	}
	// Do not cut a character in two.
	for n := len(s) - 1; n > len(s)-utf8.UTFMax; n-- {
		if utf8.RuneStart(s[n]) {
			if !utf8.FullRuneInString(s[n:]) {
				return n
			}
			break
		}
	}
	return len(s)
}

// words returns the searchable words of a text: lower case, without the most
// common English words, and with simple English endings removed.
func words(s string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r)
	}) {
		if common[w] || len(w) == 1 && (w[0] < '0' || w[0] > '9') {
			continue
		}
		out = append(out, root(w))
	}
	return out
}

// root lets "packing", "packed" and "packs" find "pack". It is a rough rule for
// English and leaves short words alone.
func root(w string) string {
	switch {
	case len(w) > 4 && strings.HasSuffix(w, "ies"):
		w = w[:len(w)-3] + "y"
	case len(w) > 3 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is"):
		w = w[:len(w)-1]
	}
	for _, end := range []string{"ing", "ed"} {
		if cut, ok := strings.CutSuffix(w, end); ok && len(cut) >= 3 && strings.ContainsAny(cut, "aeiouy") {
			if n := len(cut); cut[n-1] == cut[n-2] && !strings.ContainsRune("aeiouls", rune(cut[n-1])) {
				cut = cut[:n-1]
			}
			w = cut
			break
		}
	}
	if len(w) > 3 && strings.HasSuffix(w, "e") {
		w = w[:len(w)-1]
	}
	return w
}

var common = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`a about after all also am an and any are as at be because been before being but by can could
		did do does doing done don down during each else ever every for from get gets getting go goes going got had has have having he
		her here hers him his how i if in into is isn it its just know let like ll may me might mine more most much must my need no not
		now of off on once one only or other our ours out over own please re really same say says shall she should show so some
		such tell than that the their theirs them then there these they thing things this those through to too up us use ve very want was
		we were what when where which while who whom whose why will with would yes yet you your yours`) {
		m[w] = true
	}
	return m
}()
