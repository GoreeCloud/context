// Package compiler assembles bounded context from trusted, pre-authorized snapshots.
// It is not an authentication service or a connector.
package compiler

import (
	"errors"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/GoreeCloud/context/internal/search"
)

const (
	MaxRecords      = 1024
	MaxContentBytes = 1024 * 1024
	MaxBudget       = 262144
	MaxQuestion     = 2048
)

var (
	ErrInvalid  = errors.New("invalid compilation input")
	ErrRequired = errors.New("required context unavailable")
	ErrBudget   = errors.New("required context exceeds content budget")
)

type Ref struct {
	Source   string `json:"source"`
	ID       string `json:"id"`
	Revision string `json:"revision"`
}

type Record struct {
	Ref
	Workspace       string `json:"workspace"`
	Project         string `json:"project"`
	Kind            string `json:"kind"`
	Content         string `json:"content"`
	ExternalAllowed bool   `json:"external_allowed"`
	// BySection is for a long instruction. Then only a part of its sections is
	// given, each of them whole; see rules.go.
	BySection bool     `json:"by_section,omitempty"`
	Always    []string `json:"always,omitempty"`
}

// Policy must be constructed by a trusted caller, never by an untrusted agent.
// Required pins identify exact authoritative instruction revisions.
type Policy struct {
	Workspace      string   `json:"workspace"`
	Project        string   `json:"project"`
	AllowedSources []string `json:"allowed_sources"`
	Required       []Ref    `json:"required"`
	External       bool     `json:"external"`
	ContentBudget  int      `json:"content_budget"`
	// Question, when set, selects the parts of optional records that match it.
	// It only narrows the result. It never adds a record and never cuts a
	// required one.
	Question string `json:"question,omitempty"`
}

type Entry struct {
	Ref
	Kind     string `json:"kind"`
	Content  string `json:"content"`
	Required bool   `json:"required"`
	// Lines is set when Content is only a part of the record.
	Lines *Lines `json:"lines,omitempty"`
	// Section names a part of an instruction by the headings above it.
	Section string `json:"section,omitempty"`
}

// Lines says which lines of a record were taken, counted from 1.
type Lines struct {
	First int `json:"first"`
	Last  int `json:"last"`
	Of    int `json:"of"`
}

type Package struct {
	Entries      []Entry `json:"entries"`
	ContentBytes int     `json:"content_bytes"`
	// OmittedForBudget counts what did not fit: records, or with a question,
	// matching parts of records.
	OmittedForBudget int `json:"omitted_for_budget"`
	// NoMatch counts permitted optional records that share no word with the
	// question, or too few.
	NoMatch int `json:"no_match,omitempty"`
	// MoreRules counts the other sections of instructions that are not given:
	// they do not match the question, or only a little, or there is none.
	MoreRules int `json:"more_rules,omitempty"`
	// RulesLeftOut counts sections that match the question well but are not
	// given, because they did not fit or enough others match better.
	RulesLeftOut int `json:"rules_left_out,omitempty"`
}

// ValidQuestion accepts ordinary text of a limited size. Empty means no question.
func ValidQuestion(s string) bool {
	return len(s) <= MaxQuestion && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && r != '\t' && unicode.IsControl(r) })
}

func identifier(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:-", c)) {
			return false
		}
	}
	return true
}

func validRef(r Ref) bool { return identifier(r.Source) && identifier(r.ID) && identifier(r.Revision) }

func Compile(p Policy, records []Record) (Package, error) {
	empty := Package{}
	if !identifier(p.Workspace) || !identifier(p.Project) || p.ContentBudget < 1 || p.ContentBudget > MaxBudget || len(records) > MaxRecords || len(p.Required) > MaxRecords || len(p.AllowedSources) > MaxRecords || !ValidQuestion(p.Question) {
		return empty, ErrInvalid
	}
	allowed := map[string]bool{}
	for _, s := range p.AllowedSources {
		if !identifier(s) || allowed[s] {
			return empty, ErrInvalid
		}
		allowed[s] = true
	}
	required := map[Ref]bool{}
	for _, r := range p.Required {
		if !validRef(r) || required[r] {
			return empty, ErrInvalid
		}
		required[r] = true
	}
	// Only eligible records reach validation of content or output accounting.
	// Do not disclose identities or counts of excluded records.
	eligible := map[Ref]Record{}
	for _, r := range records {
		if r.Workspace != p.Workspace || r.Project != p.Project || !allowed[r.Source] || (p.External && !r.ExternalAllowed) {
			continue
		}
		if !validRef(r.Ref) || !utf8.ValidString(r.Content) || len(r.Content) == 0 || len(r.Content) > MaxContentBytes || strings.TrimSpace(r.Content) == "" {
			return empty, ErrInvalid
		}
		switch r.Kind {
		case "instruction", "knowledge", "memory", "checkpoint", "decision":
		default:
			return empty, ErrInvalid
		}
		if _, ok := eligible[r.Ref]; ok {
			return empty, ErrInvalid
		}
		if r.BySection && r.Kind != "instruction" || !r.BySection && len(r.Always) > 0 {
			return empty, ErrInvalid
		}
		eligible[r.Ref] = r
	}
	// Required instruction pins originate in policy, not in supplied record metadata.
	for ref := range required {
		r, ok := eligible[ref]
		if !ok || r.Kind != "instruction" {
			return empty, ErrRequired
		}
	}
	ordered := make([]Record, 0, len(eligible))
	for ref, r := range eligible {
		// Unpinned instructions never become instructions in an output.
		if r.Kind == "instruction" && !required[ref] {
			continue
		}
		ordered = append(ordered, r)
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if required[a.Ref] != required[b.Ref] {
			return required[a.Ref]
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Revision < b.Revision
	})
	out := Package{Entries: []Entry{}}
	parted, e := mandatory(&out, p, ordered)
	if e != nil {
		return empty, e
	}
	// Whatever has to go along is in by now, or this has failed. The other
	// sections of rules may take half of what is left, so that there is room for
	// what the question is about. Afterwards they get what nothing else needed.
	var later []choice
	if p.Question != "" {
		later = parted.match(&out, p)
	}
	for i, r := range ordered {
		if required[r.Ref] {
			continue
		}
		if p.Question != "" {
			// Required records come first, so only optional ones are left.
			addMatching(&out, p, ordered[i:])
			break
		}
		n := len(r.Content)
		if n > p.ContentBudget-out.ContentBytes {
			out.OmittedForBudget++
			continue
		}
		out.Entries = append(out.Entries, Entry{Ref: r.Ref, Kind: r.Kind, Content: r.Content})
		out.ContentBytes += n
	}
	parted.add(&out, later, p.ContentBudget)
	out.Entries = append(parted.entries(&out), out.Entries...)
	return out, nil
}

// shortFile is how long the best matching file may be, in bytes, to be given
// whole. That is about 250 tokens.
const shortFile = 1000

// complete gives the best matching record whole when it is short and still fits.
// A question can ask for two things and share words with only one of them, and a
// model that is not told what is missing makes it up. Only the best record is
// completed, and only after every matching part had its turn, so nothing that
// matches is left out for it.
func complete(out *Package, p Policy, content string, taken map[int][]search.Passage, best int) {
	had := 0
	for _, f := range taken[best] {
		had += len(f.Content)
	}
	if more := len(content) - had; len(content) <= shortFile && more <= p.ContentBudget-out.ContentBytes {
		taken[best] = []search.Passage{{Text: best, Content: content, Whole: true}}
		out.ContentBytes += more
	}
}

// addMatching adds the parts of eligible optional records that fit the question.
// The best parts get the space first. Then each record's parts are put in their
// own order, with the best record first.
func addMatching(out *Package, p Policy, records []Record) {
	texts := make([]search.Text, len(records))
	for i, r := range records {
		texts[i] = search.Text{Name: r.ID, Content: r.Content}
	}
	matched := map[int]bool{}
	taken := map[int][]search.Passage{}
	var order []int
	for _, f := range search.Find(p.Question, texts) {
		matched[f.Text] = true
		if len(f.Content) > p.ContentBudget-out.ContentBytes {
			out.OmittedForBudget++
			continue
		}
		if len(taken[f.Text]) == 0 {
			order = append(order, f.Text)
		}
		taken[f.Text] = append(taken[f.Text], f)
		out.ContentBytes += len(f.Content)
	}
	if len(order) > 0 {
		complete(out, p, records[order[0]].Content, taken, order[0])
	}
	for _, i := range order {
		sort.Slice(taken[i], func(a, b int) bool { return taken[i][a].Start < taken[i][b].Start })
		for _, f := range taken[i] {
			e := Entry{Ref: records[i].Ref, Kind: records[i].Kind, Content: f.Content}
			if !f.Whole {
				e.Lines = &Lines{First: f.First, Last: f.Last, Of: f.Of}
			}
			out.Entries = append(out.Entries, e)
		}
	}
	out.NoMatch = len(records) - len(matched)
}
