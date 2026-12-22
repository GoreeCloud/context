// Package compiler assembles bounded context from trusted, pre-authorized snapshots.
// It is not an authentication service or a connector.
package compiler

import (
	"errors"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	MaxRecords      = 1024
	MaxContentBytes = 65536
	MaxBudget       = 262144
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
}

type Entry struct {
	Ref
	Kind     string `json:"kind"`
	Content  string `json:"content"`
	Required bool   `json:"required"`
}

type Package struct {
	Entries          []Entry `json:"entries"`
	ContentBytes     int     `json:"content_bytes"`
	OmittedForBudget int     `json:"omitted_for_budget"`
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
	if !identifier(p.Workspace) || !identifier(p.Project) || p.ContentBudget < 1 || p.ContentBudget > MaxBudget || len(records) > MaxRecords || len(p.Required) > MaxRecords || len(p.AllowedSources) > MaxRecords {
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
	for _, r := range ordered {
		n := len(r.Content)
		if n > p.ContentBudget-out.ContentBytes {
			if required[r.Ref] {
				return empty, ErrBudget
			}
			out.OmittedForBudget++
			continue
		}
		out.Entries = append(out.Entries, Entry{Ref: r.Ref, Kind: r.Kind, Content: r.Content, Required: required[r.Ref]})
		out.ContentBytes += n
	}
	return out, nil
}
