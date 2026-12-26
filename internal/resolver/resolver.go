// Package resolver is an offline policy and snapshot validation foundation.
// Catalogs and principal assertions must originate from a trusted operator.
// It does not authenticate callers, obtain live ACLs, or persist grants.
package resolver

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GoreeCloud/context/internal/compiler"
)

var ErrDenied = errors.New("context policy or snapshot unavailable")
var ErrCatalog = errors.New("invalid trusted catalog")

type Pin struct {
	compiler.Ref
	Kind            string `json:"kind"`
	SHA256          string `json:"sha256"`
	ExternalAllowed bool   `json:"external_allowed"`
	// Of a long instruction; see compiler.Record.
	BySection bool     `json:"by_section,omitempty"`
	Always    []string `json:"always,omitempty"`
}
type Source struct {
	ID         string `json:"id"`
	ValidUntil int64  `json:"valid_until"`
	Pins       []Pin  `json:"pins"`
}
type Grant struct {
	Principal   string         `json:"principal"`
	Destination string         `json:"destination"`
	External    bool           `json:"external"`
	ValidUntil  int64          `json:"valid_until"`
	MaxBudget   int            `json:"max_budget"`
	Records     []compiler.Ref `json:"records"`
}

// Platform is empty for a platform-neutral catalog. Otherwise instruction
// authority was resolved for that platform and only it may be served.
type Catalog struct {
	Workspace string         `json:"workspace"`
	Project   string         `json:"project"`
	Platform  string         `json:"platform,omitempty"`
	Sources   []Source       `json:"sources"`
	Required  []compiler.Ref `json:"required"`
	Grants    []Grant        `json:"grants"`
}
type Request struct {
	Principal   string `json:"principal"`
	Destination string `json:"destination"`
	Workspace   string `json:"workspace"`
	Project     string `json:"project"`
	Platform    string `json:"platform,omitempty"`
	Budget      int    `json:"budget"`
	// Question narrows optional records to the parts that match it.
	Question string `json:"question,omitempty"`
}
type Snapshot struct {
	compiler.Ref
	Content string `json:"content"`
}

func id(s string) bool {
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
func validRef(r compiler.Ref) bool { return id(r.Source) && id(r.ID) && id(r.Revision) }
func digest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size && s == strings.ToLower(s)
}
func kind(s string) bool {
	switch s {
	case "instruction", "knowledge", "memory", "checkpoint", "decision":
		return true
	}
	return false
}

// MaxAlways is how many sections of one instruction can be named.
const MaxAlways = 64

func parts(p Pin) bool {
	if !p.BySection {
		return len(p.Always) == 0
	}
	for _, s := range p.Always {
		if s == "" || len(s) > 300 || !utf8.ValidString(s) {
			return false
		}
	}
	return p.Kind == "instruction" && len(p.Always) <= MaxAlways
}
func Hash(content string) string {
	v := sha256.Sum256([]byte(content))
	return hex.EncodeToString(v[:])
}

// Compile resolves an exact grant and validates content against operator-pinned
// records. Revocation is represented by a new catalog; no caching is performed.
// The trusted caller supplies the clock and a fresh catalog for each request.
func Compile(c Catalog, q Request, snapshots []Snapshot, now time.Time) (compiler.Package, error) {
	return compile(c, q, snapshots, now, false)
}

// CompileComplete requires all permitted snapshots, including optional records.
func CompileComplete(c Catalog, q Request, snapshots []Snapshot, now time.Time) (compiler.Package, error) {
	return compile(c, q, snapshots, now, true)
}

// decision is the outcome of validating a catalog and matching one request.
type decision struct {
	pins    map[compiler.Ref]Pin
	allowed map[compiler.Ref]bool
	grant   Grant
}

// Permitted returns the exact pins a request may receive, in stable order. It
// lets an operator plan source reads without reading ungranted records. It is
// not a disclosure decision: Compile repeats every check on the content.
func Permitted(c Catalog, q Request, now time.Time) ([]Pin, error) {
	d, e := authorize(c, q, now)
	if e != nil {
		return nil, e
	}
	out := make([]Pin, 0, len(d.allowed))
	for r := range d.allowed {
		out = append(out, d.pins[r])
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Ref, out[j].Ref
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.ID < b.ID // Unique per source within a valid catalog.
	})
	return out, nil
}

func authorize(c Catalog, q Request, now time.Time) (decision, error) {
	empty := decision{}
	if !id(c.Workspace) || !id(c.Project) || (c.Platform != "" && !id(c.Platform)) || len(c.Sources) > compiler.MaxRecords || len(c.Grants) > compiler.MaxRecords || len(c.Required) > compiler.MaxRecords || now.IsZero() {
		return empty, ErrCatalog
	}
	pins := map[compiler.Ref]Pin{}
	expires := map[string]int64{}
	identities := map[[2]string]bool{}
	for _, s := range c.Sources {
		if !id(s.ID) || s.ValidUntil <= 0 || expires[s.ID] != 0 || len(s.Pins) > compiler.MaxRecords {
			return empty, ErrCatalog
		}
		expires[s.ID] = s.ValidUntil
		for _, p := range s.Pins {
			k := [2]string{p.Source, p.ID}
			if !validRef(p.Ref) || p.Source != s.ID || identities[k] || !kind(p.Kind) || !parts(p) || !digest(p.SHA256) || len(pins) >= compiler.MaxRecords {
				return empty, ErrCatalog
			}
			identities[k] = true
			pins[p.Ref] = p
		}
	}
	required := map[compiler.Ref]bool{}
	for _, r := range c.Required {
		p, ok := pins[r]
		if !ok || p.Kind != "instruction" || required[r] {
			return empty, ErrCatalog
		}
		required[r] = true
	}
	grants := map[[2]string]Grant{}
	total := 0
	for _, g := range c.Grants {
		k := [2]string{g.Principal, g.Destination}
		if !id(g.Principal) || !id(g.Destination) || g.ValidUntil <= 0 || g.MaxBudget < 1 || g.MaxBudget > compiler.MaxBudget || len(g.Records) > compiler.MaxRecords {
			return empty, ErrCatalog
		}
		if _, ok := grants[k]; ok {
			return empty, ErrCatalog
		}
		seen := map[compiler.Ref]bool{}
		for _, r := range g.Records {
			if _, ok := pins[r]; !ok || seen[r] || total >= compiler.MaxRecords*16 {
				return empty, ErrCatalog
			}
			seen[r] = true
			total++
		}
		grants[k] = g
	}
	g, ok := grants[[2]string{q.Principal, q.Destination}]
	if !ok || q.Workspace != c.Workspace || q.Project != c.Project || q.Platform != c.Platform || q.Budget < 1 || q.Budget > g.MaxBudget || !compiler.ValidQuestion(q.Question) || now.Unix() >= g.ValidUntil {
		return empty, ErrDenied
	}
	allowed := map[compiler.Ref]bool{}
	for _, r := range g.Records {
		if g.External && !pins[r].ExternalAllowed {
			continue
		}
		if now.Unix() >= expires[r.Source] {
			return empty, ErrDenied
		}
		allowed[r] = true
	}
	for r := range required {
		if !allowed[r] {
			return empty, ErrDenied
		}
	}
	return decision{pins: pins, allowed: allowed, grant: g}, nil
}

func compile(c Catalog, q Request, snapshots []Snapshot, now time.Time, complete bool) (compiler.Package, error) {
	empty := compiler.Package{}
	if len(snapshots) > compiler.MaxRecords {
		return empty, ErrCatalog
	}
	d, e := authorize(c, q, now)
	if e != nil {
		return empty, e
	}
	records := []compiler.Record{}
	seen := map[compiler.Ref]bool{}
	for _, s := range snapshots {
		if !d.allowed[s.Ref] {
			continue
		}
		p := d.pins[s.Ref]
		if seen[s.Ref] || len(s.Content) > compiler.MaxContentBytes || !utf8.ValidString(s.Content) || Hash(s.Content) != p.SHA256 {
			return empty, ErrDenied
		}
		seen[s.Ref] = true
		records = append(records, compiler.Record{Ref: s.Ref, Workspace: c.Workspace, Project: c.Project, Kind: p.Kind, Content: s.Content, ExternalAllowed: p.ExternalAllowed, BySection: p.BySection, Always: p.Always})
	}
	if complete && len(seen) != len(d.allowed) {
		return empty, ErrDenied
	}
	policy := compiler.Policy{Workspace: c.Workspace, Project: c.Project, Required: c.Required, External: d.grant.External, ContentBudget: q.Budget, Question: q.Question}
	sources := map[string]bool{}
	for r := range d.allowed {
		sources[r.Source] = true
	}
	for s := range sources {
		policy.AllowedSources = append(policy.AllowedSources, s)
	}
	return compiler.Compile(policy, records)
}
