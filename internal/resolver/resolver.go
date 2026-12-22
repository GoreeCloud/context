// Package resolver is an offline policy and snapshot validation foundation.
// Catalogs and principal assertions must originate from a trusted operator.
// It does not authenticate callers, obtain live ACLs, or persist grants.
package resolver

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
type Catalog struct {
	Workspace string         `json:"workspace"`
	Project   string         `json:"project"`
	Sources   []Source       `json:"sources"`
	Required  []compiler.Ref `json:"required"`
	Grants    []Grant        `json:"grants"`
}
type Request struct {
	Principal   string `json:"principal"`
	Destination string `json:"destination"`
	Workspace   string `json:"workspace"`
	Project     string `json:"project"`
	Budget      int    `json:"budget"`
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

func compile(c Catalog, q Request, snapshots []Snapshot, now time.Time, complete bool) (compiler.Package, error) {
	empty := compiler.Package{}
	if !id(c.Workspace) || !id(c.Project) || len(c.Sources) > compiler.MaxRecords || len(c.Grants) > compiler.MaxRecords || len(c.Required) > compiler.MaxRecords || len(snapshots) > compiler.MaxRecords || now.IsZero() {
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
			if !validRef(p.Ref) || p.Source != s.ID || identities[k] || !kind(p.Kind) || !digest(p.SHA256) || len(pins) >= compiler.MaxRecords {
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
	if !ok || q.Workspace != c.Workspace || q.Project != c.Project || q.Budget < 1 || q.Budget > g.MaxBudget || now.Unix() >= g.ValidUntil {
		return empty, ErrDenied
	}
	allowed := map[compiler.Ref]bool{}
	sources := map[string]bool{}
	for _, r := range g.Records {
		if g.External && !pins[r].ExternalAllowed {
			continue
		}
		if now.Unix() >= expires[r.Source] {
			return empty, ErrDenied
		}
		allowed[r] = true
		sources[r.Source] = true
	}
	for r := range required {
		if !allowed[r] {
			return empty, ErrDenied
		}
	}
	records := []compiler.Record{}
	seen := map[compiler.Ref]bool{}
	for _, s := range snapshots {
		if !allowed[s.Ref] {
			continue
		}
		p := pins[s.Ref]
		if seen[s.Ref] || len(s.Content) > compiler.MaxContentBytes || !utf8.ValidString(s.Content) || Hash(s.Content) != p.SHA256 {
			return empty, ErrDenied
		}
		seen[s.Ref] = true
		records = append(records, compiler.Record{Ref: s.Ref, Workspace: c.Workspace, Project: c.Project, Kind: p.Kind, Content: s.Content, ExternalAllowed: p.ExternalAllowed})
	}
	if complete && len(seen) != len(allowed) {
		return empty, ErrDenied
	}
	policy := compiler.Policy{Workspace: c.Workspace, Project: c.Project, Required: c.Required, External: g.External, ContentBudget: q.Budget}
	for s := range sources {
		policy.AllowedSources = append(policy.AllowedSources, s)
	}
	return compiler.Compile(policy, records)
}
