// Package authority resolves operator-classified normative clauses. It does
// not interpret natural language or confer authority on source content.
package authority

import (
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
)

var ErrConflict = errors.New("instruction authority unresolved")

type Tier uint8

const (
	Instructions Tier = iota + 1
	Policies
	Standards
	Rules
	Requirements
	Preferences
)

type Scope struct {
	Workspace string `json:"workspace"`
	Project   string `json:"project,omitempty"`
	Platform  string `json:"platform,omitempty"`
}
type Clause struct {
	Ref         compiler.Ref   `json:"ref"`
	Scope       Scope          `json:"scope"`
	Tier        Tier           `json:"tier"`
	Topic       string         `json:"topic"`
	Value       string         `json:"value"` // Trusted classification of mutually exclusive values for a topic.
	SHA256      string         `json:"sha256"`
	EffectiveAt int64          `json:"effective_at"`
	Founder     bool           `json:"founder,omitempty"` // Trusted issuer attestation, never inferred from document text.
	Supersedes  []compiler.Ref `json:"supersedes,omitempty"`
}
type Manifest struct {
	Workspace      string   `json:"workspace"`
	ExpiresAt      int64    `json:"expires_at"`
	RequiredTopics []string `json:"required_topics"`
	Clauses        []Clause `json:"clauses"`
}
type Decision struct {
	Ref    compiler.Ref
	Reason string
}
type Resolution struct {
	Required []compiler.Ref
	Excluded []Decision
}

func id(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}
func refOK(r compiler.Ref) bool { return id(r.Source) && id(r.ID) && id(r.Revision) }
func digestOK(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}
func scopeOK(s Scope) bool {
	return id(s.Workspace) && (s.Project == "" || id(s.Project)) && (s.Platform == "" || id(s.Platform))
}
func applies(s, q Scope) bool {
	return s.Workspace == q.Workspace && (s.Project == "" || s.Project == q.Project) && (s.Platform == "" || s.Platform == q.Platform)
}
func narrower(a, b Scope) bool {
	return a.Workspace == b.Workspace && (b.Project == "" || a.Project == b.Project) && (b.Platform == "" || a.Platform == b.Platform)
}
func less(a, b compiler.Ref) bool {
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	return a.Revision < b.Revision
}

// Resolve is deterministic. Equal-tier contradictory values require explicit
// newer scoped founder supersession; specificity or date alone is insufficient.
// Compatible clauses are retained verbatim by downstream compilation.
func Resolve(m Manifest, q Scope, now time.Time) (Resolution, error) {
	empty := Resolution{}
	n := now.Unix()
	if now.IsZero() || !scopeOK(q) || q.Project == "" || q.Platform == "" || q.Workspace != m.Workspace || m.ExpiresAt <= n || len(m.Clauses) > compiler.MaxRecords || len(m.RequiredTopics) > compiler.MaxRecords {
		return empty, ErrConflict
	}
	all := map[compiler.Ref]Clause{}
	identities := map[[2]string]bool{}
	for _, c := range m.Clauses {
		k := [2]string{c.Ref.Source, c.Ref.ID}
		if !refOK(c.Ref) || identities[k] || !scopeOK(c.Scope) || c.Scope.Workspace != m.Workspace || c.Tier < Instructions || c.Tier > Preferences || !id(c.Topic) || !id(c.Value) || !digestOK(c.SHA256) || c.EffectiveAt <= 0 || len(c.Supersedes) > compiler.MaxRecords {
			return empty, ErrConflict
		}
		identities[k] = true
		all[c.Ref] = c
	}
	// Every explicit override must have verified founder authority, exact target,
	// same classified matter, newer effective time and no broader scope.
	for _, c := range m.Clauses {
		seen := map[compiler.Ref]bool{}
		for _, r := range c.Supersedes {
			old, ok := all[r]
			if !ok || seen[r] || !c.Founder || c.Tier != Instructions || c.Topic != old.Topic || c.EffectiveAt <= old.EffectiveAt || !narrower(c.Scope, old.Scope) {
				return empty, ErrConflict
			}
			seen[r] = true
		}
	}
	active := []Clause{}
	for _, c := range m.Clauses {
		if c.EffectiveAt <= n && applies(c.Scope, q) {
			active = append(active, c)
		}
	}
	// Newest first: a superseded clause cannot itself suppress another clause.
	// Ambiguous chains are conservative: the issuer must explicitly list all
	// older conflicting targets or the remaining conflict is rejected.
	sort.Slice(active, func(i, j int) bool {
		if active[i].EffectiveAt != active[j].EffectiveAt {
			return active[i].EffectiveAt > active[j].EffectiveAt
		}
		return less(active[i].Ref, active[j].Ref)
	})
	suppressed := map[compiler.Ref]bool{}
	for _, c := range active {
		if !suppressed[c.Ref] {
			for _, r := range c.Supersedes {
				suppressed[r] = true
			}
		}
	}
	groups := map[string][]Clause{}
	out := Resolution{Required: []compiler.Ref{}, Excluded: []Decision{}}
	for _, c := range active {
		if suppressed[c.Ref] {
			out.Excluded = append(out.Excluded, Decision{c.Ref, "explicit-supersession"})
			continue
		}
		groups[c.Topic] = append(groups[c.Topic], c)
	}
	seenTopics := map[string]bool{}
	for _, topic := range m.RequiredTopics {
		if !id(topic) || seenTopics[topic] || len(groups[topic]) == 0 {
			return empty, ErrConflict
		}
		seenTopics[topic] = true
	}
	for _, cs := range groups {
		top := Preferences
		for _, c := range cs {
			if c.Tier < top {
				top = c.Tier
			}
		}
		value := ""
		for _, c := range cs {
			if c.Tier == top {
				if value != "" && value != c.Value {
					return empty, ErrConflict
				}
				value = c.Value
			}
		}
		for _, c := range cs {
			if c.Value == value {
				out.Required = append(out.Required, c.Ref)
			} else {
				out.Excluded = append(out.Excluded, Decision{c.Ref, "higher-authority"})
			}
		}
	}
	sort.Slice(out.Required, func(i, j int) bool { return less(out.Required[i], out.Required[j]) })
	sort.Slice(out.Excluded, func(i, j int) bool { return less(out.Excluded[i].Ref, out.Excluded[j].Ref) })
	return out, nil
}

// BindCatalog creates an issuer-side catalog with exact resolved instruction
// pins. It cannot remove an already mandatory pin or silently change content.
// Sign the resulting catalog through the separately trusted issuer afterward.
func BindCatalog(m Manifest, q Scope, c resolver.Catalog, now time.Time) (resolver.Catalog, error) {
	var empty resolver.Catalog
	// Clauses were selected for one platform; bind it so the signed catalog
	// cannot serve an agent on another platform.
	if c.Workspace != q.Workspace || c.Project != q.Project || (c.Platform != "" && c.Platform != q.Platform) {
		return empty, ErrConflict
	}
	r, e := Resolve(m, q, now)
	if e != nil {
		return empty, e
	}
	clauses := map[compiler.Ref]Clause{}
	for _, cl := range m.Clauses {
		clauses[cl.Ref] = cl
	}
	pins := map[compiler.Ref]resolver.Pin{}
	for _, s := range c.Sources {
		for _, p := range s.Pins {
			if _, ok := pins[p.Ref]; ok {
				return empty, ErrConflict
			}
			pins[p.Ref] = p
		}
	}
	required := map[compiler.Ref]bool{}
	for _, ref := range r.Required {
		p, ok := pins[ref]
		if !ok || p.Kind != "instruction" || p.SHA256 != clauses[ref].SHA256 {
			return empty, ErrConflict
		}
		required[ref] = true
	}
	for _, ref := range c.Required {
		if !required[ref] {
			return empty, ErrConflict
		}
	}
	c.Required = append([]compiler.Ref(nil), r.Required...)
	c.Platform = q.Platform
	return c, nil
}

// NextChange returns the earliest future time at which a clause applicable to q
// takes effect, or zero when none is pending.
func NextChange(m Manifest, q Scope, now time.Time) int64 {
	next := int64(0)
	for _, c := range m.Clauses {
		if applies(c.Scope, q) && c.EffectiveAt > now.Unix() && (next == 0 || c.EffectiveAt < next) {
			next = c.EffectiveAt
		}
	}
	return next
}
