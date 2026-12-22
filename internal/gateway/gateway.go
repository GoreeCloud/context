// Package gateway joins signed authorization, planned source reads and final
// compilation. It reads no source until the request, catalog and every
// acquisition manifest are verified, and returns nothing unless all succeed.
// It is an offline operator component, not a network service.
package gateway

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/source"
	"github.com/GoreeCloud/context/internal/trust"
)

// ErrDenied is the only failure reported, so callers cannot probe which check
// failed or which records exist.
var ErrDenied = errors.New("context unavailable")

const timeout = 30 * time.Second

type Gateway struct {
	verifier *trust.Verifier
	backends map[string]source.Backend
	clock    func() time.Time
}

// New takes one operator-qualified, read-only backend per source ID.
func New(v *trust.Verifier, backends map[string]source.Backend, clock func() time.Time) (*Gateway, error) {
	if v == nil || clock == nil || len(backends) == 0 || len(backends) > source.MaxBatch {
		return nil, ErrDenied
	}
	g := &Gateway{verifier: v, backends: make(map[string]source.Backend, len(backends)), clock: clock}
	for id, b := range backends {
		if id == "" || b == nil {
			return nil, ErrDenied
		}
		g.backends[id] = b
	}
	return g, nil
}

type job struct {
	source  string
	adapter *source.Adapter
	refs    []compiler.Ref
}

// Compile returns the permitted package for one signed request. acquisitions
// must hold exactly one signed manifest per source the request may read.
// A failed attempt does not consume the request nonce.
func (g *Gateway) Compile(ctx context.Context, catalog, request trust.Envelope, acquisitions []trust.Envelope) (compiler.Package, error) {
	empty := compiler.Package{}
	if g == nil || ctx == nil || ctx.Err() != nil {
		return empty, ErrDenied
	}
	now := g.clock()
	plan, err := g.verifier.Plan(catalog, request, now)
	if err != nil {
		return empty, ErrDenied
	}
	jobs, err := g.prepare(plan, acquisitions, now)
	if err != nil {
		return empty, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	snapshots := make([]resolver.Snapshot, 0, len(plan.Pins))
	for _, j := range jobs {
		got, err := j.adapter.Fetch(ctx, plan.Workspace, plan.Project, j.refs)
		if err != nil {
			return empty, ErrDenied
		}
		snapshots = append(snapshots, got.Snapshots...)
	}
	// Re-verify with a fresh clock: a grant can expire while sources are read.
	out, err := g.verifier.Compile(catalog, request, snapshots, g.clock())
	if err != nil {
		return empty, ErrDenied
	}
	return out, nil
}

// prepare matches manifests to the plan before any I/O. Bindings the request
// may not read are ignored, never fetched and never reported.
func (g *Gateway) prepare(plan trust.Plan, acquisitions []trust.Envelope, now time.Time) ([]job, error) {
	if len(plan.Pins) > source.MaxBatch {
		return nil, ErrDenied
	}
	need := map[string][]resolver.Pin{}
	for _, p := range plan.Pins {
		need[p.Source] = append(need[p.Source], p)
	}
	if len(acquisitions) != len(need) {
		return nil, ErrDenied
	}
	jobs := make([]job, 0, len(need))
	seen := map[string]bool{}
	total := 0
	for _, e := range acquisitions {
		m, err := g.verifier.Acquisition(e, now)
		if err != nil || seen[m.Source] || len(need[m.Source]) == 0 || m.Workspace != plan.Workspace || m.Project != plan.Project {
			return nil, ErrDenied
		}
		seen[m.Source] = true
		bound := make(map[compiler.Ref]source.Metadata, len(m.Bindings))
		for _, b := range m.Bindings {
			bound[b.Ref] = b.Expected
		}
		refs := make([]compiler.Ref, 0, len(need[m.Source]))
		for _, p := range need[m.Source] {
			meta, ok := bound[p.Ref]
			// The catalog decides content; a manifest only locates it.
			if !ok || meta.SHA256 != p.SHA256 || meta.Size < 1 || meta.Size > source.MaxBatchBytes-total {
				return nil, ErrDenied
			}
			total += meta.Size
			refs = append(refs, p.Ref)
		}
		// New also rejects a source with no configured backend.
		a, err := source.New(m, g.backends[m.Source], g.clock)
		if err != nil {
			return nil, ErrDenied
		}
		jobs = append(jobs, job{source: m.Source, adapter: a, refs: refs})
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].source < jobs[j].source })
	return jobs, nil
}
