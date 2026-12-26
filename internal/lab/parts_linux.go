//go:build linux

package lab

import (
	"errors"
	"fmt"
	"slices"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/sections"
	"github.com/GoreeCloud/context/internal/source"
	"github.com/GoreeCloud/context/internal/strictjson"
	"github.com/GoreeCloud/context/internal/trust"
)

// Parts says how a file is given out.
type Parts struct {
	Sections int // Zero for a file that is not read by section.
	Always   int // Of these, how many go along with every answer.
	Bytes    int // How much that is.
}

// parts checks the policy's words about sections against the text. Nothing is
// approved while a named section is missing, because a rule could be missing.
func (f File) parts(text string) (Parts, error) {
	if !f.BySection && len(f.Always) == 0 {
		return Parts{Bytes: len(text)}, nil
	}
	if f.Kind != "instruction" || !f.BySection {
		return Parts{}, fmt.Errorf("file %q: \"always\" and \"by_section\" belong together, and only to an instruction", f.ID)
	}
	size, always, all, e := compiler.Mandatory(compiler.Record{Content: text, BySection: true, Always: f.Always})
	switch {
	case errors.Is(e, sections.ErrMissing), errors.Is(e, sections.ErrTwice):
		for _, name := range f.Always {
			if _, e := sections.Under(sections.Split(text), name); e != nil {
				return Parts{}, fmt.Errorf("file %q: %w. It is listed under \"always\", so nothing can be approved without it", f.ID, e)
			}
		}
	case e == nil:
		return Parts{Sections: all, Always: always, Bytes: size}, nil
	}
	return Parts{}, fmt.Errorf("file %q cannot be read by section", f.ID)
}

// fits makes sure that every destination can get what has to go along. Without
// this, everything would be approved and then every question refused.
func fits(catalog []byte, p Policy, always, size map[string]int) error {
	var c trust.CatalogPayload
	if strictjson.Decode(catalog, &c) != nil {
		return errors.New("the policy cannot be checked")
	}
	for _, g := range p.Grants {
		need, all := 0, 0
		for _, r := range c.Catalog.Required {
			if slices.Contains(g.Files, r.ID) {
				need += always[r.ID]
			}
		}
		for _, id := range g.Files {
			all += size[id]
		}
		if need > g.MaxBudget {
			return fmt.Errorf("destination %q may receive at most %d bytes, but the rules that always go along have %d. Raise \"max_budget\", or give a long document of rules \"by_section\"", g.Destination, g.MaxBudget, need)
		}
		if all > source.MaxBatchBytes || len(g.Files) > source.MaxBatch {
			return fmt.Errorf("destination %q has too much to search for one question: at most %d files and %d MB together", g.Destination, source.MaxBatch, source.MaxBatchBytes>>20)
		}
	}
	return nil
}
