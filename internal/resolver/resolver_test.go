package resolver

import (
	"errors"
	"github.com/GoreeCloud/context/internal/compiler"
	"reflect"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1000, 0)

func fixture() (Catalog, Request, []Snapshot) {
	a := compiler.Ref{Source: "docs", ID: "directive", Revision: "r1"}
	b := compiler.Ref{Source: "docs", ID: "evidence", Revision: "r2"}
	c := compiler.Ref{Source: "docs", ID: "private", Revision: "r1"}
	pins := []Pin{{Ref: a, Kind: "instruction", SHA256: Hash("required"), ExternalAllowed: true}, {Ref: b, Kind: "knowledge", SHA256: Hash("evidence"), ExternalAllowed: false}, {Ref: c, Kind: "memory", SHA256: Hash("private"), ExternalAllowed: false}}
	cat := Catalog{Workspace: "w", Project: "p", Sources: []Source{{ID: "docs", ValidUntil: 1100, Pins: pins}}, Required: []compiler.Ref{a}, Grants: []Grant{{Principal: "agent", Destination: "local", ValidUntil: 1200, MaxBudget: 64, Records: []compiler.Ref{a, b}}, {Principal: "agent", Destination: "remote", External: true, ValidUntil: 1200, MaxBudget: 64, Records: []compiler.Ref{a, b}}}}
	return cat, Request{Principal: "agent", Destination: "local", Workspace: "w", Project: "p", Budget: 64}, []Snapshot{{Ref: a, Content: "required"}, {Ref: b, Content: "evidence"}, {Ref: c, Content: "private"}}
}
func TestResolve(t *testing.T) {
	c, q, s := fixture()
	p, e := Compile(c, q, s, now)
	if e != nil || len(p.Entries) != 2 || p.Entries[0].Content != "required" || !p.Entries[0].Required || p.ContentBytes != 16 {
		t.Fatalf("%+v %v", p, e)
	}
	s[2].Content = "forged"
	p2, e := Compile(c, q, s, now)
	if e != nil || !reflect.DeepEqual(p, p2) {
		t.Fatal("ungranted input affected output")
	}
	q.Destination = "remote"
	p, e = Compile(c, q, s, now)
	if e != nil || len(p.Entries) != 1 || p.Entries[0].ID != "directive" {
		t.Fatalf("%+v %v", p, e)
	}
}
func TestDenied(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Catalog, *Request, *[]Snapshot)
		want   error
	}{
		{"principal", func(c *Catalog, q *Request, s *[]Snapshot) { q.Principal = "other" }, ErrDenied},
		{"destination", func(c *Catalog, q *Request, s *[]Snapshot) { q.Destination = "other" }, ErrDenied},
		{"workspace", func(c *Catalog, q *Request, s *[]Snapshot) { q.Workspace = "other" }, ErrDenied},
		{"project", func(c *Catalog, q *Request, s *[]Snapshot) { q.Project = "other" }, ErrDenied},
		{"budget cap", func(c *Catalog, q *Request, s *[]Snapshot) { q.Budget = 65 }, ErrDenied},
		{"grant expiry", func(c *Catalog, q *Request, s *[]Snapshot) { c.Grants[0].ValidUntil = 1000 }, ErrDenied},
		{"source expiry", func(c *Catalog, q *Request, s *[]Snapshot) { c.Sources[0].ValidUntil = 1000 }, ErrDenied},
		{"revoked", func(c *Catalog, q *Request, s *[]Snapshot) { c.Grants[0].Records = c.Grants[0].Records[1:] }, ErrDenied},
		{"egress", func(c *Catalog, q *Request, s *[]Snapshot) {
			q.Destination = "remote"
			c.Sources[0].Pins[0].ExternalAllowed = false
		}, ErrDenied},
		{"tampered", func(c *Catalog, q *Request, s *[]Snapshot) { (*s)[0].Content = "forged" }, ErrDenied},
		{"duplicate snapshot", func(c *Catalog, q *Request, s *[]Snapshot) { *s = append(*s, (*s)[0]) }, ErrDenied},
		{"stale revision", func(c *Catalog, q *Request, s *[]Snapshot) { (*s)[0].Revision = "old" }, compiler.ErrRequired},
		{"missing mandatory", func(c *Catalog, q *Request, s *[]Snapshot) { *s = (*s)[1:] }, compiler.ErrRequired},
		{"required overflow", func(c *Catalog, q *Request, s *[]Snapshot) { q.Budget = 3 }, compiler.ErrBudget},
		{"duplicate grant", func(c *Catalog, q *Request, s *[]Snapshot) { c.Grants = append(c.Grants, c.Grants[0]) }, ErrCatalog},
		{"duplicate source", func(c *Catalog, q *Request, s *[]Snapshot) { c.Sources = append(c.Sources, c.Sources[0]) }, ErrCatalog},
		{"duplicate revision", func(c *Catalog, q *Request, s *[]Snapshot) {
			p := c.Sources[0].Pins[0]
			p.Revision = "r2"
			c.Sources[0].Pins = append(c.Sources[0].Pins, p)
		}, ErrCatalog},
		{"bad digest", func(c *Catalog, q *Request, s *[]Snapshot) { c.Sources[0].Pins[0].SHA256 = "bad" }, ErrCatalog},
		{"noninstruction pin", func(c *Catalog, q *Request, s *[]Snapshot) { c.Required[0] = c.Sources[0].Pins[1].Ref }, ErrCatalog},
		{"unknown grant pin", func(c *Catalog, q *Request, s *[]Snapshot) { c.Grants[0].Records[0].Revision = "unknown" }, ErrCatalog},
		{"duplicate grant record", func(c *Catalog, q *Request, s *[]Snapshot) {
			c.Grants[0].Records = append(c.Grants[0].Records, c.Grants[0].Records[0])
		}, ErrCatalog},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, q, s := fixture()
			tc.change(&c, &q, &s)
			p, e := Compile(c, q, s, now)
			if !errors.Is(e, tc.want) || len(p.Entries) != 0 {
				t.Fatalf("%+v %v", p, e)
			}
		})
	}
}

func TestPermitted(t *testing.T) {
	c, q, _ := fixture()
	p, e := Permitted(c, q, now)
	if e != nil || len(p) != 2 || p[0].ID != "directive" || p[1].ID != "evidence" || p[1].SHA256 != Hash("evidence") {
		t.Fatalf("%+v %v", p, e)
	}
	q.Destination = "remote"
	if p, e = Permitted(c, q, now); e != nil || len(p) != 1 || p[0].ID != "directive" {
		t.Fatalf("local-only record planned for an external destination: %+v %v", p, e)
	}
	q.Destination = "other"
	if p, e = Permitted(c, q, now); !errors.Is(e, ErrDenied) || p != nil {
		t.Fatalf("%+v %v", p, e)
	}
}

func TestPlatformBinding(t *testing.T) {
	for _, tc := range []struct {
		catalog, request string
		want             error
	}{
		{"", "", nil}, {"linux", "linux", nil}, {"linux", "", ErrDenied}, {"linux", "android", ErrDenied}, {"", "linux", ErrDenied}, {"bad platform", "bad platform", ErrCatalog},
	} {
		c, q, s := fixture()
		c.Platform, q.Platform = tc.catalog, tc.request
		p, e := Compile(c, q, s, now)
		if !errors.Is(e, tc.want) || (tc.want != nil && len(p.Entries) != 0) {
			t.Fatalf("%q/%q: %+v %v", tc.catalog, tc.request, p, e)
		}
	}
}

func TestPinMustBelongToItsSource(t *testing.T) {
	c, q, s := fixture()
	c.Sources = append(c.Sources, Source{ID: "mail", ValidUntil: 1200, Pins: []Pin{{Ref: compiler.Ref{Source: "docs", ID: "extra", Revision: "r1"}, Kind: "knowledge", SHA256: Hash("extra")}}})
	if p, e := Compile(c, q, s, now); !errors.Is(e, ErrCatalog) || len(p.Entries) != 0 {
		t.Fatalf("%+v %v", p, e)
	}
}

func TestPartsOfALongInstruction(t *testing.T) {
	c, q, s := fixture()
	text := "# A\none\n# B\ntwo\n"
	s[0].Content = text
	pin := &c.Sources[0].Pins[0]
	pin.SHA256, pin.BySection, pin.Always = Hash(text), true, []string{"B"}
	p, e := Compile(c, q, s, now)
	if e != nil || len(p.Entries) != 2 || p.Entries[0].Content != "# B\ntwo\n" || p.MoreRules != 1 {
		t.Fatalf("%+v %v", p, e)
	}
	many := make([]string, MaxAlways+1)
	for i := range many {
		many[i] = "B"
	}
	pin.Always = many[1:]
	if _, e = Compile(c, q, s, now); e != nil {
		t.Fatal(e)
	}
	for name, edit := range map[string]func(){
		"names without by_section": func() { pin.BySection, pin.Always = false, []string{"B"} },
		"empty name":               func() { pin.Always = []string{""} },
		"long name":                func() { pin.Always = []string{strings.Repeat("B", 301)} },
		"not text":                 func() { pin.Always = []string{"\xff"} },
		"too many":                 func() { pin.Always = many },
		"not an instruction":       func() { c.Sources[0].Pins[1].BySection = true },
	} {
		pin.BySection, pin.Always, c.Sources[0].Pins[1].BySection = true, []string{"B"}, false
		edit()
		if _, e := Compile(c, q, s, now); !errors.Is(e, ErrCatalog) {
			t.Errorf("%s: %v", name, e)
		}
	}
}
