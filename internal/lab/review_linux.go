//go:build linux

package lab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/localsource"
	"github.com/GoreeCloud/context/internal/statefile"
	"github.com/GoreeCloud/context/internal/strictjson"
	"github.com/GoreeCloud/context/internal/suspect"
	"github.com/GoreeCloud/context/internal/trust"
)

const (
	approvedName = "approved.json"
	maxApproved  = 4 * 1024 * 1024
	// Beyond this many lines in all files, what changed inside a file is not
	// remembered, so the record stays small.
	maxRemembered = 50000
	shownLines    = 20
	// approvalLife is how long an approval can be renewed without a new look.
	approvalLife = 30 * 24 * 3600
	clockSlack   = 300
)

// approval is what a person agreed to: the policy and the exact content of
// every file.
type approval struct {
	policy string
	files  map[string]string
	record *approved // Written when the approval is used. Nil when renewing.
}

// approved is kept so that the next review can show what changed. It holds the
// policy and a digest of each line, not the text.
type approved struct {
	Version int                     `json:"version"`
	At      int64                   `json:"approved_at"`
	Policy  Policy                  `json:"policy"`
	Files   map[string]approvedFile `json:"files"`
}
type approvedFile struct {
	SHA256 string   `json:"sha256"`
	Lines  []string `json:"lines"` // Null when there were too many.
}

// Line is one line of a file.
type Line struct {
	Number int
	Text   string
}

// FileReview is what a person should know about one file before approving it.
type FileReview struct {
	File
	State    string // "new", "changed" or "same".
	Lines    int
	Added    []Line
	Removed  int
	Moved    bool     // Lines that stayed are in a different order.
	Unknown  bool     // Changed, but the earlier lines were not remembered.
	Settings []string // Policy settings that differ from the last approval.
	Warnings []suspect.Hit
	Parts    Parts
}

// Review is a look at everything an approval would cover. Nothing is approved
// until it is passed to Issue.
type Review struct {
	// Code stands for this exact policy and these exact files.
	Code     string
	First    bool
	Files    []FileReview
	Gone     []string
	Grants   []Grant
	Topics   []string
	Regrant  bool // Who may receive what, or a required topic, changed.
	Warnings int

	approval *approval
}

// Changed reports whether anything differs from the last approval.
func (r Review) Changed() bool {
	return r.First || r.Regrant || len(r.Gone) > 0 || slices.ContainsFunc(r.Files, func(f FileReview) bool { return f.State != "same" || len(f.Settings) > 0 })
}

// Difference says in short what differs from the last approval.
type Difference struct {
	First   bool     `json:"first"`
	Files   int      `json:"files"`
	New     []string `json:"new,omitempty"`
	Changed []string `json:"changed,omitempty"` // The text, or how the policy treats it.
	Gone    []string `json:"gone,omitempty"`
	Rules   bool     `json:"rules_changed"` // Who may receive what, or a required topic.
}

func (r Review) Difference() Difference {
	d := Difference{First: r.First, Files: len(r.Files), Gone: r.Gone, Rules: r.Regrant}
	for _, f := range r.Files {
		switch {
		case f.State == "new":
			d.New = append(d.New, f.ID)
		case f.State != "same" || len(f.Settings) > 0:
			d.Changed = append(d.Changed, f.ID)
		}
	}
	return d
}

// Review reads the policy's files and compares them with the last approval. It
// needs no key and changes nothing.
func (h *Home) Review(ctx context.Context, p Policy) (Review, error) { return h.look(ctx, p, true) }

// Compare says in short what differs from the last approval. It does not look
// for suspicious text, which takes a while for long files.
func (h *Home) Compare(ctx context.Context, p Policy) (Difference, error) {
	r, e := h.look(ctx, p, false)
	return r.Difference(), e
}

func (h *Home) look(ctx context.Context, p Policy, warn bool) (Review, error) {
	var none Review
	var texts []string
	if h.cfg.Source == "" {
		return none, errors.New("this folder is not for approving files")
	}
	rules, e := json.Marshal(p)
	if e != nil {
		return none, errors.New("the policy cannot be encoded")
	}
	src, e := localsource.New(h.cfg.Source)
	if e != nil {
		return none, errors.New("the source folder cannot be opened")
	}
	defer src.Close()
	last, known := h.lastApproval()
	r := Review{First: !known, Grants: p.Grants, Topics: p.RequiredTopics, approval: &approval{policy: trust.Digest(rules), files: map[string]string{}}}
	next := approved{Version: 1, Policy: p, Files: map[string]approvedFile{}}
	total := 0
	for _, f := range p.Files {
		m, text, e := src.Snapshot(ctx, f.Path, compiler.MaxContentBytes)
		if e != nil {
			return none, fmt.Errorf("file %q cannot be read", f.ID)
		}
		part, e := f.parts(string(text))
		if e != nil {
			return none, e
		}
		if _, dup := next.Files[f.ID]; dup {
			return none, fmt.Errorf("file %q is listed twice", f.ID)
		}
		lines := splitLines(string(text))
		sums := make([]string, len(lines))
		for i, l := range lines {
			s := sha256.Sum256([]byte(l))
			sums[i] = hex.EncodeToString(s[:16])
		}
		x := FileReview{File: f, Lines: len(lines), Parts: part}
		texts = append(texts, string(text))
		was, had := last.Files[f.ID]
		switch {
		case !had:
			x.State = "new"
		case was.SHA256 == m.SHA256:
			x.State = "same"
		default:
			x.State = "changed"
			x.Unknown = was.Lines == nil
		}
		if x.State != "same" {
			left := map[string]int{}
			for _, s := range was.Lines {
				left[s]++
			}
			x.Removed = len(was.Lines)
			var stayed []string
			kept := map[string]int{}
			for i, s := range sums {
				if left[s] > 0 {
					left[s]--
					x.Removed--
					kept[s]++
					stayed = append(stayed, s)
				} else {
					x.Added = append(x.Added, Line{i + 1, lines[i]})
				}
			}
			for _, s := range was.Lines {
				if kept[s] == 0 {
					continue // Removed.
				}
				kept[s]--
				if stayed[0] != s {
					x.Moved = true
					break
				}
				stayed = stayed[1:]
			}
		}
		if had {
			if i := slices.IndexFunc(last.Policy.Files, func(o File) bool { return o.ID == f.ID }); i >= 0 {
				x.Settings = settings(last.Policy.Files[i], f)
			}
		}
		r.approval.files[f.ID] = m.SHA256
		if total += len(sums); total > maxRemembered {
			sums = nil
		}
		next.Files[f.ID] = approvedFile{SHA256: m.SHA256, Lines: sums}
		r.Files = append(r.Files, x)
	}
	if warn {
		r.warn(texts)
	}
	for _, f := range last.Policy.Files {
		if _, ok := next.Files[f.ID]; !ok {
			r.Gone = append(r.Gone, f.ID)
		}
	}
	same := func(a, b any) bool {
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		return string(x) == string(y)
	}
	r.Regrant = known && (!same(last.Policy.Grants, p.Grants) || !same(last.Policy.RequiredTopics, p.RequiredTopics))
	if raw, e := json.Marshal(next); e != nil || len(raw)+32 > maxApproved {
		return none, errors.New("the policy lists too much to review")
	}
	r.approval.record = &next
	// Maps are encoded in key order, so equal content gives an equal code.
	code, e := json.Marshal(struct {
		Policy string            `json:"policy"`
		Files  map[string]string `json:"files"`
	}{r.approval.policy, r.approval.files})
	if e != nil {
		return none, errors.New("the policy cannot be encoded")
	}
	r.Code = trust.Digest(code)
	return r, nil
}

// warn looks for suspicious text in several files at the same time.
func (r *Review) warn(texts []string) {
	var wg sync.WaitGroup
	turns := make(chan struct{}, runtime.GOMAXPROCS(0))
	for i := range r.Files {
		wg.Add(1)
		turns <- struct{}{}
		go func() {
			defer func() { <-turns; wg.Done() }()
			r.Files[i].Warnings = suspect.Find(texts[i], r.Files[i].Kind == "instruction")
		}()
	}
	wg.Wait()
	for _, f := range r.Files {
		r.Warnings += len(f.Warnings)
	}
}

func (h *Home) lastApproval() (approved, bool) {
	var a approved
	raw, e := statefile.Read(h.dir, approvedName, maxApproved)
	if e != nil || strictjson.Decode(raw, &a) != nil || a.Version != 1 {
		return approved{}, false
	}
	return a, true
}

// RenewLast extends the approval that a person last gave, for example after a
// restart. Like Renew it refuses if anything changed since. It also refuses
// when the last look is too long ago.
func (h *Home) RenewLast(ctx context.Context, keys string, p Policy, now time.Time) (Issued, error) {
	last, known := h.lastApproval()
	if !known {
		return Issued{}, errors.New("there is no approval to renew; run issue")
	}
	if age := now.Unix() - last.At; age > approvalLife || age < -clockSlack {
		return Issued{}, errors.New("the last approval is too old to renew; look again, then run issue")
	}
	rules, e := json.Marshal(last.Policy)
	if e != nil {
		return Issued{}, errors.New("the policy cannot be encoded")
	}
	was := approval{policy: trust.Digest(rules), files: map[string]string{}}
	for id, f := range last.Files {
		was.files[id] = f.SHA256
	}
	return h.issue(ctx, keys, p, now, was)
}

func splitLines(s string) []string {
	if s = strings.TrimSuffix(s, "\n"); s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func settings(was, is File) []string {
	var out []string
	diff := func(name, a, b string) {
		if a != b {
			out = append(out, fmt.Sprintf("%s was %q and is now %q", name, a, b))
		}
	}
	diff("path", was.Path, is.Path)
	diff("kind", was.Kind, is.Kind)
	diff("tier", was.Tier, is.Tier)
	diff("topic", was.Topic, is.Topic)
	diff("value", was.Value, is.Value)
	if was.BySection != is.BySection {
		out = append(out, fmt.Sprintf("by_section was %t and is now %t", was.BySection, is.BySection))
	}
	for _, s := range was.Always {
		if !slices.Contains(is.Always, s) {
			out = append(out, fmt.Sprintf("the section %q does not always go along any more", s))
		}
	}
	for _, s := range is.Always {
		if !slices.Contains(was.Always, s) {
			out = append(out, fmt.Sprintf("the section %q now always goes along", s))
		}
	}
	if was.External != is.External {
		out = append(out, fmt.Sprintf("external_allowed was %t and is now %t", was.External, is.External))
	}
	return out
}

// Print writes the review for a person. Everything that comes from a file or
// the policy is spelled out, so it cannot hide text or control the terminal.
// Color only repeats what the words say.
func (r Review) Print(w io.Writer, color bool) error {
	var b strings.Builder
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	say := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	show := func(s string) string {
		const most = 200
		n := 0
		for i := range s {
			if n++; n > most {
				return suspect.Plain(s[:i]) + fmt.Sprintf(" … (%d more bytes on this line)", len(s)-i)
			}
		}
		return suspect.Plain(s)
	}
	if r.First {
		say("There is no earlier approval to compare with, so every file counts as new.")
	} else if !r.Changed() {
		say("Nothing changed since the last approval.")
	}
	for _, f := range r.Files {
		state := map[string]string{"same": paint("32", "same"), "new": paint("36", "NEW"), "changed": paint("33", "CHANGED")}[f.State]
		say("\n%s (%s): %s", show(f.ID), show(f.Path), state)
		what := "Information. The AI is told not to take orders from it."
		if f.Kind == "instruction" {
			what = fmt.Sprintf("INSTRUCTION. The AI is told to follow it. Rank: %s. Topic: %s. Value: %s.", show(f.Tier), show(f.Topic), show(f.Value))
		}
		if f.External {
			what += " May go to outside services."
		}
		say("  %s", what)
		if f.Parts.Sections > 0 {
			say("  Read by section. It has %d. Every answer contains %d of them, %d bytes:", f.Parts.Sections, f.Parts.Always, f.Parts.Bytes)
			say("    the beginning")
			for _, s := range f.Always {
				say("    all under \"%s\"", show(s))
			}
			if len(f.Always) == 0 {
				say("  %s The AI gets a rule from this file only when the question matches it.", paint("1;33", "NO SECTION IS NAMED."))
			} else {
				say("  The others are given only when the question matches them.")
			}
		}
		for _, s := range f.Settings {
			say("  %s %s", paint("33", "SETTING CHANGED:"), show(s))
		}
		if f.Unknown {
			say("  The earlier lines were not remembered, so all lines are shown as new.")
		}
		if f.State != "same" {
			say("  %d of %d lines are new, %d removed.", len(f.Added), f.Lines, f.Removed)
			if f.Moved {
				say("  %s lines are in a different order. Open the file to read it.", paint("33", "MOVED:"))
			} else if len(f.Added)+f.Removed == 0 && f.Lines > 0 {
				say("  Only the end of the file changed.")
			}
		}
		for i, l := range f.Added {
			if i == shownLines {
				say("  … %d more new lines. Open the file to read them.", len(f.Added)-i)
				break
			}
			say("  %s %d: %s", paint("36", "new line"), l.Number, show(l.Text))
		}
		for i, x := range f.Warnings {
			if i == shownLines {
				say("  %s", paint("1;33", fmt.Sprintf("WARNING: %d more warnings in this file.", len(f.Warnings)-i)))
				break
			}
			say("  %s line %d %s:", paint("1;33", "WARNING:"), x.Line, x.Reason)
			say("    %s", x.Text)
		}
	}
	for _, id := range r.Gone {
		say("\n%s: %s from the policy", show(id), paint("33", "REMOVED"))
	}
	say("")
	if r.Regrant {
		say("%s who may receive what, a size limit or a required topic is different from last time.", paint("33", "CHANGED:"))
	}
	for _, g := range r.Grants {
		kind := ""
		if g.External {
			kind = " (outside service)"
		}
		ids := make([]string, len(g.Files))
		for i, id := range g.Files {
			ids[i] = show(id)
		}
		say("Destination %s%s may receive at most %d bytes of: %s", show(g.Destination), kind, g.MaxBudget, strings.Join(ids, ", "))
	}
	topics := "none"
	if len(r.Topics) > 0 {
		all := make([]string, len(r.Topics))
		for i, t := range r.Topics {
			all[i] = show(t)
		}
		topics = strings.Join(all, ", ")
	}
	say("Topics that must have an instruction: %s", topics)
	say("")
	switch r.Warnings {
	case 0:
		say("No warnings, but this check misses most orders that are worded in a new way. Read the new lines yourself.")
	case 1:
		say("%s Read that file, and every new line, before you decide.", paint("1;33", "1 warning."))
	default:
		say("%s Read those files, and every new line, before you decide.", paint("1;33", fmt.Sprintf("%d warnings.", r.Warnings)))
	}
	say("Review code: %s", r.Code)
	_, e := io.WriteString(w, b.String())
	return e
}
