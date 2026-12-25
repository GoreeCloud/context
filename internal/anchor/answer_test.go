//go:build linux

package anchor

import (
	"bytes"
	"errors"
	"testing"

	"github.com/GoreeCloud/context/internal/keystore"
	"github.com/GoreeCloud/context/internal/trust"
)

func TestAnswering(t *testing.T) {
	w := setup(t)
	key := bytes.Repeat([]byte{7}, 32)
	h := w.head(1, 5, "c")
	h.AnswerKey = key
	good := w.signHead(h, "catalog")
	got, digest_, e := w.a.Answering(good, scope, at(start))
	if e != nil || !bytes.Equal(got, key) || digest_ != digest("c") {
		t.Fatal(got, digest_, e)
	}
	if _, _, e = w.a.Answering(w.signHead(w.head(1, 6, "c"), "catalog"), scope, at(start)); !errors.Is(e, ErrNoAnswerKey) {
		t.Fatal(e)
	}
	// It remembers what it has seen.
	if _, _, e = w.a.Answering(good, scope, at(start)); !errors.Is(e, ErrUntrusted) {
		t.Fatal("an older pointer was accepted:", e)
	}
	h.Sequence = 7
	for name, k := range map[string][]byte{"root": w.pub["root"], "catalog": w.pub["catalog"], "agent": w.pub["agent"]} {
		h.AnswerKey = k
		h.Sequence++ // Otherwise the pointer is refused for another reason.
		if _, _, e = w.a.Answering(w.signHead(h, "catalog"), scope, at(start)); !errors.Is(e, ErrUntrusted) {
			t.Errorf("the %s key was accepted for answers: %v", name, e)
		}
	}
	for _, n := range []int{1, 31, 33} {
		h.AnswerKey = make([]byte, n)
		if _, e = SignHead(w.signer(keystore.Catalog, "catalog"), h); e == nil {
			t.Error("a key of the wrong size:", n)
		}
	}
	h.AnswerKey, h.Sequence = key, 20
	env := w.signHead(h, "catalog")
	env.Signature[0] ^= 1
	if _, _, e = w.a.Answering(env, scope, at(start)); !errors.Is(e, ErrUntrusted) {
		t.Fatal(e)
	}
	if _, _, e = w.a.Answering(trust.Envelope{}, scope, at(start)); !errors.Is(e, ErrUntrusted) {
		t.Fatal(e)
	}
	if _, _, e = (*Anchor)(nil).Answering(good, scope, at(start)); e == nil {
		t.Fatal("no state")
	}
}

func TestCatchUp(t *testing.T) {
	w := setup(t)
	step := func(version int64, root string, signers ...string) SignedKeySet {
		if w.pub[root] == nil {
			w.key(keystore.Root, root)
		}
		w.set.Version, w.set.Roots = version, [][]byte{w.pub[root]}
		return w.sign(signers...)
	}
	late := w.set.ExpiresAt + 10
	two := step(2, "second", "root", "second")
	four := step(4, "third", "second", "third")
	w.set.IssuedAt, w.set.ExpiresAt = late-5, late+1000
	last := step(6, "third", "third")
	lone := step(5, "stranger", "stranger")
	taken := step(7, "stranger", "stranger")
	half := step(4, "third", "second") // The new root never proved itself.
	for name, x := range map[string]struct {
		steps []SignedKeySet
		last  SignedKeySet
		now   int64
	}{
		"nothing between":        {nil, last, late},
		"a gap":                  {[]SignedKeySet{two}, last, late},
		"wrong order":            {[]SignedKeySet{four, two}, last, late},
		"unproven step":          {[]SignedKeySet{two, half}, last, late},
		"a stranger at the end":  {[]SignedKeySet{two, four, lone}, taken, late},
		"last one is over":       {[]SignedKeySet{two, four}, last, late + 2000},
		"last one is not yet":    {[]SignedKeySet{two, four}, last, late - 100},
		"last one is a step":     {[]SignedKeySet{two, four, last}, four, late},
		"damaged":                {[]SignedKeySet{two, {}}, last, late},
		"last one has no signer": {[]SignedKeySet{two, four}, SignedKeySet{Payload: last.Payload}, late},
	} {
		if e := w.a.CatchUp(x.steps, x.last, at(x.now)); !errors.Is(e, ErrUntrusted) {
			t.Errorf("%s: %v", name, e)
		}
		if k, e := w.a.Current(); e != nil || k.Version != 1 {
			t.Fatal(name, "changed the state", e)
		}
	}
	// The steps are over by now; only the last list has to be in force. What
	// proves nothing is passed over.
	if e := w.a.CatchUp([]SignedKeySet{lone, two, {}, two, four, lone}, last, at(late)); e != nil {
		t.Fatal(e)
	}
	k, e := w.a.Current()
	if e != nil || k.Version != 6 || !bytes.Equal(k.Roots[0], w.pub["third"]) {
		t.Fatal(k.Version, e)
	}
	if e = w.a.CatchUp([]SignedKeySet{two, four}, last, at(late)); e == nil {
		t.Fatal("the same list again")
	}
	if e = (*Anchor)(nil).CatchUp(nil, last, at(late)); e == nil {
		t.Fatal("no state")
	}
}

func TestSameRoots(t *testing.T) {
	a, b := KeySet{Roots: [][]byte{{1}}}, KeySet{Roots: [][]byte{{2}}}
	if !SameRoots(a, a) || SameRoots(a, b) || SameRoots(a, KeySet{Roots: [][]byte{{1}, {2}}}) || SameRoots(KeySet{}, a) {
		t.Fatal()
	}
}
