//go:build linux

package replay

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestPersistentReplay(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	l, e := Init(d, 1000)
	if e != nil {
		t.Fatal(e)
	}
	s, n := hash("scope"), hash("nonce")
	if e = l.Consume(s, n, 1100, at(1000)); e != nil {
		t.Fatal(e)
	}
	other, e := Open(d)
	if e != nil {
		t.Fatal(e)
	}
	if other.Consume(s, n, 1100, at(1000)) == nil {
		t.Fatal("restart replay")
	}
	if other.Consume(s, hash("new"), 1100, at(999)) == nil {
		t.Fatal("clock rollback")
	}
	if _, e = Init(d, 1000); e == nil {
		t.Fatal("reset accepted")
	}
	if e = other.Consume(s, hash("new"), 1200, at(1100)); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(d, "replay.json")); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(d); e == nil {
		t.Fatal("missing ledger accepted")
	}
	if other.Consume(s, hash("new2"), 1200, at(1101)) == nil {
		t.Fatal("missing ledger allowed")
	}
}
func TestConcurrentInstances(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	a, e := Init(d, 1000)
	if e != nil {
		t.Fatal(e)
	}
	b, e := Open(d)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	ch := make(chan bool, 2)
	for _, l := range []*Ledger{a, b} {
		wg.Add(1)
		go func(l *Ledger) { defer wg.Done(); ch <- l.Consume(hash("scope"), hash("nonce"), 1100, at(1000)) == nil }(l)
	}
	wg.Wait()
	close(ch)
	n := 0
	for v := range ch {
		if v {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("success count %d", n)
	}
	if e = os.WriteFile(filepath.Join(d, "replay.json"), []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(d); e == nil {
		t.Fatal("corruption accepted")
	}
}

func TestCrossProcess(t *testing.T) {
	d := os.Getenv("GC_TEST_REPLAY_CHILD")
	if d != "" {
		l, e := Open(d)
		if e != nil {
			t.Fatal(e)
		}
		if l.Consume(hash("scope"), hash("child"), 1100, at(1000)) == nil {
			t.Fatal("replayed parent nonce")
		}
		if e = l.Consume(hash("scope"), hash("childnew"), 1100, at(1000)); e != nil {
			t.Fatal(e)
		}
		return
	}
	d = t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	l, e := Init(d, 1000)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.Consume(hash("scope"), hash("child"), 1100, at(1000)); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrossProcess$")
	cmd.Env = append(os.Environ(), "GC_TEST_REPLAY_CHILD="+d)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("child: %v %s", e, out)
	}
	if l.Consume(hash("scope"), hash("childnew"), 1100, at(1000)) == nil {
		t.Fatal("child nonce not persisted")
	}
}

func TestCheckDoesNotConsume(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	l, e := Init(d, 1000)
	if e != nil {
		t.Fatal(e)
	}
	s, n := hash("scope"), hash("nonce")
	for i := 0; i < 2; i++ {
		if e = l.Check(s, n, 1100, at(1000)); e != nil {
			t.Fatal("check consumed the nonce", e)
		}
	}
	if e = l.Consume(s, n, 1100, at(1000)); e != nil {
		t.Fatal(e)
	}
	if l.Check(s, n, 1100, at(1000)) == nil {
		t.Fatal("consumed nonce reported available")
	}
	if l.Check(hash("other"), n, 1100, at(1000)) != nil {
		t.Fatal("scopes are not independent")
	}
	if l.Check(s, hash("new"), 1100, at(999)) == nil || l.Check(s, "bad", 1100, at(1000)) == nil || l.Check(s, hash("new"), 1000, at(1000)) == nil {
		t.Fatal("invalid check accepted")
	}
	if e = os.WriteFile(filepath.Join(d, "replay.json"), []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	if l.Check(s, hash("new"), 1100, at(1000)) == nil {
		t.Fatal("corrupt ledger accepted")
	}
}

func at(n int64) func() int64 { return func() int64 { return n } }

// Many requests at once while time goes on. Each one reads the clock when it is
// its turn, so none looks as if the clock had been set back.
func TestManyWhileTimeGoesOn(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	l, e := Init(d, 1000)
	if e != nil {
		t.Fatal(e)
	}
	var now atomic.Int64
	now.Store(1000)
	clock := func() int64 { return now.Add(1) }
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := hash(fmt.Sprint(i))
			if e := l.Check(hash("scope"), n, 1290, clock); e != nil {
				t.Errorf("check %d: %v", i, e)
			}
			if e := l.Consume(hash("scope"), n, 1290, clock); e != nil {
				t.Errorf("consume %d: %v", i, e)
			}
		}()
	}
	wg.Wait()
	// It lasts longer than any request may.
	if l.Check(hash("scope"), hash("long"), 1401, at(1100)) == nil || l.Consume(hash("scope"), hash("long"), 1401, at(1100)) == nil || l.Check(hash("scope"), hash("long"), 1400, at(1100)) != nil {
		t.Error("the longest time")
	}
	// It ran out while it was waiting.
	if l.Consume(hash("scope"), hash("late"), 1090, func() int64 { return 1090 }) == nil || l.Consume(hash("scope"), hash("late"), 1290, nil) == nil {
		t.Error("used too late")
	}
}
