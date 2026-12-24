package search

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Any text must be cut into exact pieces that lose nothing but blank space. The
// compiler refuses damaged text before a search, so there it is enough that
// cutting ends and stays inside the text.
func FuzzCut(f *testing.F) {
	for _, s := range []string{"", "\n\n", "# a\n\nb", strings.Repeat("a", 1500), strings.Repeat("é", 800), strings.Repeat("\xff", 1500), strings.Repeat("\u3000", 700) + "x", "a\r\nb\r\n", strings.Repeat("\u3000", 700) + "x\xff", "\xff" + strings.Repeat("\u3000", 700) + "x", "\n" + strings.Repeat("\U0001F3D5", 600)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var joined strings.Builder
		last := 0
		for _, p := range cut(Text{"name", s}) {
			if p.Start < last || !strings.Contains(s[p.Start:], p.Content) || p.First < 1 || p.Last < p.First || p.Last > p.Of {
				t.Fatalf("%+v", p)
			}
			if utf8.ValidString(s) && !utf8.ValidString(p.Content) {
				t.Fatal("a character was cut in two")
			}
			last = p.Start
			joined.WriteString(p.Content)
		}
		if utf8.ValidString(s) && strings.Join(strings.Fields(joined.String()), "") != strings.Join(strings.Fields(s), "") {
			t.Fatal("text was lost")
		}
		Find(s, []Text{{s, s}})
	})
}

func BenchmarkFind(b *testing.B) {
	texts := make([]Text, 64)
	for i := range texts {
		for _, x := range corpus {
			texts[i].Content += x.Content
		}
		texts[i].Content = strings.Repeat(texts[i].Content, 65536/len(texts[i].Content))
	}
	for b.Loop() {
		Find("Where do we book the car check in March?", texts)
	}
}
