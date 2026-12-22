package strictjson

import (
	"strings"
	"testing"
)

func TestStrict(t *testing.T) {
	for _, s := range []string{`{"a":1,"a":2}`, `{"a":1,"A":2}`, `{"source":1,"ſource":2}`, `{"a":{"x":1,"\u0078":2}}`, `{"a":[{"x":1,"X":2}]}`, `{}{}`, `{"a":}`, strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34), string([]byte{255})} {
		var v any
		if Decode([]byte(s), &v) == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	var v struct {
		A int `json:"a"`
	}
	if Decode([]byte(`{"a":1,"b":2}`), &v) == nil {
		t.Fatal("unknown field")
	}
	if Decode([]byte(`{"a":1}`), &v) != nil || v.A != 1 {
		t.Fatal("valid input rejected")
	}
}

func TestSurrogates(t *testing.T) {
	for _, raw := range []string{`{"x":"\uD800"}`, `{"x":"\uDC00"}`, `{"x":"\uD800\u0041"}`, `{"\uD800":1}`} {
		var v any
		if Decode([]byte(raw), &v) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, raw := range []string{`{"x":"\uD83D\uDE00"}`, `{"x":"\\uD800"}`, `{"x":"\""}`} {
		var v any
		if Decode([]byte(raw), &v) != nil {
			t.Fatalf("rejected %s", raw)
		}
	}
}
