// Package strictjson rejects duplicate JSON object names (including case
// variants accepted by encoding/json), deep nesting and trailing documents.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid strict JSON")

func Decode(raw []byte, out any) error {
	if !utf8.Valid(raw) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if walk(d, 0) != nil {
		return ErrInvalid
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrInvalid
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return ErrInvalid
	}
	return nil
}
func walk(d *json.Decoder, depth int) error {
	if depth > 32 {
		return ErrInvalid
	}
	t, e := d.Token()
	if e != nil {
		return ErrInvalid
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			s, ok := k.(string)
			if e != nil || !ok {
				return ErrInvalid
			}
			s = fold(s)
			if seen[s] {
				return ErrInvalid
			}
			seen[s] = true
			if walk(d, depth+1) != nil {
				return ErrInvalid
			}
		}
	case '[':
		for d.More() {
			if walk(d, depth+1) != nil {
				return ErrInvalid
			}
		}
	default:
		return ErrInvalid
	}
	end, e := d.Token()
	if e != nil || ((delim == '{' && end != json.Delim('}')) || (delim == '[' && end != json.Delim(']'))) {
		return ErrInvalid
	}
	return nil
}

// Match encoding/json's Unicode simple-fold equivalence, including long s.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		min := r
		for x := unicode.SimpleFold(r); x != r; x = unicode.SimpleFold(x) {
			if x < min {
				min = x
			}
		}
		return min
	}, s)
}
