// Package strictjson rejects duplicate JSON object names (including case
// variants accepted by encoding/json), deep nesting and trailing documents.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid strict JSON")

// Valid reports whether raw is one JSON document without duplicate names, deep
// nesting or unpaired surrogates. Unknown fields are the caller's concern.
func Valid(raw []byte) bool {
	if !utf8.Valid(raw) || !validEscapes(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if walk(d, 0) != nil {
		return false
	}
	_, e := d.Token()
	return e == io.EOF
}

func Decode(raw []byte, out any) error {
	if !Valid(raw) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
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

// Reject unpaired escaped UTF-16 surrogates before encoding/json can replace
// them with U+FFFD. The JSON decoder still validates all other syntax.
func validEscapes(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '"' {
			inString = !inString
			continue
		}
		if !inString || raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		v, e := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if e != nil {
			return false
		}
		i += 4
		if v >= 0xDC00 && v <= 0xDFFF {
			return false
		}
		if v >= 0xD800 && v <= 0xDBFF {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, e := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if e != nil || low < 0xDC00 || low > 0xDFFF {
				return false
			}
			i += 6
		}
	}
	return true
}
