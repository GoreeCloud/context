// gc-context is an offline development fixture runner, not a network service.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/GoreeCloud/context/internal/compiler"
	"io"
	"os"
	"unicode/utf8"
)

const maxInput = 2 * 1024 * 1024

type input struct {
	Policy  compiler.Policy   `json:"policy"`
	Records []compiler.Record `json:"records"`
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 1 || args[0] != "compile-fixture" {
		return errors.New("usage: gc-context compile-fixture < trusted-fixture.json")
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	if err != nil || len(raw) > maxInput || !utf8.Valid(raw) {
		return errors.New("invalid fixture input")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var v input
	if err = dec.Decode(&v); err != nil {
		return errors.New("invalid fixture JSON")
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing fixture data")
	}
	result, err := compiler.Compile(v.Policy, v.Records)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
