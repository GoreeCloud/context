// gc-context is an offline development fixture runner, not a network service.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/GoreeCloud/context/internal/compiler"
	"github.com/GoreeCloud/context/internal/resolver"
	"github.com/GoreeCloud/context/internal/strictjson"
	"io"
	"os"
	"time"
)

const maxInput = 2 * 1024 * 1024

type input struct {
	Policy  compiler.Policy   `json:"policy"`
	Records []compiler.Record `json:"records"`
}
type resolvedInput struct {
	Catalog   resolver.Catalog    `json:"catalog"`
	Request   resolver.Request    `json:"request"`
	Snapshots []resolver.Snapshot `json:"snapshots"`
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 1 || (args[0] != "compile-fixture" && args[0] != "compile-resolved-fixture") {
		return errors.New("usage: gc-context {compile-fixture|compile-resolved-fixture} < trusted-fixture.json")
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	if err != nil || len(raw) > maxInput {
		return errors.New("invalid fixture input")
	}
	var result compiler.Package
	if args[0] == "compile-fixture" {
		var v input
		if strictjson.Decode(raw, &v) != nil {
			return errors.New("invalid fixture JSON")
		}
		result, err = compiler.Compile(v.Policy, v.Records)
	} else {
		var v resolvedInput
		if strictjson.Decode(raw, &v) != nil {
			return errors.New("invalid fixture JSON")
		}
		result, err = resolver.Compile(v.Catalog, v.Request, v.Snapshots, time.Now())
	}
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
