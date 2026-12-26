// gc-context runs offline development fixtures and, on Linux, a single-machine
// lab. It opens no network port.
package main

import (
	"encoding/json"
	"errors"
	"flag"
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
		return errors.New("usage: gc-context {compile-fixture|compile-resolved-fixture} < trusted-fixture.json, or gc-context help")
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
	args := os.Args[1:]
	if len(args) == 0 && easy("help") {
		args = []string{"help"}
	}
	var err error
	if len(args) > 0 && args[0] == "lab" {
		err = labCommand(args[1:], os.Stdin, os.Stdout, os.Stderr)
	} else if len(args) > 0 && easy(args[0]) {
		err = easyCommand(args, os.Stdin, os.Stdout, os.Stderr)
	} else {
		err = run(args, os.Stdin, os.Stdout)
	}
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
