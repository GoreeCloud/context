//go:build !linux

package main

import (
	"errors"
	"io"
)

func labCommand([]string, io.Writer) error { return errors.New("lab mode needs Linux") }
