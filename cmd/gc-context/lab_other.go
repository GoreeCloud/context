//go:build !linux

package main

import (
	"errors"
	"io"
)

func labCommand([]string, io.Reader, io.Writer, io.Writer) error {
	return errors.New("lab mode needs Linux")
}
