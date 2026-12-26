//go:build !linux

package main

import (
	"errors"
	"io"
)

func easy(string) bool { return false }

func easyCommand([]string, io.Reader, io.Writer, io.Writer) error {
	return errors.New("this needs Linux")
}

func labCommand([]string, io.Reader, io.Writer, io.Writer) error {
	return errors.New("lab mode needs Linux")
}
