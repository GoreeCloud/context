//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"github.com/GoreeCloud/context/internal/lab"
)

var errNotApproved = errors.New("nothing was approved")

func terminal(x any) bool {
	f, ok := x.(*os.File)
	if !ok {
		return false
	}
	st, e := f.Stat()
	return e == nil && st.Mode()&os.ModeCharDevice != 0
}

func colorful(w io.Writer) bool {
	return terminal(w) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

// confirm shows a review and waits for a person to type yes. With a code it
// asks nothing, but the code must be the one for exactly this review.
func confirm(ctx context.Context, in io.Reader, notes io.Writer, r lab.Review, code string) error {
	if code != "" {
		if code != r.Code {
			return errors.New("the review code is not for these files and this policy; run review and look again")
		}
		return nil
	}
	return askYes(ctx, in, notes, errNotApproved, "a script can run review, then issue with -reviewed CODE", "approve exactly this", func() error { return r.Print(notes, colorful(notes)) })
}

// askYes shows something and waits for a person to type yes to it. Anything
// else ends in no.
func askYes(ctx context.Context, in io.Reader, notes io.Writer, no error, script, what string, print func() error) error {
	s, e := askLine(ctx, in, notes, no, script, "\nType yes to "+what+", or anything else to stop: ", print)
	if e != nil {
		return e
	}
	if len(s) > 200 || !strings.EqualFold(strings.TrimSpace(s), "yes") {
		return no
	}
	return nil
}

// askLine shows something, asks, and returns the one line that a person typed
// after the question was on the screen.
func askLine(ctx context.Context, in io.Reader, notes io.Writer, no error, script, question string, before ...func() error) (string, error) {
	// Otherwise "yes | gc-context lab issue" would accept anything unseen.
	if f, ok := in.(*os.File); ok && !terminal(f) {
		return "", fmt.Errorf("%w: a typed answer needs a terminal; %s", no, script)
	}
	if f, ok := notes.(*os.File); ok && !terminal(f) {
		return "", fmt.Errorf("%w: the question would not be on the screen; do not redirect the messages of this command", no)
	}
	for _, print := range before {
		if e := print(); e != nil {
			return "", no
		}
	}
	// A yes that was typed or pasted before the question appeared does not count.
	if f, ok := in.(*os.File); ok {
		const flush, input = 0x540B, 0 // TCFLSH, TCIFLUSH
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), flush, input); e != 0 {
			return "", no
		}
	}
	if _, e := io.WriteString(notes, question); e != nil {
		return "", no
	}
	answer := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
		answer <- s
	}()
	select {
	case <-ctx.Done():
		return "", no
	case s := <-answer:
		// A line cut short, for example by a closed terminal, is not an answer.
		if !strings.HasSuffix(s, "\n") {
			return "", no
		}
		return strings.TrimSuffix(s, "\n"), nil
	}
}

// askSecret reads one line that must not appear anywhere. On a terminal, what is
// typed is not shown. A script gives it as the input.
func askSecret(ctx context.Context, in io.Reader, notes io.Writer, person bool) (string, error) {
	const get, set, echo = 0x5401, 0x5402, 0x8 // TCGETS, TCSETS, ECHO
	f, ok := in.(*os.File)
	if !person || !ok {
		s, e := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
		if e != nil && !errors.Is(e, io.EOF) {
			return "", errNotChanged
		}
		return strings.TrimRight(s, "\r\n"), nil
	}
	var was syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), get, uintptr(unsafe.Pointer(&was))); e != 0 {
		return "", fmt.Errorf("%w: the terminal cannot hide what you type", errNotChanged)
	}
	quiet := was
	quiet.Lflag &^= echo
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), set, uintptr(unsafe.Pointer(&quiet))); e != 0 {
		return "", fmt.Errorf("%w: the terminal cannot hide what you type", errNotChanged)
	}
	defer func() {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), set, uintptr(unsafe.Pointer(&was)))
		_, _ = io.WriteString(notes, "\n")
	}()
	s, e := askLine(ctx, in, notes, errNotChanged, "a script can use -yes", "\nSecret of the account (it is not shown while you type or paste): ")
	return strings.TrimRight(s, "\r"), e
}
