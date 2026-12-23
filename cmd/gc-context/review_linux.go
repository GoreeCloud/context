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
	if e := r.Print(notes, colorful(notes)); e != nil {
		return errNotApproved
	}
	// Otherwise "yes | gc-context lab issue" would approve anything unseen.
	if f, ok := in.(*os.File); ok && !terminal(f) {
		return errors.New("nothing was approved: a typed answer needs a terminal; a script can run review, then issue with -reviewed CODE")
	}
	if _, e := fmt.Fprint(notes, "\nType yes to approve exactly this, or anything else to stop: "); e != nil {
		return errNotApproved
	}
	answer := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(io.LimitReader(in, 256)).ReadString('\n')
		answer <- s
	}()
	select {
	case <-ctx.Done():
		return errNotApproved
	case s := <-answer:
		// A line cut short, for example by a closed terminal, is not an answer.
		if !strings.HasSuffix(s, "\n") || !strings.EqualFold(strings.TrimSpace(s), "yes") {
			return errNotApproved
		}
	}
	return nil
}
