//go:build linux

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/GoreeCloud/context/internal/lab"
	"github.com/GoreeCloud/context/internal/opencloud"
	"github.com/GoreeCloud/context/internal/suspect"
)

// connector is the part of a machine that the guided connection needs.
type connector interface {
	CanConnect() error
	PlanConnect(lab.Remote, string) (string, error)
	Connect(context.Context, lab.Remote, string) (string, error)
}

const script = "a script can use lab connect"

// connect asks for three things that a person knows, and finds the rest. It
// changes nothing before the last yes.
func connect(ctx context.Context, m connector, in io.Reader, notes io.Writer, caFile string) error {
	if e := m.CanConnect(); e != nil {
		return e
	}
	say := func(format string, a ...any) { fmt.Fprintf(notes, format+"\n", a...) }
	r := lab.Remote{Version: 1}
	var roots *x509.CertPool
	if caFile != "" {
		raw, e := os.ReadFile(caFile)
		if roots = x509.NewCertPool(); e != nil || !roots.AppendCertsFromPEM(raw) {
			return errors.New("the certificate authority cannot be read; nothing was changed")
		}
		r.CA = string(raw)
	}
	say(`Files from GoreeCloud Drive

Context can read the files in one folder of your Drive. It never writes there.

Before you start:
- In Identity, make an account for programs, only for Context.
- In Drive, share one folder with it, for viewing only. Drive knows the account
  only after its first sign-in, so you can also do this when the list is empty.

Nothing is changed before the last question. Ctrl+C stops at any time.`)

	issuer := ""
	for try := 1; ; try++ {
		s, e := askLine(ctx, in, notes, errNotChanged, script, "\nAddress of your Drive, for example https://drive.example.org: ")
		if e != nil {
			return e
		}
		if r.Drive, e = driveAddress(s); e == nil {
			if issuer, r.SignIn, e = opencloud.FindSignIn(ctx, r.Drive, roots); e == nil {
				break
			}
			if errors.Is(e, opencloud.ErrUnusable) {
				e = errors.New("something answers there, but it is not a GoreeCloud Drive")
			} else {
				e = errors.New("nothing usable answers there. Check the address, the network and the certificate")
			}
		}
		if ctx.Err() != nil {
			return errNotChanged
		}
		if try == 3 {
			return fmt.Errorf("%w; nothing was changed", e)
		}
		say("\n%s. Try again.", sentence(e))
	}
	at, e := url.Parse(r.SignIn)
	if e != nil {
		return errNotChanged
	}
	say("\nYour Drive signs in with %s. If you do not know that address, stop here.\nA secret goes there and nowhere else. A key never leaves this machine.", at.Host)

	var shares []opencloud.Share
	var secret, keyFile, called string
	for try := 1; ; try++ {
		s, e := askLine(ctx, in, notes, errNotChanged, script, "\nName of the account in Identity: ")
		if e != nil {
			return e
		}
		r.Client = strings.TrimSpace(s)
		if keyFile, e = askLine(ctx, in, notes, errNotChanged, script, "\nFile with its key, or Enter if it has a secret: "); e != nil {
			return e
		}
		keyFile = strings.TrimSpace(keyFile)
		var bad error // The key file cannot be used.
		if r.Issuer = ""; keyFile == "" {
			if secret, e = askSecret(ctx, in, notes, true); e != nil {
				return e
			}
		} else if secret, bad = readKey(keyFile); bad == nil {
			r.Issuer = issuer
		}
		if e = bad; e == nil {
			called, shares, e = opencloud.Shares(ctx, r.Drive, r.Account(secret), roots)
		}
		if e == nil {
			break
		}
		switch {
		case ctx.Err() != nil:
			return errNotChanged
		case bad != nil:
		case errors.Is(e, opencloud.ErrSignIn):
			e = errors.New("this account is refused. Its name, secret or key may be wrong. The account may also be switched off, or not allowed to use Drive")
		case errors.Is(e, opencloud.ErrUnusable):
			e = errors.New("the account, its secret or its key does not have the right form. The name has no spaces, a secret has at least 32 characters, and a key is a P-256 key in PEM form")
		default:
			return errors.New("GoreeCloud Drive or Identity does not answer. Try again later; nothing was changed")
		}
		if try == 3 {
			return fmt.Errorf("%w; nothing was changed", e)
		}
		say("\n%s. Try again.", sentence(e))
	}

	share, e := choose(ctx, in, notes, say, shares, suspect.Plain(called), func() ([]opencloud.Share, error) {
		_, again, e := opencloud.Shares(ctx, r.Drive, r.Account(secret), roots)
		return again, e
	})
	if e != nil {
		return e
	}
	r.Space, r.Folder = share.Space, share.ID
	what, e := m.PlanConnect(r, share.Name)
	if e != nil {
		return e
	}
	if e = askYes(ctx, in, notes, errNotChanged, script, "connect it", func() error { _, e := io.WriteString(notes, "\n"+what); return e }); e != nil {
		return e
	}
	text, e := m.Connect(ctx, r, secret)
	if e != nil {
		return e
	}
	say("\n%s", strings.TrimSuffix(text+keyNote(keyFile), "\n"))
	return nil
}

// readKey reads the private key of an account. A file that others can read is
// refused, because such a key may be known already.
func readKey(name string) (string, error) {
	f, e := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", errors.New("the key file cannot be opened. Use its full path, for example /home/you/context.key")
	}
	defer f.Close()
	st, e := f.Stat()
	switch {
	case e != nil || !st.Mode().IsRegular() || st.Size() > 4096:
		return "", errors.New("that file is not a key")
	case st.Mode().Perm()&0077 != 0:
		return "", errors.New("other people on this machine can read the key file. Make a new key, in a file that only you can read")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4096))
	key := strings.TrimSpace(string(raw))
	if e != nil || !lab.IsKey(key) {
		return "", errors.New("that file is not a key")
	}
	return key, nil
}

func keyNote(file string) string {
	if file == "" {
		return ""
	}
	return "\nContext has its own copy of the key now. Delete " + suspect.Plain(file) + ", so that there is only one.\n"
}

// choose lets a person pick one folder. One that could also be changed is not
// accepted: the share is the only limit that holds even if Context has a fault.
func choose(ctx context.Context, in io.Reader, notes io.Writer, say func(string, ...any), shares []opencloud.Share, account string, again func() ([]opencloud.Share, error)) (opencloud.Share, error) {
	none := opencloud.Share{}
	for {
		question := "\nNumber of the folder, or Enter to look again: "
		if len(shares) == 0 {
			say("\nThe sign-in works, but no folder is shared with this account yet. In Drive, it is\ncalled \"%s\". Share one folder with it there, for viewing only.", account)
			question = "\nPress Enter to look again: "
		} else {
			say("\nFolders that are shared with \"%s\":\n", account)
			for i, x := range shares {
				line := fmt.Sprintf("  %2d  %s", i+1, suspect.Plain(x.Name))
				if x.From != "" {
					line += ", from " + suspect.Plain(x.From)
				}
				if !x.ViewOnly {
					line += "  (allows more than viewing)"
				}
				say("%s", line)
			}
		}
		s, e := askLine(ctx, in, notes, errNotChanged, script, question)
		if e != nil {
			return none, e
		}
		if s = strings.TrimSpace(s); s != "" {
			n, e := strconv.Atoi(s)
			switch {
			case e != nil || n < 1 || n > len(shares):
				say("\nThat is not a number from the list.")
				continue
			case shares[n-1].ViewOnly:
				return shares[n-1], nil
			}
			say("\nWith this share, the account could also change your files. Context needs only to\nread. In Drive, set the share to viewing only, then press Enter to look again.")
			if s, e = askLine(ctx, in, notes, errNotChanged, script, "\nPress Enter to look again: "); e != nil {
				return none, e
			}
		}
		if shares, e = again(); e != nil {
			return none, errors.New("GoreeCloud Drive does not answer any more, or the account was switched off; nothing was changed")
		}
	}
}

// driveAddress makes what a person types into the exact address of a server.
func driveAddress(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, e := url.Parse(s)
	switch {
	case e != nil || u.Hostname() == "" || u.User != nil:
		return "", errors.New("that is not an address")
	case !strings.EqualFold(u.Scheme, "https"):
		return "", errors.New("the address has to start with https://")
	}
	// Somebody may copy the address from a browser that shows a page of Drive.
	return "https://" + strings.ToLower(u.Host), nil
}

func sentence(e error) string {
	s := suspect.Plain(e.Error())
	return strings.ToUpper(s[:1]) + s[1:]
}
