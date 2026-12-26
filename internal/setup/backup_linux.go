//go:build linux

package setup

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
)

// A backup holds the files and the policy, and nothing else. It never holds a
// private key, an approval or the memory of used requests:
//
//   - A key that was revoked after the backup would work again.
//   - An approval would let old files be served without anyone looking.
//   - An old memory would let used requests be used again.
//
// So restoring makes new keys and approves nothing. That also keeps an old
// backup harmless, which matters because nothing on an empty machine can tell
// that a newer one exists.
//
// The file is one line that names the format, eight bytes that name the key, and
// the content under AES-256-GCM with a random nonce. The first two are bound to
// the content.
const (
	backupMark     = "GoreeCloud Context backup 1\n"
	backupKeyBytes = 32
	nameBytes      = 8
	maxSaved       = 64 << 20 // All files together.
	maxSavedFiles  = 10000
	maxBackup      = 2*maxSaved + 1<<20
	unfinished     = ".gc-context-new" // The end of a draft's name.
)

var errOdd = errors.New("it is not an ordinary file")

var errDamaged = errors.New("the backup is damaged or was changed; nothing of it was used")

type savedFile struct {
	Path string `json:"path"` // Below the files folder.
	Data []byte `json:"data"`
	// Approved says that the last approval covered exactly this content.
	Approved bool `json:"approved"`
}

// Backup is what a backup file holds.
type Backup struct {
	Version  int         `json:"version"`
	Saved    int64       `json:"saved_at"`
	Approved int64       `json:"approved_at"` // The last approval. Zero if there was none.
	Policy   []byte      `json:"policy"`
	Files    []savedFile `json:"files"`
}

func (b *Backup) size() int {
	n := len(b.Policy)
	for _, f := range b.Files {
		n += len(f.Data)
	}
	return n
}

// readSome reads an ordinary file of at most max bytes, without following a
// link or waiting for a pipe.
func readSome(open func(flags int) (*os.File, error), max int) ([]byte, os.FileInfo, error) {
	f, e := open(os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, nil, e
	}
	if !st.Mode().IsRegular() {
		return nil, nil, errOdd
	}
	raw, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e == nil && len(raw) > max {
		e = errors.New("it is too large")
	}
	return raw, st, e
}

func outside(path string) func(int) (*os.File, error) {
	return func(flags int) (*os.File, error) { return os.OpenFile(path, flags, 0) }
}

// gather reads everything that a backup holds.
func (m *Machine) gather() (*Backup, error) {
	b := &Backup{Version: 1}
	var e error
	if b.Policy, _, e = readSome(outside(m.at(policy)), maxSaved); e != nil {
		return nil, fmt.Errorf("the policy cannot be saved: %w", e)
	}
	var approved map[string]string
	b.Approved, approved = m.lastApproval()
	root, e := os.OpenRoot(m.at(files))
	if e != nil {
		return nil, fmt.Errorf("the files cannot be read: %w", e)
	}
	defer root.Close()
	total := len(b.Policy)
	e = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return fmt.Errorf("%q cannot be read: %w", files+"/"+p, e)
		}
		if d.IsDir() && files+"/"+p == driveFiles && m.log.connected() {
			return fs.SkipDir // Copies. The files are in Drive.
		}
		if d.IsDir() || strings.HasSuffix(p, unfinished) {
			return nil
		}
		if !good(p) {
			return fmt.Errorf("%q has a name that cannot be saved", files+"/"+p)
		}
		// The folder handle follows links that stay inside, whatever the flags.
		raw, e := []byte(nil), errOdd
		if d.Type().IsRegular() {
			raw, _, e = readSome(func(flags int) (*os.File, error) { return root.OpenFile(p, flags, 0) }, maxSaved)
		}
		if e != nil {
			return fmt.Errorf("%q cannot be saved: %w. Take it out of the folder and try again", files+"/"+p, e)
		}
		if total += len(raw); total > maxSaved || len(b.Files) >= maxSavedFiles {
			return fmt.Errorf("there is too much to save: at most %d files and %d MiB", maxSavedFiles, maxSaved>>20)
		}
		b.Files = append(b.Files, savedFile{Path: p, Data: raw, Approved: approved[p] == sum(raw)})
		return nil
	})
	if e != nil {
		return nil, e
	}
	return b, nil
}

// good reports whether a path stays below the files folder and survives being
// written down.
func good(p string) bool {
	return p != "." && fs.ValidPath(p) && !strings.ContainsRune(p, 0) && !strings.HasSuffix(p, unfinished)
}

// Save writes a new backup file and says what is in it. It makes the key file if
// there is none. Neither file ever replaces another.
func (m *Machine) Save(to, keyFile string, now time.Time) (string, error) {
	free, e := m.lock()
	if e != nil {
		return "", e
	}
	defer free()
	if e = m.load(); e != nil {
		return "", e
	}
	if to == "" || keyFile == "" {
		return "", errors.New("-to and -key are both needed")
	}
	for _, p := range []string{to, keyFile} {
		dir, e := filepath.EvalSymlinks(filepath.Dir(p))
		if e == nil {
			dir, e = filepath.Abs(dir)
		}
		if e != nil {
			return "", fmt.Errorf("the folder for %q cannot be used: %w", p, e)
		}
		for _, own := range []string{m.at(base), m.at(conf)} {
			if own, e := filepath.EvalSymlinks(own); e == nil && (dir == own || strings.HasPrefix(dir, own+"/")) {
				return "", errors.New("a backup and its key must be outside the folders of Context, because removing Context deletes those")
			}
		}
	}
	if _, e = os.Lstat(to); !errors.Is(e, fs.ErrNotExist) {
		return "", fmt.Errorf("%q cannot be used, because something is there already; nothing was saved", to)
	}
	b, e := m.gather()
	if e != nil {
		return "", fmt.Errorf("nothing was saved: %w", e)
	}
	if m.looked != nil {
		m.looked()
	}
	if again, e := m.gather(); e != nil || !reflect.DeepEqual(b, again) {
		return "", errors.New("something changed while it was being read; nothing was saved. Try again")
	}
	b.Saved = now.Unix()
	key, warn, e := backupKey(keyFile)
	made := errors.Is(e, fs.ErrNotExist)
	if made {
		key = make([]byte, backupKeyBytes)
		if _, e = rand.Read(key); e == nil {
			e = addFile(keyFile, []byte(hex.EncodeToString(key)+"\n"))
		}
	}
	if e != nil {
		return "", fmt.Errorf("nothing was saved: %w", e)
	}
	raw, e := seal(b, key)
	if e == nil {
		e = addFile(to, raw)
	}
	if e == nil {
		// What counts is what the drive gives back, opened with the key file.
		var back *Backup
		if back, _, e = ReadBackup(to, keyFile); e == nil && !reflect.DeepEqual(b, back) {
			e = errDamaged
		}
		if e != nil {
			e = fmt.Errorf("the backup was written, but it could not be read back: %w", e)
			_ = os.Remove(to)
		}
	}
	if e != nil {
		if made {
			_ = os.Remove(keyFile)
		}
		return "", fmt.Errorf("nothing was saved: %w", e)
	}
	var s strings.Builder
	fmt.Fprintf(&s, "Saved and read back: %q\n%s", to, b.About(now))
	if n := len(m.listed()); n > 0 && m.log.connected() {
		fmt.Fprintf(&s, "Not in it: %d files that come from GoreeCloud Drive, and the secret for it. Drive keeps the files. After restoring, connect to it again.\n", n)
	}
	m.log.Backup = b.Saved
	if m.save() != nil {
		s.WriteString("The backup is good, but \"gc-context status\" will not show it, because the setup record cannot be written.\n")
	}
	if made {
		fmt.Fprintf(&s, "A new backup key was made: %q\n", keyFile)
	}
	s.WriteString("Without the key file, nobody can open the backup, and you cannot either. Keep it, but not beside the backup.\nPrivate keys and the approval are never in a backup.\n")
	s.WriteString(warn)
	if filepath.Dir(filepath.Clean(to)) == filepath.Dir(filepath.Clean(keyFile)) {
		s.WriteString("WARNING: the backup and its key are in the same folder. Whoever finds one finds both.\n")
	}
	if drive(filepath.Dir(to)) == drive(m.at(base)) {
		s.WriteString("WARNING: the backup is on the same drive as Context. If that drive fails, both are lost. Copy it to another one.\n")
	}
	return s.String(), nil
}

// drive numbers the file system that holds a path.
func drive(p string) uint64 {
	if st, e := os.Stat(p); e == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			return s.Dev
		}
	}
	return 0
}

// addFile makes a new private file and makes it last. It works on simple drives
// that know no links and no owners.
func addFile(path string, data []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	e = errors.Join(e, f.Sync(), f.Close())
	if d, oe := os.Open(filepath.Dir(path)); oe == nil {
		_ = d.Sync() // Not every drive can.
		_ = d.Close()
	}
	if e != nil {
		_ = os.Remove(path)
	}
	return e
}

func backupKey(path string) (key []byte, warn string, err error) {
	raw, st, e := readSome(outside(path), 4096)
	if e != nil {
		return nil, "", fmt.Errorf("the backup key %q cannot be read: %w", path, e)
	}
	if key, e = hex.DecodeString(strings.TrimSpace(string(raw))); e != nil || len(key) != backupKeyBytes {
		return nil, "", fmt.Errorf("%q is not a backup key", path)
	}
	if st.Mode().Perm()&0077 != 0 {
		warn = fmt.Sprintf("WARNING: other accounts on this machine can read the backup key %q.\n", path)
	}
	return key, warn, nil
}

// keyName tells keys apart without giving anything away: a key is random, so it
// cannot be guessed from this.
func keyName(key []byte) []byte {
	s := sha256.Sum256(append([]byte("GoreeCloud Context backup key name\n"), key...))
	return s[:nameBytes]
}

func lockbox(key []byte) (cipher.AEAD, error) {
	c, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(c)
}

func seal(b *Backup, key []byte) ([]byte, error) {
	raw, e := json.Marshal(b)
	if e != nil {
		return nil, e
	}
	box, e := lockbox(key)
	if e != nil {
		return nil, e
	}
	head := append([]byte(backupMark), keyName(key)...)
	return box.Seal(slices.Clone(head), nil, raw, head), nil
}

// ReadBackup opens a backup file and checks all of it. It needs no
// administrator and changes nothing. The text is a warning, or empty.
func ReadBackup(from, keyFile string) (*Backup, string, error) {
	if from == "" || keyFile == "" {
		return nil, "", errors.New("the backup file and -key are both needed")
	}
	key, warn, e := backupKey(keyFile)
	if e != nil {
		return nil, "", e
	}
	raw, _, e := readSome(outside(from), maxBackup)
	if e != nil {
		return nil, "", fmt.Errorf("the backup %q cannot be read: %w", from, e)
	}
	b, e := unseal(raw, key)
	return b, warn, e
}

func unseal(raw, key []byte) (*Backup, error) {
	if !bytes.HasPrefix(raw, []byte(backupMark)) {
		return nil, errors.New("this is not a backup that this version of Context can read")
	}
	if len(raw) < len(backupMark)+nameBytes {
		return nil, errDamaged
	}
	head, rest := raw[:len(backupMark)+nameBytes], raw[len(backupMark)+nameBytes:]
	if !bytes.Equal(head[len(backupMark):], keyName(key)) {
		return nil, errors.New("this key does not belong to this backup, or the backup is damaged; nothing of it was used")
	}
	box, e := lockbox(key)
	if e != nil {
		return nil, e
	}
	text, e := box.Open(nil, nil, rest, head)
	if e != nil {
		return nil, errDamaged
	}
	var b Backup
	d := json.NewDecoder(bytes.NewReader(text))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil || b.Version != 1 {
		return nil, errors.New("this backup was made by another version of Context; use that one")
	}
	seen := map[string]bool{}
	for _, f := range b.Files {
		if !good(f.Path) || seen[f.Path] {
			return nil, errDamaged
		}
		seen[f.Path] = true
	}
	return &b, nil
}

// About says what is in a backup.
func (b *Backup) About(now time.Time) string {
	const most = 40
	var s strings.Builder
	at := func(t int64) string { return time.Unix(t, 0).UTC().Format("January 2, 2006 15:04 MST") }
	fmt.Fprintf(&s, "  Saved:    %s", at(b.Saved))
	if age := now.Sub(time.Unix(b.Saved, 0)); age < -5*time.Minute {
		s.WriteString("\n  WARNING: that is in the future. The clock of this machine, or of the other one, is wrong.")
	} else if days := int(age.Hours() / 24); days == 1 {
		s.WriteString(", 1 day ago")
	} else if days > 1 {
		fmt.Fprintf(&s, ", %d days ago", days)
	}
	fmt.Fprintf(&s, "\n  Content:  the policy and %d files, %d bytes together\n", len(b.Files), b.size())
	for i, f := range b.Files {
		if i == most {
			fmt.Fprintf(&s, "    … and %d more\n", len(b.Files)-i)
			break
		}
		fmt.Fprintf(&s, "    %q\n", f.Path)
	}
	if b.Approved == 0 {
		s.WriteString("  Nothing was approved when this was saved.\n")
		return s.String()
	}
	fmt.Fprintf(&s, "  Last approval before that: %s\n", at(b.Approved))
	var not []string
	for _, f := range b.Files {
		if !f.Approved {
			not = append(not, f.Path)
		}
	}
	if len(not) == 0 {
		s.WriteString("  Every file was exactly as approved.\n")
		return s.String()
	}
	s.WriteString("  NOT covered by it, because they were new, changed or not in the policy:\n")
	for i, p := range not {
		if i == most {
			fmt.Fprintf(&s, "    … and %d more\n", len(not)-i)
			break
		}
		fmt.Fprintf(&s, "    %q\n", p)
	}
	return s.String()
}

// PlanRestore says what Restore would do.
func (m *Machine) PlanRestore(b *Backup, now time.Time) (string, error) {
	if e := m.empty(); e != nil {
		return "", e
	}
	return "This sets Context up on this machine again, with the files and the policy of a backup:\n\n" + b.About(now) +
		"\nIt cannot tell whether you have a newer backup. Check the date.\nNew keys are made, and NOTHING is approved: you look at the files and approve them again afterwards.\n\n" + Plan(), nil
}

// empty reports what is in the way of restoring.
func (m *Machine) empty() error {
	if m.exists(record) {
		return errors.New("Context is already set up here, and restoring never replaces it; nothing was changed. Save a backup of it, run remove, and then restore")
	}
	return m.clear()
}

// Restore sets everything up like Install, with the files and the policy from a
// backup in place of the starter files. If any step fails, what was made so far
// is taken away again.
func (m *Machine) Restore(ctx context.Context, b *Backup, now time.Time) error {
	if e := m.empty(); e != nil {
		return e
	}
	return m.setUp(ctx, now, b)
}

// unpack writes the files of a backup. They count as files that a person added,
// so removing Context keeps them. Only while restoring do they count as made
// here, so that a failed restore leaves nothing.
func (m *Machine) unpack(b *Backup, dir string, gid int) error {
	put := func(p string, data []byte) error {
		m.brought[p] = sum(data)
		return errors.Join(m.put(p, data, 0640), m.own(m.at(p), 0, gid))
	}
	if dir == conf {
		return put(policy, b.Policy)
	}
	for _, f := range b.Files {
		for i, c := range f.Path {
			if c != '/' {
				continue
			}
			d := files + "/" + f.Path[:i]
			if m.exists(d) {
				continue
			}
			if e := errors.Join(m.touch(d), os.Mkdir(m.at(d), 0700), m.own(m.at(d), 0, gid), os.Chmod(m.at(d), 0750|os.ModeSetgid)); e != nil {
				return e
			}
		}
		if e := put(files+"/"+f.Path, f.Data); e != nil {
			return e
		}
	}
	return nil
}

// arrived compares what is on the drive with the backup.
func (m *Machine) arrived(b *Backup) error {
	now, e := m.gather()
	if e != nil {
		return e
	}
	same := bytes.Equal(now.Policy, b.Policy) && slices.EqualFunc(now.Files, b.Files, func(x, y savedFile) bool { return x.Path == y.Path && bytes.Equal(x.Data, y.Data) })
	if !same {
		return errors.New("the files on the drive are not the ones in the backup")
	}
	return nil
}

// AfterRestore says what a person has to do after Restore.
const AfterRestore = `Context is running with the files from the backup, and nothing is approved yet.

1. Look at the files and approve them. All of them count as new, because approvals are never in a backup:
   ` + approveCommand + `
2. Ask:
   ` + askCommand + `
3. Connect AI programs again, for example GoreeCloud AI. The keys are new, so the earlier connection does not work any more.
4. Move ` + base + `/root-keys/root.key to a USB drive. It is needed only to change keys. The one from before is useless now.
`
