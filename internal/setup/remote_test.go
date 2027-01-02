//go:build linux

package setup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/context/internal/lab"
)

const driveKey = "made-up-secret-of-an-account-for-programs"

var drive1 = lab.Remote{Version: 1, Drive: "https://drive.example.test", SignIn: "https://id.example.test/token", Client: "context-reader", Space: "a$b", Folder: "a$b!c"}

// finds makes the job write what it found, as the real one does.
func (f *fake) finds(state, file string, at time.Time) {
	f.begun = func(unit string) error {
		if unit != driveUnit {
			return nil
		}
		raw, _ := json.Marshal(lab.Checked{Version: 1, At: at.Unix(), Tried: at.Unix(), State: state, File: file, Files: map[string]lab.Origin{}})
		if e := os.WriteFile(f.at(driveFiles+"/.checked.json"), raw, 0640); e != nil {
			return e
		}
		if state != lab.FetchOK {
			return errors.New("the job failed")
		}
		return nil
	}
}

func (f *fake) connect() string {
	f.t.Helper()
	if f.begun == nil {
		f.finds(lab.FetchOK, "", time.Now())
	}
	text, e := f.Connect(context.Background(), drive1, driveKey)
	if e != nil {
		f.t.Fatal(e)
	}
	return text
}

func (f *fake) clean() map[string]string {
	c := f.contents()
	delete(c, record)
	return c
}

func same2(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestConnect(t *testing.T) {
	f := newFake(t)
	f.install()
	before, record1, users := f.clean(), f.text(record), len(f.users)
	owned := map[string][2]int{}
	own := f.own
	f.own = func(p string, uid, gid int) error {
		owned[strings.TrimPrefix(p, f.root)] = [2]int{uid, gid}
		return own(p, uid, gid)
	}
	f.commands = nil
	text := f.connect()
	if !strings.Contains(text, "is connected") || !strings.Contains(text, `a path that starts with "drive/"`) {
		t.Fatal(text)
	}
	want := []string{"useradd", "systemctl daemon-reload", "systemctl start " + driveUnit, "systemctl enable --now " + driveTimer}
	if len(f.commands) != 4 || !strings.HasPrefix(f.commands[0], want[0]) || !slices.Equal(f.commands[1:], want[1:]) || strings.Contains(f.commands[0], "--groups") {
		t.Fatalf("%q", f.commands)
	}
	if owned[driveFiles] != [2]int{f.users[fetcher], f.groups[readers]} || owned[driveHome] != [2]int{} || len(owned) != 3 {
		t.Fatalf("%v", owned)
	}
	for p, mode := range map[string]os.FileMode{driveHome: fs.ModeDir | 0711, driveDesk: fs.ModeDir | 0711, driveFiles: fs.ModeDir | fs.ModeSetgid | 0750, driveConf: 0600, driveSecret: 0600, units + "/" + driveUnit: 0644} {
		if st, e := os.Lstat(f.at(p)); e != nil || st.Mode() != mode {
			t.Errorf("%s: %v %v", p, st.Mode(), e)
		}
	}
	// The secret is in one place, and nothing gives a hint about it.
	for p, text := range f.contents() {
		if has := strings.Contains(text, driveKey) || strings.Contains(text, sum([]byte(driveKey))) || strings.Contains(text, sum([]byte(driveKey+"\n"))); has != (p == driveSecret) {
			t.Errorf("%s has the secret: %v", p, has)
		}
	}
	if _, e := lab.LoadRemote(f.at(driveConf), f.at(driveSecret)); e != nil {
		t.Fatal(e)
	}
	if _, e := f.Connect(context.Background(), drive1, driveKey); e == nil || !strings.Contains(e.Error(), "connected to a Drive already") {
		t.Fatal(e)
	}
	if text, e := f.Disconnect(context.Background()); e != nil || !strings.Contains(text, "The secret and the copies are deleted") || strings.Contains(text, "policy still") {
		t.Fatal(text, e)
	}
	if !same2(before, f.clean()) || f.text(record) != record1 || len(f.users) != users {
		t.Fatal("something is left")
	}
	if _, e := f.Disconnect(context.Background()); e == nil || !strings.Contains(e.Error(), "not connected") {
		t.Fatal(e)
	}
}

// With a key, the plan says so, and the job can read what was written.
func TestConnectWithAKey(t *testing.T) {
	f := newFake(t)
	f.install()
	r := drive1
	r.SignIn, r.Issuer = "https://id.example.test/realms/x/token", "https://id.example.test/realms/x"
	text, e := f.PlanConnect(r, "Trips")
	if e != nil || !strings.Contains(text, "The key is kept in") || !strings.Contains(text, `one folder, "Trips"`) {
		t.Fatal(text, e)
	}
	if text, _ = f.PlanConnect(drive1, ""); !strings.Contains(text, "The secret is kept in") {
		t.Fatal(text)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, _ := x509.MarshalPKCS8PrivateKey(k)
	key := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})))
	f.finds(lab.FetchOK, "", time.Now())
	if _, e = f.Connect(context.Background(), r, key); e != nil {
		t.Fatal(e)
	}
	if _, e = lab.LoadRemote(f.at(driveConf), f.at(driveSecret)); e != nil {
		t.Fatal(e)
	}
	for p, text := range f.contents() {
		if strings.Contains(text, key[40:80]) != (p == driveSecret) {
			t.Error("the key is in", p)
		}
	}
}

func TestEveryFailedConnectIsUndone(t *testing.T) {
	steps := 0
	for at := 1; ; at++ {
		f := newFake(t)
		f.install()
		before := f.clean()
		f.finds(lab.FetchOK, "", time.Now())
		f.calls, f.failAt = 0, at
		_, e := f.Connect(context.Background(), drive1, driveKey)
		if e == nil {
			steps = f.calls
			break
		}
		if strings.Contains(e.Error(), driveKey) {
			t.Fatal("the secret is in the message")
		}
		f.failAt = -1
		if f.log = (log{}); f.load() != nil {
			t.Fatal(at, "the record is damaged")
		}
		if f.log.connected() || !same2(before, f.clean()) || len(f.users) != len(accounts) {
			t.Fatalf("step %d: something is left after: %v", at, e)
		}
	}
	if steps < 15 {
		t.Fatal("too few steps were tried:", steps)
	}
	// Cut off at any point, disconnecting cleans up, and it can itself be repeated.
	for at := 1; at <= steps; at++ {
		f := newFake(t)
		f.install()
		before := f.clean()
		f.connect()
		f.calls, f.failAt = 0, at
		_, e := f.Disconnect(context.Background())
		f.failAt, f.log = -1, log{}
		if e != nil {
			if _, e = f.Disconnect(context.Background()); e != nil {
				t.Fatalf("step %d: %v", at, e)
			}
		}
		if !same2(before, f.clean()) || len(f.users) != len(accounts) {
			t.Fatalf("step %d: something is left", at)
		}
	}
}

func TestFirstLookDecides(t *testing.T) {
	for _, x := range []struct {
		state, file, say string
		ok               bool
	}{
		{lab.FetchOK, "", "is connected", true},
		{lab.FetchAway, "", "does not answer", false}, {lab.FetchAway, "a.md", "does not answer", false},
		{lab.FetchSignIn, "", "refused the sign-in", false}, {lab.FetchSignIn, "a.md", "refused the sign-in", false},
		{lab.FetchDenied, "", "does not let this account open the folder", false},
		{lab.FetchDenied, "a\x1b[2Jb.md", "is not there any more", true}, {lab.FetchUnusable, "a.md", "larger than 1 MB", true}, {lab.FetchTooMuch, "a.md", "together are larger than 8 MB", true},
	} {
		f := newFake(t)
		f.install()
		before := f.clean()
		f.finds(x.state, x.file, time.Now())
		text, e := f.Connect(context.Background(), drive1, driveKey)
		if e != nil {
			text = e.Error()
		}
		if (e == nil) != x.ok || !strings.Contains(text, x.say) || strings.Contains(text, "\x1b") {
			t.Errorf("%s %q: %v %s", x.state, x.file, e, text)
		}
		if !x.ok && (!same2(before, f.clean()) || !strings.Contains(text, "Everything was undone")) {
			t.Errorf("%s: something is left", x.state)
		}
	}
	f := newFake(t)
	f.install()
	f.begun = func(string) error { return errFake }
	if _, e := f.Connect(context.Background(), drive1, driveKey); e == nil || !strings.Contains(e.Error(), "did not work") || !errors.Is(e, errFake) {
		t.Fatal(e)
	}
}

func TestConnectTakesNothingOver(t *testing.T) {
	f := newFake(t)
	if _, e := f.PlanConnect(drive1, ""); e != errNotSetUp {
		t.Fatal(e)
	}
	f.install()
	try := func(name string) {
		t.Helper()
		before, users := f.contents(), len(f.users)
		if _, e := f.PlanConnect(drive1, ""); e == nil {
			t.Error(name, "planned")
		}
		if _, e := f.Connect(context.Background(), drive1, driveKey); e == nil || !same2(before, f.contents()) || len(f.users) != users {
			t.Errorf("%s: %v", name, e)
		}
	}
	for _, p := range []string{driveHome, driveFiles, units + "/" + driveUnit, units + "/" + driveTimer} {
		if e := os.WriteFile(f.at(p), []byte("someone's"), 0600); e != nil {
			t.Fatal(e)
		}
		try(p)
		_ = os.Remove(f.at(p))
	}
	f.users[fetcher] = 77
	try("account")
	delete(f.users, fetcher)
	f.groups[fetcher] = 77
	try("group")
	delete(f.groups, fetcher)
	f.log.Update = &change{}
	_ = f.save()
	try("interrupted update")
	f.log.Update = nil
	_ = f.save()
	if _, e := f.Connect(context.Background(), drive1, "short"); e == nil || !strings.Contains(e.Error(), "nothing was changed") {
		t.Error(e)
	}
	bad := drive1
	bad.Drive = "http://drive.example.test"
	if _, e := f.Connect(context.Background(), bad, driveKey); e == nil {
		t.Error("accepted")
	}
	if text, e := f.PlanConnect(drive1, ""); e != nil || !strings.Contains(text, "one folder, a$b!c") || !strings.Contains(text, "never writes") {
		t.Fatal(text, e)
	}
	whole := drive1
	whole.Folder = ""
	if text, _ := f.PlanConnect(whole, ""); !strings.Contains(text, "THE WHOLE DRIVE") {
		t.Fatal(text)
	}
}

func policyWith(paths ...string) string {
	var p lab.Policy
	for i, x := range paths {
		p.Files = append(p.Files, lab.File{ID: string(rune('a' + i)), Path: x, Kind: "knowledge"})
	}
	p.RequiredTopics, p.Grants = []string{}, []lab.Grant{}
	raw, _ := json.Marshal(p)
	return string(raw)
}

func TestRemoveWhileConnected(t *testing.T) {
	f := newFake(t)
	f.install()
	f.connect()
	write(t, f.at(driveFiles+"/sub/trip.md"), "copy")
	write(t, f.at(files+"/mine.md"), "mine")
	kept, e := f.Remove(context.Background(), false)
	if e != nil || !slices.Equal(kept, []string{files + "/mine.md"}) {
		t.Fatalf("%q %v", kept, e)
	}
	if f.exists(driveFiles) || f.exists(driveHome) || f.exists(units+"/"+driveUnit) || len(f.users) != 0 || f.text(files+"/mine.md") != "mine" {
		t.Fatalf("%q", f.list())
	}
	g := newFake(t)
	g.install()
	g.connect()
	if _, e := g.Remove(context.Background(), true); e != nil || !g.empty() {
		t.Fatalf("%v %q", e, g.list())
	}
}

func TestDisconnectIsCareful(t *testing.T) {
	f := newFake(t)
	f.install()
	f.connect()
	write(t, f.at(policy), policyWith("rule.md", "drive/trip.md"))
	before := f.contents()
	f.busy = func(ids []int) string {
		if !slices.Equal(ids, []int{f.users[fetcher]}) {
			t.Errorf("asked about %v", ids)
		}
		return "gc-context (process 5)"
	}
	if _, e := f.Disconnect(context.Background()); e == nil || !strings.Contains(e.Error(), "process 5") || !same2(before, f.contents()) {
		t.Fatal(e)
	}
	f.busy = func([]int) string { return "" }
	id := f.users[fetcher]
	f.users[fetcher] = 4242
	if _, e := f.Disconnect(context.Background()); e == nil || !strings.Contains(e.Error(), "not the one that setup made") || f.users[fetcher] != 4242 {
		t.Fatal(e)
	}
	f.users[fetcher] = id
	if text, e := f.Disconnect(context.Background()); e != nil || !strings.Contains(text, "The policy still lists files from Drive: b.") {
		t.Fatal(text, e)
	}
}

func TestBackupLeavesDriveOut(t *testing.T) {
	f := newFake(t)
	f.install()
	f.connect()
	write(t, f.at(driveFiles+"/trip.md"), "copy of a trip")
	write(t, f.at(files+"/drive.md"), "mine")
	write(t, f.at(policy), policyWith("rule.md", "drive/trip.md"))
	dir := t.TempDir()
	to, key := dir+"/b", dir+"/k"
	said, e := f.Save(to, key, time.Now())
	if e != nil || !strings.Contains(said, "Not in it: 1 files that come from GoreeCloud Drive") {
		t.Fatal(said, e)
	}
	b, _, e := ReadBackup(to, key)
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range b.Files {
		if strings.HasPrefix(x.Path, "drive/") {
			t.Errorf("saved %q", x.Path)
		}
	}
	if !slices.ContainsFunc(b.Files, func(x savedFile) bool { return x.Path == "drive.md" }) {
		t.Error("left out too much")
	}
	// A folder with that name which is not a copy is saved like any other.
	g := newFake(t)
	g.install()
	write(t, g.at(driveFiles+"/trip.md"), "my own")
	if x, e := g.gather(); e != nil || !slices.ContainsFunc(x.Files, func(x savedFile) bool { return x.Path == "drive/trip.md" }) {
		t.Fatal(e)
	}
}

func TestUpdateWhileConnected(t *testing.T) {
	f := newFake(t)
	f.install()
	f.connect()
	secret := f.text(driveSecret)
	write(t, f.at(units+"/"+driveUnit), "old unit")
	f.fresh("program 2")
	if text, e := f.PlanUpdate(); e != nil || !strings.Contains(text, "Service file replaced: "+units+"/"+driveUnit) {
		t.Fatal(text, e)
	}
	if _, e := f.Update(context.Background()); e != nil {
		t.Fatal(e)
	}
	if f.text(units+"/"+driveUnit) != unitText(driveUnit) || f.text(driveSecret) != secret || f.ran("systemctl restart "+driveTimer) != 1 {
		t.Fatalf("%q", f.commands)
	}
	// Back to a version that had the same connection.
	f.fresh("program 2")
	if _, e := f.Back(context.Background()); e != nil || f.text(units+"/"+driveUnit) != "old unit" || f.text(program) != "program" || f.ran("systemctl restart "+driveTimer) != 1 {
		t.Fatal(e, f.commands)
	}
	if f.log = (log{}); f.load() != nil || !f.log.connected() {
		t.Fatal("the connection is forgotten")
	}
	// A schedule that someone stopped stays stopped.
	f.fresh("program 3")
	f.stopped[driveTimer] = true
	if _, e := f.Update(context.Background()); e != nil || f.ran("systemctl restart "+driveTimer) != 0 {
		t.Fatal(e, f.commands)
	}
	delete(f.stopped, driveTimer)
	// Nor if it stops again a moment later.
	f.fresh("program 5")
	looks := 0
	f.failWhen = func(c string) bool {
		if c == "systemctl is-active --quiet "+driveTimer {
			looks++
		}
		return c == "systemctl is-active --quiet "+driveTimer && looks == 2
	}
	if _, e := f.Update(context.Background()); e == nil || !strings.Contains(e.Error(), "files from GoreeCloud Drive stopped again") || f.text(program) != "program 3" {
		t.Fatal(e, f.text(program))
	}
	// If the new version cannot run the schedule, the earlier one comes back.
	f.fresh("program 4")
	n := 0
	f.failWhen = func(c string) bool {
		if c == "systemctl restart "+driveTimer {
			n++
		}
		return c == "systemctl restart "+driveTimer && n == 1
	}
	if _, e := f.Update(context.Background()); e == nil || !strings.Contains(e.Error(), "files from GoreeCloud Drive did not start") || f.text(program) != "program 3" {
		t.Fatal(e, f.text(program))
	}
}

func TestBackNeedsTheSameConnection(t *testing.T) {
	f := newFake(t)
	f.install()
	f.fresh("program 2")
	if _, e := f.Update(context.Background()); e != nil {
		t.Fatal(e)
	}
	f.connect()
	before := f.contents()
	if _, e := f.Back(context.Background()); e == nil || !strings.Contains(e.Error(), "disconnect") || !same2(before, f.contents()) {
		t.Fatal(e)
	}
	if _, e := f.Disconnect(context.Background()); e != nil {
		t.Fatal(e)
	}
	if _, e := f.Back(context.Background()); e != nil || f.text(program) != "program" {
		t.Fatal(e)
	}
	g := newFake(t)
	g.install()
	g.connect()
	g.fresh("program 2")
	if _, e := g.Update(context.Background()); e != nil {
		t.Fatal(e)
	}
	if _, e := g.Disconnect(context.Background()); e != nil {
		t.Fatal(e)
	}
	if _, e := g.Back(context.Background()); e == nil || !strings.Contains(e.Error(), "no longer fits") {
		t.Fatal(e)
	}
}

func TestOverviewOfDrive(t *testing.T) {
	f := ready(t)
	if _, text := overview(t, f); strings.Contains(text, "Drive") {
		t.Fatal("Drive is mentioned to someone who does not use it")
	}
	f.finds(lab.FetchOK, "", at.Add(-time.Minute))
	f.connect()
	say := func(well bool, words ...string) {
		t.Helper()
		h, text := overview(t, f)
		if h.Well(at) != well {
			t.Errorf("well: %v\n%s", !well, text)
		}
		for _, w := range words {
			if !strings.Contains(text, w) {
				t.Errorf("no %q in:\n%s", w, text)
			}
		}
	}
	look := func() { _ = f.begun(driveUnit) }
	look()
	say(true, "From Drive    yes, last checked ", "nothing to do")
	f.finds(lab.FetchOK, "", at.Add(-4*time.Minute))
	look()
	say(false, "not checked lately")
	f.finds(lab.FetchAway, "x.md", at.Add(-4*time.Minute))
	look()
	say(false, "Approved      today 16:00, renews itself", "no answer, last checked", "Next: check GoreeCloud Drive, Identity and the network", "help drive")
	f.finds(lab.FetchDenied, "x.md", at)
	look()
	say(false, "paused because of GoreeCloud Drive", "stopped", "the file x.md is not there any more", "Next: put right")
	f.finds(lab.FetchSignIn, "", time.Unix(0, 0))
	look()
	say(false, "never checked", "refused the sign-in")
	f.finds(lab.FetchOK, "", at)
	look()
	f.stopped[driveTimer] = true
	say(false, "not looked at any more", "systemctl start "+driveTimer)
	delete(f.stopped, driveTimer)
	_ = os.Remove(f.at(driveFiles + "/.checked.json"))
	say(false, "nothing is known yet")
}

func TestApprovingLooksIntoDriveFirst(t *testing.T) {
	f := ready(t)
	text := "shown\nReview code: " + strings.Repeat("a", 64) + "\n"
	f.asked = answers(map[string]string{"review": text})
	if _, _, e := f.Review(context.Background(), false); e != nil || f.ran("systemctl start "+driveUnit) != 0 {
		t.Fatal(e)
	}
	f.connect()
	f.commands = nil
	if _, _, e := f.Review(context.Background(), false); e != nil || f.ran("systemctl start "+driveUnit) != 1 {
		t.Fatal(e, f.commands)
	}
	f.finds(lab.FetchAway, "", time.Now())
	if _, _, e := f.Review(context.Background(), false); e == nil || !strings.Contains(e.Error(), "does not answer") {
		t.Fatal(e)
	}
	f.begun = func(string) error { _ = os.Remove(filepath.Join(f.at(driveFiles), ".checked.json")); return errFake }
	if _, _, e := f.Review(context.Background(), false); e == nil {
		t.Fatal("shown without a look")
	}
}

func TestDriveUnits(t *testing.T) {
	u := driveUnits()[driveUnit]
	for _, want := range []string{"User=" + fetcher + "\n", "\nStartLimitIntervalSec=0\n", "\nRestrictAddressFamilies=AF_INET AF_INET6\n", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "ProtectSystem=strict", "ReadWritePaths=" + driveDesk + "\n", "LoadCredential=secret:" + driveSecret + "\n",
		"BindPaths=" + driveFiles + ":" + driveDesk + "\n", " -" + base + "/issuer -" + keysOf("issuer"), " -" + keysOf("agent") + " -" + conf + "\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(u, "PrivateNetwork") || strings.Contains(u, "SupplementaryGroups") || strings.Contains(u, "-secret "+driveSecret) {
		t.Error("too much or too little")
	}
	for name, text := range unitFiles() {
		if strings.Contains(text, "AF_INET") || strings.Contains(name, ".service") && !strings.Contains(text, "PrivateNetwork=yes") {
			t.Errorf("%s may use the network", name)
		}
	}
}
