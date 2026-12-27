//go:build !windows

package inventory

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/protocol"
)

// openToOthers lets every account write to path; the returned function takes that away again.
func openToOthers(t *testing.T, path string) func() {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	chmod(t, path, info.Mode().Perm()|0o002)
	return func() { chmod(t, path, info.Mode().Perm()) }
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// self: the account the tests run as, as an update of a location of its own would run.
func self(t *testing.T) account {
	t.Helper()
	a, err := runsAs("")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// judge asks about one entry.
func judge(t *testing.T, path string, a account, p part) string {
	t.Helper()
	return (&writers{ctx: context.Background(), as: a}).entry(path, p)
}

// Who can change an entry, by owner and permission bits (ADR-0282). An entry of a location takes no writer but its
// account; a folder above may be open to all if it is sticky, as /tmp is.
func TestWhoCanChangeAnEntry(t *testing.T) {
	dir := t.TempDir()
	file, sub := filepath.Join(dir, "file"), filepath.Join(dir, "sub")
	write(t, file, "")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	me := self(t)
	for _, c := range []struct {
		name string
		path string
		mode os.FileMode
		part part
		why  string // "" for an entry only the account can change
	}{
		{"a file of its account", file, 0o644, inside, ""},
		{"a file for all", file, 0o646, inside, "every account"},
		{"a folder for all", sub, 0o777, inside, "every account"},
		{"a sticky folder for all, in the location", sub, 0o777 | os.ModeSticky, inside, "every account"},
		{"a sticky folder for all, above", sub, 0o777 | os.ModeSticky, above, ""},
		{"a folder for all, above", sub, 0o757, above, "every account"},
		{"a folder for its group, above", sub, 0o775, above, groupWhy(me)},
		{"a file for its group", file, 0o664, inside, groupWhy(me)},
	} {
		chmod(t, c.path, c.mode)
		got := judge(t, c.path, me, c.part)
		if (c.why == "") != (got == "") || !strings.Contains(got, c.why) {
			t.Errorf("%s: %q, want %q", c.name, got, c.why)
		}
		chmod(t, c.path, 0o755)
	}

	// The same file, judged for an update that runs as another account: it belongs to someone else. That is a
	// location whose folder is root's and whose content another account's - the update would run as root.
	other := account{uid: 0}
	if os.Geteuid() == 0 {
		other = account{uid: 4242}
		if err := os.Chown(file, 4343, 4343); err != nil {
			t.Fatal(err)
		}
	}
	if got := judge(t, file, other, inside); !strings.Contains(got, "belongs to another account") {
		t.Errorf("a file of another account: %q", got)
	}

	// A link has no permissions of its own, and what is not there cannot be changed.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(sub, link); err != nil {
		t.Fatal(err)
	}
	chmod(t, sub, 0o777)
	for _, path := range []string{link, filepath.Join(dir, "missing")} {
		if got := judge(t, path, me, inside); got != "" {
			t.Errorf("%s: %q", path, got)
		}
	}
}

// groupWhy: what the judgement of an entry its group can write must say - nothing when the group is the account's
// own (a group of its name, its primary one), otherwise that its group can write.
func groupWhy(a account) string {
	if a.own(uint32(os.Getegid())) {
		return ""
	}
	return "its group"
}

// A group that is not the account's own does not count as the account, whatever its name: the entry is refused.
// The account's own group does.
func TestOnlyTheAccountsOwnGroupMayWrite(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	write(t, file, "")
	chmod(t, file, 0o664)
	gid := uint32(os.Getegid())
	for _, c := range []struct {
		name string
		a    account
		ok   bool
	}{
		{"its own group", account{uid: uint32(os.Geteuid()), group: gid, hasGroup: true}, true},
		{"another group", account{uid: uint32(os.Geteuid()), group: gid + 1, hasGroup: true}, false},
		{"no group of its own", account{uid: uint32(os.Geteuid())}, false},
	} {
		if got := judge(t, file, c.a, inside); (got == "") != c.ok {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}

// The folders above a location are judged as the path is written and as it resolves: where another account can put
// something else in the place of an entry, the location is not the one that was looked at.
func TestTheFoldersAboveALocationAreJudged(t *testing.T) {
	base := t.TempDir()
	open, sticky := filepath.Join(base, "open"), filepath.Join(base, "sticky")
	for _, venv := range []string{filepath.Join(open, "venv"), filepath.Join(sticky, "venv")} {
		write(t, filepath.Join(venv, "pyvenv.cfg"), "")
	}
	chmod(t, open, 0o777)
	chmod(t, sticky, 0o777|os.ModeSticky)
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(open, "venv"), link); err != nil {
		t.Fatal(err)
	}
	w := &writers{ctx: context.Background(), as: self(t)}
	for path, named := range map[string]string{
		filepath.Join(open, "venv"):   open,
		link:                          open, // written elsewhere, it resolves into the open folder
		filepath.Join(sticky, "venv"): "",
	} {
		if got := w.location(path); (named == "") != (got == "") || !strings.HasPrefix(got, named) {
			t.Errorf("%s: %q, want the entry %q", path, got, named)
		}
	}
}

// The interpreter of a virtual environment is a link to the one it was made from, outside the location. An update
// starts that one, so it is judged with the folder that holds it (ADR-0282).
func TestTheInterpreterBehindAnEnvironmentIsJudged(t *testing.T) {
	loc, site := venvLocation(t)
	real := filepath.Join(t.TempDir(), "python", "bin", "python3")
	write(t, real, "")
	if err := os.Remove(pythonOf(loc.Path)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, pythonOf(loc.Path)); err != nil {
		t.Fatal(err)
	}
	pm := &fakePM{t: t, site: site, plan: map[string]string{"requests": "2.32.3", "urllib3": "2.5.0"}, install: true}
	u := newUpdater(t, pm, vetAll(nil))
	for _, path := range []string{real, filepath.Dir(real)} {
		closeAgain := openToOthers(t, path)
		res := u.Update(context.Background(), loc, "", func() error { return nil })
		if res.Code != protocol.CodePrecheckWritableByOthers || !names(res.Detail, path) || len(pm.calls) != 0 {
			t.Errorf("%s: %s %q, started %v", path, res.Code, res.Detail, pm.calls)
		}
		closeAgain()
	}
	if res := u.Update(context.Background(), loc, "", func() error { return nil }); res.Code != protocol.CodeOK {
		t.Errorf("no other account can write any more: %s %q", res.Code, res.Detail)
	}
}

// As root the agent hands an update to the owner of the location's folder (asOwner), and the look judges for that
// account: its own entries and root's are fine, an entry of a third account is not. A location whose folder is
// root's is updated as root, and there every entry of another account is one too many (ADR-0282).
func TestAsRootTheLookJudgesForTheOwnerOfTheLocation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: only root hands an update to another account")
	}
	const owner, third = 4242, 4343
	loc, site := venvLocation(t)
	meta := filepath.Join(site, "requests-2.31.0.dist-info", "METADATA")
	give := func(path string, uid int) {
		t.Helper()
		if err := os.Lchown(path, uid, uid); err != nil {
			t.Fatal(err)
		}
	}
	err := filepath.WalkDir(loc.Path, func(path string, _ fs.DirEntry, err error) error {
		if err == nil {
			err = os.Lchown(path, owner, owner)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	u := newUpdater(t, &fakePM{t: t, site: site}, vetAll(nil))
	look := func() UpdateResult { return u.soleWriter(context.Background(), loc) }
	if a, err := runsAs(loc.Path); err != nil || a.uid != owner {
		t.Fatalf("the account of the update: %v %v, want uid %d", a, err, owner)
	}
	if res := look(); res.Code != "" {
		t.Fatalf("a location of one account: %s %q", res.Code, res.Detail)
	}
	give(meta, 0)
	if res := look(); res.Code != "" {
		t.Errorf("with a file of root in it: %s %q", res.Code, res.Detail)
	}
	give(meta, third)
	res := look()
	if res.Code != protocol.CodePrecheckWritableByOthers || !strings.Contains(res.Detail, meta) ||
		!strings.Contains(res.Detail, "run as uid 4242") {
		t.Errorf("with a file of a third account in it: %s %q", res.Code, res.Detail)
	}
	give(meta, owner)
	give(loc.Path, 0)
	res = look()
	if res.Code != protocol.CodePrecheckWritableByOthers || !strings.Contains(res.Detail, "belongs to another account") ||
		!strings.Contains(res.Detail, "run as root") {
		t.Errorf("a folder of root with another account's content: %s %q", res.Code, res.Detail)
	}
}

// A program is judged with the folder that holds it and through its links: the interpreter of a virtual environment
// is a link to the one it was made from.
func TestAProgramIsJudgedWhereItLeads(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "python", "bin", "python3")
	write(t, real, "")
	venv := filepath.Join(base, "venv")
	if err := os.MkdirAll(filepath.Join(venv, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, pythonOf(venv)); err != nil {
		t.Fatal(err)
	}
	w := &writers{ctx: context.Background(), as: self(t)}
	if got := w.program(pythonOf(venv)); got != "" {
		t.Errorf("an interpreter nobody else can change: %q", got)
	}
	for _, path := range []string{real, filepath.Dir(real), filepath.Dir(filepath.Dir(real))} {
		closeAgain := openToOthers(t, path)
		if got := w.program(pythonOf(venv)); !strings.HasPrefix(got, path+" ") {
			t.Errorf("%s open to all: %q", path, got)
		}
		closeAgain()
	}
	if got := w.program("python3"); !strings.Contains(got, "no full path") {
		t.Errorf("a name: %q", got)
	}
}
