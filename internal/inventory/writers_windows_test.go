package inventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/psewar/vordr/internal/protocol"
)

// modify: what "Modify" in the access list of a file or folder gives - read, write, run, delete.
const modify = 0x001301bf

// openToOthers lets the ordinary accounts of the host (BUILTIN\Users) change the entry at path, and only that
// entry; the returned function takes that away again.
func openToOthers(t *testing.T, path string) func() {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	open, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: modify, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(users)},
	}}, old)
	if err != nil {
		t.Fatal(err)
	}
	set := func(acl *windows.ACL) {
		t.Helper()
		// What the entry inherits is worked out anew by the system, so putting the old list back leaves it as it was.
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil,
			acl, nil); err != nil {
			t.Fatal(err)
		}
	}
	set(open)
	return func() { set(old) }
}

// self: the account the tests run as, as an update would run.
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

// accessList gives the entry at path the access list rules describes and nothing it would inherit: SYSTEM, the
// Administrators and the account of the tests may do everything, rules come on top. "none" stands for an entry
// without an access list, which every account may change.
func accessList(t *testing.T, path, rules string) {
	t.Helper()
	var dacl *windows.ACL
	if rules != "none" {
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + self(t).sid.String() +
			")" + rules)
		if err != nil {
			t.Fatal(err)
		}
		if dacl, _, err = sd.DACL(); err != nil {
			t.Fatal(err)
		}
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// Who can change an entry, by the rules of its access list (ADR-0282). In the location no other account may have
// any right that changes an entry or adds to a folder, also not through a rule that only new entries take over. In
// a folder above, other accounts may add - every account may in a drive's root - but not put something else in the
// place of an entry.
func TestWhoCanChangeAnEntryByItsAccessList(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	me := self(t)
	const no, users, everyone = "", "S-1-5-32-545", "S-1-1-0"
	for _, c := range []struct {
		name   string
		rules  string
		inside string // who the judgement names for an entry of the location; "" for none
		above  string // and for a folder above
	}{
		{"only its account and the administrators", "", no, no},
		{"others read and run", "(A;OICI;0x1200a9;;;BU)", no, no},
		{"others add a file", "(A;;0x0002;;;BU)", users, no},
		{"others add a folder", "(A;;0x0004;;;BU)", users, no},
		{"others change attributes", "(A;;0x0100;;;BU)", users, no},
		{"others change what is created there", "(A;OICIIO;0x1301bf;;;BU)", users, no},
		{"others get every right over what is created there", "(A;OICIIO;GA;;;WD)", everyone, no},
		{"whoever creates an entry owns it", "(A;OICIIO;GA;;;CO)", no, no},
		{"every app package gets every right", "(A;OICI;FA;;;AC)", no, no},
		{"a capability of an app package gets every right", "(A;OICI;FA;;;S-1-15-3-1)", no, no},
		{"others delete entries", "(A;;0x0040;;;BU)", users, users},
		{"others delete the folder", "(A;;SD;;;BU)", users, users},
		{"others change the access list", "(A;;WD;;;BU)", users, users},
		{"others take the folder over", "(A;;WO;;;BU)", users, users},
		{"others modify", "(A;OICI;0x1301bf;;;BU)", users, users},
		{"others modify under a condition", `(XA;OICI;0x1301bf;;;BU;(@User.Title=="x"))`, users, users},
		{"a denial under a condition", `(XD;;FA;;;BU;(@User.Title=="x"))`, no, no},
		{"a denial for some, the right for all", "(D;;FA;;;BU)(A;;0x1301bf;;;WD)", everyone, everyone},
		{"a denial alone", "(D;;FA;;;BU)", no, no},
		{"no access list", "none", "no access list", "no access list"},
	} {
		accessList(t, sub, c.rules)
		for p, want := range map[part]string{inside: c.inside, above: c.above} {
			got := judge(t, sub, me, p)
			if (want == "") != (got == "") || !strings.Contains(got, want) {
				t.Errorf("%s, part %d: %q, want %q", c.name, p, got, want)
			}
		}
	}

	// The owner can give itself every right: an entry of another account is no entry of the location's account.
	accessList(t, sub, "")
	if err := windows.SetNamedSecurityInfo(sub, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, me.sid, nil,
		nil, nil); err != nil {
		t.Fatal(err)
	}
	service, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	if got := judge(t, sub, account{sid: service}, inside); !strings.Contains(got, "belongs to") ||
		!strings.Contains(got, me.sid.String()) {
		t.Errorf("an entry of another account: %q", got)
	}
	if got := judge(t, sub, me, inside); got != "" {
		t.Errorf("an entry of its own account: %q", got)
	}
	if got := judge(t, filepath.Join(dir, "missing"), me, inside); got != "" {
		t.Errorf("what is not there: %q", got)
	}
}

// What Windows installs itself is in nobody's hands but the administrators': a program there is accepted, whoever
// the update runs as.
func TestAProgramOfWindowsIsAccepted(t *testing.T) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	w := &writers{ctx: context.Background(), as: account{sid: system}}
	if got := w.program(filepath.Join(dir, "cmd.exe")); got != "" {
		t.Errorf("%s", got)
	}
}

// A path beyond the classic length limit is judged like any other: the Go runtime lifts that limit for the whole
// process, so the look needs no path form of its own.
func TestALongPathIsJudged(t *testing.T) {
	dir := t.TempDir()
	for len(dir) < 300 {
		dir = filepath.Join(dir, strings.Repeat("a", 40))
	}
	file := filepath.Join(dir, "file")
	write(t, file, "")
	me := self(t)
	if got := judge(t, file, me, inside); got != "" {
		t.Errorf("a file nobody else can change: %q", got)
	}
	closeAgain := openToOthers(t, file)
	if got := judge(t, file, me, inside); !strings.Contains(got, "can be changed by") {
		t.Errorf("a file the users can change: %q", got)
	}
	closeAgain()
}

// A junction is judged itself, not what it leads to: where a link in a location leads is the choice of whoever may
// write the location. Asked by name, Windows would answer for the folder behind it.
func TestAJunctionIsJudgedItself(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	me := self(t)
	closeAgain := openToOthers(t, target)
	defer closeAgain()
	if got := judge(t, target, me, inside); !strings.Contains(got, "can be changed by") {
		t.Fatalf("the folder the users can change: %q", got)
	}
	if got := judge(t, link, me, inside); got != "" {
		t.Errorf("the junction to it: %q", got)
	}
}

// A virtual environment under Windows starts the interpreter it was made from: Scripts\python.exe only hands over to
// the python.exe in the folder pyvenv.cfg names as home. That one is judged like the environment's own (ADR-0282).
func TestTheInterpreterAnEnvironmentWasMadeFromIsJudged(t *testing.T) {
	loc, site := venvLocation(t)
	base := filepath.Join(t.TempDir(), "Python")
	write(t, filepath.Join(base, "python.exe"), "")
	write(t, filepath.Join(loc.Path, "pyvenv.cfg"), "home = "+base+"\r\ninclude-system-site-packages = false\r\n")
	if got := basePython(loc.Path); got != filepath.Join(base, "python.exe") {
		t.Fatalf("the interpreter behind the environment: %q", got)
	}
	pm := &fakePM{t: t, site: site, plan: map[string]string{"requests": "2.32.3", "urllib3": "2.5.0"}, install: true}
	u := newUpdater(t, pm, vetAll(nil))
	for _, path := range []string{filepath.Join(base, "python.exe"), base} {
		closeAgain := openToOthers(t, path)
		res := u.Update(context.Background(), loc, "", func() error { return nil })
		if res.Code != protocol.CodePrecheckWritableByOthers || !strings.Contains(res.Detail, path) || len(pm.calls) != 0 {
			t.Errorf("%s: %s %q, started %v", path, res.Code, res.Detail, pm.calls)
		}
		closeAgain()
	}
	if res := u.Update(context.Background(), loc, "", func() error { return nil }); res.Code != protocol.CodeOK {
		t.Errorf("no other account can write any more: %s %q", res.Code, res.Detail)
	}
}
