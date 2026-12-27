//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ADR-0283 on real folders: what Windows says about them, and what take leaves behind. A test without administrator
// rights cannot make the administrators the owner of anything, so the account that owns what the test creates stands
// in for them; the rule itself, with the real accounts, is in folder_check_test.go.

// sandbox is a folder of the test with a check that ends its way up there.
type sandbox struct {
	t    *testing.T
	top  string
	mine string // owns what this test creates: the user, or the administrators when the test runs as one
	c    folderCheck
}

func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	top := t.TempDir()
	f, err := readFolderFacts(top)
	if err != nil || f.Owner == "" {
		t.Fatalf("owner of %s: %v", top, err)
	}
	s := &sandbox{t: t, top: top, mine: f.Owner}
	s.c = folderCheck{trusted: map[string]bool{s.mine: true, sidSystem: true}, read: readFolderFacts, list: listFolder,
		name: accountName, top: top, max: 1000}
	// The top hands down nothing but the two trusted accounts' rights, as a folder above should.
	s.rights(top, true, s.full())
	return s
}

// full: the test's account and SYSTEM, for the folder and what is created in it.
func (s *sandbox) full() string { return "(A;OICI;FA;;;" + s.mine + ")(A;OICI;FA;;;SY)" }

// ours: the rights take gives in this sandbox.
func (s *sandbox) ours() folderRights {
	return folderRights{owner: s.mine, full: []string{s.mine, sidSystem}}
}

// rights sets the access list of path from SDDL entries; cut: nothing is taken from the folder above.
func (s *sandbox) rights(path string, cut bool, entries string) {
	s.t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:" + entries)
	if err != nil {
		s.t.Fatalf("%s: %v", entries, err)
	}
	list, _, err := sd.DACL()
	if err != nil {
		s.t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if cut {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, list, nil); err != nil {
		s.t.Fatalf("rights of %s: %v", path, err)
	}
}

func (s *sandbox) mkdir(path string) string {
	s.t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		s.t.Fatal(err)
	}
	return path
}

func (s *sandbox) write(path string) string {
	s.t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		s.t.Fatal(err)
	}
	return path
}

func (s *sandbox) facts(path string) folderFacts {
	s.t.Helper()
	f, err := readFolderFacts(path)
	if err != nil || !f.Exists {
		s.t.Fatalf("%s: exists %v, %v", path, f.Exists, err)
	}
	return f
}

// who: the accounts an access list gives full control, and whether it names anyone else; sorted.
func who(f folderFacts) (full []string, others []string) {
	for _, e := range f.Entries {
		if e.Kind == accessAllows && e.Rights == fullControl {
			full = append(full, e.SID)
		} else {
			others = append(others, e.SID)
		}
	}
	sort.Strings(full)
	return slices.Compact(full), others
}

// descriptor: owner and access list as Windows writes them, to see that nothing changed.
func descriptor(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return sd.String()
}

func cut(t *testing.T, path string) bool {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	return control&windows.SE_DACL_PROTECTED != 0
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	cmd := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if out, err := exec.Command(cmd, "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
}

func (s *sandbox) wantOurs(what, path string) {
	s.t.Helper()
	full, others := who(s.facts(path))
	want := []string{s.mine, sidSystem}
	sort.Strings(want)
	if !slices.Equal(full, want) || len(others) != 0 {
		s.t.Errorf("%s %s: full control for %q, other entries for %q; want only %q", what, path, full, others, want)
	}
}

// A folder that is missing never has the rights the folder above hands down: they are its own from the first moment.
func TestAMissingFolderIsCreatedWithItsRightsAndNoOthers(t *testing.T) {
	s := newSandbox(t)
	// The folder above hands down a right to write, as %ProgramData% does to what is created in it.
	s.rights(s.top, true, s.full()+"(A;OICIIO;0x1301bf;;;BU)")
	plain := s.mkdir(filepath.Join(s.top, "plain"))
	if found := s.c.inspect(plain); len(found) == 0 {
		t.Fatalf("a folder created the plain way is expected to be open to the users here: %+v", s.facts(plain))
	}
	path := filepath.Join(s.top, "vordr", "state")
	if err := s.c.take(serviceFolder{what: "state_dir", path: path, rights: s.ours(), closed: true}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Dir(path), path} {
		s.wantOurs("created", p)
		if f := s.facts(p); f.Owner != s.mine || !f.Dir {
			t.Errorf("%s: owner %s, folder %v", p, f.Owner, f.Dir)
		}
		if !cut(t, p) {
			t.Errorf("%s takes rights from the folder above", p)
		}
	}
	s.wantOurs("a file created in it", s.write(filepath.Join(path, "identity.key")))
	if found := s.c.inspect(path); len(found) != 0 {
		t.Errorf("the created folder is not taken a second time: %+v", found)
	}
	// The next install-service finds the same folder and leaves it the same.
	if err := s.c.take(serviceFolder{what: "state_dir", path: path, rights: s.ours(), closed: true}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, filepath.Join(path, "identity.key")} {
		s.wantOurs("after a second take", p)
	}
	if f := s.facts(path); f.Owner != s.mine || !cut(t, path) {
		t.Errorf("after a second take: owner %s, cut off %v", f.Owner, cut(t, path))
	}
}

// A folder that is there and passes gets its rights again, and nothing in it keeps a right of its own.
func TestAFolderThatIsThereGetsItsRightsAgainWithAllInIt(t *testing.T) {
	s := newSandbox(t)
	path := s.mkdir(filepath.Join(s.top, "vordr"))
	s.rights(path, true, s.full()+"(A;OICI;0x1200a9;;;BU)") // users read: no reason to refuse
	key := s.write(filepath.Join(path, "identity.key"))
	s.rights(key, false, "(A;;FR;;;BU)") // someone once let the users read this one file
	runs := s.mkdir(filepath.Join(path, "runs"))
	s.rights(runs, true, s.full()+"(A;OICI;0x1200a9;;;BU)") // a folder with rights of its own
	run := s.write(filepath.Join(runs, "1.json"))
	if _, others := who(s.facts(key)); len(others) == 0 {
		t.Fatalf("the test's own setup: no entry for the users on %s", key)
	}
	if err := s.c.take(serviceFolder{what: "state_dir", path: path, rights: s.ours(), closed: true}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, key, runs, run} {
		s.wantOurs("after take", p)
	}
	if !cut(t, path) {
		t.Errorf("%s takes rights from the folder above", path)
	}
	if cut(t, runs) {
		t.Errorf("%s keeps rights of its own", runs)
	}
	// The binary's folder is only looked at: its rights stay as they are.
	program := s.mkdir(filepath.Join(s.top, "Vordr"))
	s.rights(program, true, s.full()+"(A;OICI;0x1200a9;;;BU)")
	before := descriptor(t, program)
	if err := s.c.take(serviceFolder{what: "the folder of the binary", path: program, rights: s.ours()}); err != nil {
		t.Fatal(err)
	}
	if after := descriptor(t, program); after != before {
		t.Errorf("a folder that is not closed changed: %s, was %s", after, before)
	}
}

func TestAFolderOthersCanChangeIsRefusedAndStaysAsItIs(t *testing.T) {
	s := newSandbox(t)
	path := s.mkdir(filepath.Join(s.top, "vordr"))
	s.rights(path, true, s.full()+"(A;OICI;0x1301bf;;;BU)") // users modify
	key := s.write(filepath.Join(path, "identity.key"))
	wantFindings(t, path, s.c.inspect(path), "open_to_others "+path+" "+sidUsers, "open_to_others "+key+" "+sidUsers)
	before, keyBefore := descriptor(t, path), descriptor(t, key)
	err := s.c.take(serviceFolder{what: "state_dir", path: path, rights: s.ours(), closed: true})
	if err == nil {
		t.Fatal("taken")
	}
	if !strings.HasPrefix(err.Error(), "open_to_others: "+path+" may be changed by "+sidUsers) {
		t.Errorf("the step's error does not say the state: %v", err)
	}
	if after, keyAfter := descriptor(t, path), descriptor(t, key); after != before || keyAfter != keyBefore {
		t.Errorf("refused, but changed:\n %s\n %s\nwas\n %s\n %s", after, keyAfter, before, keyBefore)
	}
	// One file in a closed folder is enough.
	closedPath := s.mkdir(filepath.Join(s.top, "closed"))
	s.rights(closedPath, true, s.full())
	left := s.write(filepath.Join(closedPath, "left"))
	s.rights(left, false, "(A;;0x1301bf;;;BU)")
	wantFindings(t, closedPath, s.c.inspect(closedPath), "open_to_others "+left+" "+sidUsers)
	if err := s.c.take(serviceFolder{path: closedPath, rights: s.ours(), closed: true}); err == nil {
		t.Error("taken with a file the users may change")
	}
	if _, others := who(s.facts(left)); len(others) != 1 {
		t.Errorf("refused, but %s changed", left)
	}
}

// The finding itself: a folder that belongs to an account which is none of the machine's.
func TestAFolderOfAnotherOwnerIsRefused(t *testing.T) {
	s := newSandbox(t)
	path := s.mkdir(filepath.Join(s.top, "vordr"))
	// SYSTEM and the administrators alone may change it, as granting those two rights left it; its owner may only
	// read, and can still open it again at any time. (Reading, so that a test without administrator rights can look.)
	s.rights(path, true, "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;"+s.mine+")")
	strict := s.c
	strict.trusted = map[string]bool{sidSystem: true, sidAdministrators: true}
	if s.mine == sidAdministrators {
		// Run as administrator, what the test creates is the administrators': another account must stand in.
		strict.trusted = map[string]bool{sidSystem: true}
	}
	got := strict.inspect(path)
	if !slices.ContainsFunc(got, func(f folderFinding) bool {
		return f.Problem == folderForeignOwner && f.Path == path && f.SID == s.mine && f.Place == placeTaken
	}) {
		t.Errorf("no foreign_owner for %s of %s: %+v", path, s.mine, got)
	}
	if slices.ContainsFunc(got, func(f folderFinding) bool { return f.Problem == folderUnreadable }) {
		t.Errorf("the test's own setup: something was not read: %+v", got)
	}
	before := descriptor(t, path)
	if err := strict.take(serviceFolder{path: path, rights: s.ours(), closed: true}); err == nil {
		t.Error("taken")
	}
	if after := descriptor(t, path); after != before {
		t.Errorf("refused, but changed: %s, was %s", after, before)
	}
	// Put back so that the test can remove its folder.
	s.rights(path, true, s.full())
}

func TestALinkIsNotFollowed(t *testing.T) {
	s := newSandbox(t)
	elsewhere := s.mkdir(filepath.Join(s.top, "elsewhere"))
	s.rights(elsewhere, true, s.full()+"(A;OICI;0x1301bf;;;BU)")
	s.write(filepath.Join(elsewhere, "agent.yaml"))
	link := filepath.Join(s.top, "vordr")
	junction(t, link, elsewhere)
	if f := s.facts(link); !f.Link || f.Owner != "" || len(f.Entries) != 0 {
		t.Errorf("a junction: %+v", f)
	}
	wantFindings(t, link, s.c.inspect(link), "link "+link)
	before := descriptor(t, elsewhere)
	if err := s.c.take(serviceFolder{path: link, rights: s.ours(), closed: true}); err == nil {
		t.Error("a junction was taken")
	}
	if after := descriptor(t, elsewhere); after != before {
		t.Errorf("what the junction points at changed: %s, was %s", after, before)
	}
	// In a folder that is the agent's, and above one.
	path := s.mkdir(filepath.Join(s.top, "state"))
	s.rights(path, true, s.full())
	inside := filepath.Join(path, "runs")
	junction(t, inside, elsewhere)
	wantFindings(t, path, s.c.inspect(path), "link "+inside)
	wantFindings(t, "below a link", s.c.inspect(filepath.Join(link, "state")), "link "+link)
	if err := os.Remove(inside); err != nil { // only the junction, so that the test's folder can be removed
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
}

func TestBelowAFolderOthersCanReplaceNothingIsCreated(t *testing.T) {
	s := newSandbox(t)
	above := s.mkdir(filepath.Join(s.top, "tools"))
	s.rights(above, true, s.full()+"(A;;0x1301bf;;;BU)") // users may rename it, as a folder in a volume's root
	path := filepath.Join(above, "vordr")
	got := s.c.inspect(path)
	wantFindings(t, path, got, "open_to_others "+above+" "+sidUsers)
	if len(got) == 1 && got[0].Place != placeAbove {
		t.Errorf("place %d", got[0].Place)
	}
	if err := s.c.take(serviceFolder{path: path, rights: s.ours(), closed: true}); err == nil {
		t.Error("taken")
	}
	if f, err := readFolderFacts(path); err != nil || f.Exists {
		t.Errorf("refused, but %s was created (%v)", path, err)
	}
}

// The rule against the folders of the machine the test runs on, with the real accounts: a folder that is missing
// below %ProgramData% and %ProgramFiles% passes, and %ProgramData% itself is open to the users, which is why a folder
// created there the plain way is not safe.
func TestWindowsOwnFoldersPassAsFoldersAbove(t *testing.T) {
	c := systemFolders()
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"ProgramData", "ProgramFiles"} {
		path := filepath.Join(os.Getenv(env), "vordr-test-"+hex.EncodeToString(random))
		if f, err := readFolderFacts(path); err != nil || f.Exists {
			t.Fatalf("%s: exists %v, %v", path, f.Exists, err)
		}
		if found := c.inspect(path); len(found) != 0 {
			for _, one := range found {
				t.Errorf("%%%s%%: %s %s", env, one.Problem, c.state(one))
			}
		}
	}
	data := os.Getenv("ProgramData")
	got := c.judge(data, mustFacts(t, data), placeTaken)
	if !slices.ContainsFunc(got, func(f folderFinding) bool { return f.Problem == folderOpenToOthers && f.SID == sidUsers }) {
		t.Errorf("%%ProgramData%% as a folder to take: %+v", got)
	}
	if n := accountName(sidSystem); n == "" {
		t.Error("no name for SYSTEM")
	}
	// What this test's own account creates is none of the machine's; run as administrator it is the administrators'.
	own := t.TempDir()
	mine := mustFacts(t, own).Owner
	refused := slices.ContainsFunc(c.inspect(own), func(f folderFinding) bool {
		return f.Problem == folderForeignOwner && f.Path == own && f.SID == mine
	})
	if machines := machineAccounts()[mine]; refused == machines {
		t.Errorf("a folder of %s: refused as another account's %v, one of the machine's accounts %v", mine, refused, machines)
	}
}

func mustFacts(t *testing.T, path string) folderFacts {
	t.Helper()
	f, err := readFolderFacts(path)
	if err != nil || !f.Exists {
		t.Fatalf("%s: exists %v, %v", path, f.Exists, err)
	}
	return f
}

// The rights install-service gives, as Windows reads them.
func TestTheAgentsRightsAsWindowsReadsThem(t *testing.T) {
	for name, tc := range map[string]struct {
		rights folderRights
		want   map[string]uint32
	}{
		"closed":  {closedRights, map[string]uint32{sidSystem: fullControl, sidAdministrators: fullControl}},
		"program": {programRights, map[string]uint32{sidSystem: fullControl, sidAdministrators: fullControl, sidUsers: readAndRun}},
	} {
		sd, err := windows.SecurityDescriptorFromString(tc.rights.sddl())
		if err != nil {
			t.Fatalf("%s: %s: %v", name, tc.rights.sddl(), err)
		}
		owner, _, err := sd.Owner()
		if err != nil || owner.String() != sidAdministrators {
			t.Errorf("%s: owner %v, %v", name, owner, err)
		}
		if control, _, err := sd.Control(); err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("%s: takes rights from the folder above (%v)", name, err)
		}
		list, _, err := sd.DACL()
		if err != nil || list == nil {
			t.Fatalf("%s: no access list: %v", name, err)
		}
		got := map[string]uint32{}
		for i := range uint32(list.AceCount) {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(list, i, &ace); err != nil {
				t.Fatal(err)
			}
			both := uint8(windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE)
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != both {
				t.Errorf("%s: entry %d of kind %d with flags %#x", name, i, ace.Header.AceType, ace.Header.AceFlags)
			}
			got[(*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()] = uint32(ace.Mask)
		}
		if len(got) != len(tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
		for sid, rights := range tc.want {
			if got[sid] != rights {
				t.Errorf("%s: %s has %#x, want %#x", name, sid, got[sid], rights)
			}
		}
	}
	if list := emptyAccessList(); list == nil || list.AceCount != 0 {
		t.Errorf("the empty access list: %+v", list)
	}
}

// A file the running agent holds open, its log for one, is read all the same: the look asks for no access to its
// content.
func TestAFileSomeoneHoldsOpenIsStillRead(t *testing.T) {
	s := newSandbox(t)
	path := s.write(filepath.Join(s.top, "agent.log"))
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if _, err := os.ReadFile(path); err == nil {
		t.Fatal("the test's own setup: the file is not held alone")
	}
	if f, err := readFolderFacts(path); err != nil || !f.Exists || f.Dir || f.Owner != s.mine {
		t.Errorf("a file held open: %+v, %v", f, err)
	}
}

// With administrator rights the folder is the administrators' from its first moment. Without them the administrators
// cannot be made the owner, and the test says so instead of passing.
func TestAsAdministratorAFolderIsCreatedForSystemAndTheAdministrators(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs administrator rights: only an administrator can create a folder that belongs to the administrators")
	}
	top := t.TempDir()
	c := systemFolders()
	c.top = top
	sd, err := windows.SecurityDescriptorFromString(closedRights.sddl())
	if err != nil {
		t.Fatal(err)
	}
	if err := closeFolder(top, sd); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(top, "vordr", "state")
	if err := c.take(serviceFolder{what: "state_dir", path: path, rights: closedRights, closed: true}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Dir(path), path} {
		f := mustFacts(t, p)
		full, others := who(f)
		if f.Owner != sidAdministrators || !slices.Equal(full, []string{sidSystem, sidAdministrators}) || len(others) != 0 {
			t.Errorf("%s: owner %s, full control %q, others %q", p, f.Owner, full, others)
		}
	}
	if found := c.inspect(path); len(found) != 0 {
		t.Errorf("not taken a second time: %+v", found)
	}
}
