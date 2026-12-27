package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The rule of ADR-0283 on a file system that is only described: which folders install-service takes over. The
// accounts and rights are those Windows gives its own folders; folder_windows_test.go reads real ones.

const (
	sidSomeone       = "S-1-5-21-1111111111-2222222222-3333333333-1001" // an account that is no administrator
	sidAuthenticated = "S-1-5-11"
	sidCreatorOwner  = "S-1-3-0"

	fullControl   = 0x001F_01FF
	modify        = 0x0013_01BF // read, write and delete, but not what lies in a folder against its own rights
	readAndRun    = 0x0012_00A9
	genericAll    = rightGenericAll
	genericReadEx = 0xA000_0000
)

// volumeRoot is the root the described paths start at: an absolute path on the platform the test runs on.
var volumeRoot = filepath.VolumeName(os.TempDir()) + string(filepath.Separator)

func under(parts ...string) string { return filepath.Join(append([]string{volumeRoot}, parts...)...) }

func allows(sid string, rights uint32) accessEntry {
	return accessEntry{SID: sid, Kind: accessAllows, Rights: rights}
}

// handsDown: an entry that holds for what is created in the folder, not for the folder itself.
func handsDown(sid string, rights uint32) accessEntry {
	return accessEntry{SID: sid, Kind: accessAllows, Rights: rights, InheritOnly: true}
}

func folder(owner string, entries ...accessEntry) folderFacts {
	return folderFacts{Exists: true, Dir: true, Owner: owner, Entries: entries}
}

func file(owner string, entries ...accessEntry) folderFacts {
	return folderFacts{Exists: true, Owner: owner, Entries: entries}
}

// closed: a folder or file as install-service leaves it.
func closed() []accessEntry {
	return []accessEntry{allows(sidSystem, fullControl), allows(sidAdministrators, fullControl)}
}

// described is a file system by its facts; a path that is not in it is missing.
type described struct {
	facts   map[string]folderFacts
	broken  map[string]error // paths that cannot be read or listed
	read    []string         // what was read, in order
	listed  []string
	bound   int
	account map[string]string
}

// windowsFolders: a volume with %ProgramData% and %ProgramFiles% as Windows sets them up.
func windowsFolders() *described {
	return &described{bound: maxFolderEntries, broken: map[string]error{},
		account: map[string]string{sidSomeone: `HOST\someone`, sidUsers: `BUILTIN\Users`},
		facts: map[string]folderFacts{
			volumeRoot: folder(sidTrustedInstaller, allows(sidAdministrators, fullControl), allows(sidSystem, fullControl),
				allows(sidUsers, readAndRun), handsDown(sidAuthenticated, modify), allows(sidAuthenticated, rightAddFolder)),
			under("ProgramData"): folder(sidSystem, allows(sidSystem, fullControl), allows(sidAdministrators, fullControl),
				handsDown(sidCreatorOwner, genericAll), allows(sidUsers, readAndRun),
				allows(sidUsers, rightAddFile|rightAddFolder|rightWriteEA|rightWriteAttr)),
			under("Program Files"): folder(sidTrustedInstaller, allows(sidTrustedInstaller, fullControl),
				allows(sidSystem, modify), allows(sidAdministrators, modify), allows(sidUsers, readAndRun),
				handsDown(sidUsers, genericReadEx), handsDown(sidCreatorOwner, genericAll)),
		}}
}

func (d *described) check() folderCheck {
	return folderCheck{trusted: machineAccounts(), max: d.bound,
		name: func(sid string) string { return d.account[sid] },
		read: func(p string) (folderFacts, error) {
			d.read = append(d.read, p)
			return d.facts[p], d.broken[p]
		},
		list: func(dir string) ([]string, error) {
			d.listed = append(d.listed, dir)
			if err := d.broken[dir+" (list)"]; err != nil {
				return nil, err
			}
			var names []string
			for p := range d.facts {
				if p != dir && filepath.Dir(p) == dir {
					names = append(names, filepath.Base(p))
				}
			}
			sort.Strings(names)
			return names, nil
		}}
}

// found: the findings as "<code> <path> <account>", sorted, to compare.
func found(findings []folderFinding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, strings.TrimSpace(string(f.Problem)+" "+f.Path+" "+f.SID))
	}
	sort.Strings(out)
	return out
}

func wantFindings(t *testing.T, what string, got []folderFinding, want ...string) {
	t.Helper()
	sort.Strings(want)
	if g := found(got); !slices.Equal(g, want) {
		t.Errorf("%s:\n got  %q\n want %q", what, g, want)
	}
}

// A folder that is missing will be created with its rights; what counts is that nobody can replace it from above.
func TestAMissingFolderUnderWindowsOwnFoldersIsTaken(t *testing.T) {
	d := windowsFolders()
	for _, p := range []string{under("ProgramData", "vordr"), under("Program Files", "Vordr"),
		under("ProgramData", "vordr", "state")} {
		wantFindings(t, p, d.check().inspect(p))
	}
}

func TestAFolderOfTheAgentIsTakenWithAllInIt(t *testing.T) {
	d := windowsFolders()
	// As install-service left them: closed, and what the service wrote since belongs to the administrators.
	d.facts[under("ProgramData", "vordr")] = folder(sidAdministrators, closed()...)
	d.facts[under("ProgramData", "vordr", "agent.yaml")] = file(sidAdministrators, closed()...)
	d.facts[under("ProgramData", "vordr", "runs")] = folder(sidSystem, closed()...)
	d.facts[under("ProgramData", "vordr", "runs", "1.json")] = file(sidSystem, closed()...)
	// The binary's folder with what %ProgramFiles% hands down: users read, and the creator's rights are a placeholder.
	program := []accessEntry{allows(sidTrustedInstaller, fullControl), allows(sidSystem, fullControl),
		allows(sidAdministrators, fullControl), allows(sidUsers, readAndRun), handsDown(sidUsers, genericReadEx),
		handsDown(sidCreatorOwner, genericAll), allows("S-1-15-2-1", readAndRun)}
	d.facts[under("Program Files", "Vordr")] = folder(sidAdministrators, program...)
	d.facts[under("Program Files", "Vordr", "vordr-agent.exe")] = file(sidAdministrators, program[:4]...)
	c := d.check()
	wantFindings(t, "agent.yaml's folder", c.inspect(under("ProgramData", "vordr")))
	wantFindings(t, "the binary's folder", c.inspect(under("Program Files", "Vordr")))
	if !slices.Contains(d.read, under("ProgramData", "vordr", "runs", "1.json")) {
		t.Errorf("the file in a subfolder was not looked at: read %q", d.read)
	}
}

// The finding ADR-0283 closes: whoever creates %ProgramData%\vordr before the install stays its owner.
func TestAFolderAnotherAccountCreatedIsNotTaken(t *testing.T) {
	p := under("ProgramData", "vordr")
	t.Run("as it was created", func(t *testing.T) {
		d := windowsFolders()
		d.facts[p] = folder(sidSomeone, allows(sidSystem, fullControl), allows(sidAdministrators, fullControl),
			allows(sidSomeone, fullControl), handsDown(sidCreatorOwner, genericAll), allows(sidUsers, readAndRun),
			allows(sidUsers, rightAddFile|rightAddFolder|rightWriteEA|rightWriteAttr))
		wantFindings(t, p, d.check().inspect(p), "foreign_owner "+p+" "+sidSomeone,
			"open_to_others "+p+" "+sidSomeone, "open_to_others "+p+" "+sidUsers)
	})
	t.Run("with only SYSTEM and the administrators in its access list", func(t *testing.T) {
		// What granting those two rights left behind: the owner can open the folder again at any time.
		d := windowsFolders()
		d.facts[p] = folder(sidSomeone, closed()...)
		wantFindings(t, p, d.check().inspect(p), "foreign_owner "+p+" "+sidSomeone)
	})
}

func TestAFolderOthersMayChangeIsNotTaken(t *testing.T) {
	p := under("ProgramData", "vordr")
	for name, right := range map[string]uint32{"add a file": rightAddFile, "add a folder": rightAddFolder,
		"write extended attributes": rightWriteEA, "delete what lies in it": rightDeleteChild,
		"write attributes": rightWriteAttr, "delete": rightDelete, "change the rights": rightWriteDAC,
		"take ownership": rightWriteOwner, "all, generic": rightGenericAll, "write, generic": rightGenericWrite} {
		d := windowsFolders()
		d.facts[p] = folder(sidAdministrators, append(closed(), allows(sidUsers, readAndRun|right))...)
		wantFindings(t, name, d.check().inspect(p), "open_to_others "+p+" "+sidUsers)
		// A right handed down counts as well: it is what a file created there would get.
		d.facts[p] = folder(sidAdministrators, append(closed(), handsDown(sidUsers, right))...)
		wantFindings(t, name+", handed down", d.check().inspect(p), "open_to_others "+p+" "+sidUsers)
	}
	t.Run("reading is no change", func(t *testing.T) {
		d := windowsFolders()
		d.facts[p] = folder(sidAdministrators, append(closed(), allows(sidUsers, readAndRun))...)
		wantFindings(t, p, d.check().inspect(p))
	})
	t.Run("one finding per account", func(t *testing.T) {
		d := windowsFolders()
		d.facts[p] = folder(sidAdministrators, allows(sidUsers, rightAddFile), allows(sidUsers, rightDelete))
		wantFindings(t, p, d.check().inspect(p), "open_to_others "+p+" "+sidUsers)
	})
	t.Run("no access list", func(t *testing.T) {
		d := windowsFolders()
		d.facts[p] = folderFacts{Exists: true, Dir: true, Owner: sidAdministrators, NoList: true}
		wantFindings(t, p, d.check().inspect(p), "no_access_list "+p)
	})
}

func TestWhatLiesInAFolderIsJudgedToo(t *testing.T) {
	d := windowsFolders()
	p := under("ProgramData", "vordr")
	d.facts[p] = folder(sidAdministrators, closed()...)
	d.facts[filepath.Join(p, "agent.yaml")] = file(sidAdministrators, closed()...)
	d.facts[filepath.Join(p, "identity.key")] = file(sidSomeone, closed()...)
	d.facts[filepath.Join(p, "runs")] = folder(sidAdministrators, closed()...)
	d.facts[filepath.Join(p, "runs", "left.json")] = file(sidAdministrators, append(closed(), allows(sidUsers, modify))...)
	d.facts[filepath.Join(p, "runs", "elsewhere")] = folderFacts{Exists: true, Dir: true, Link: true}
	d.facts[filepath.Join(p, "runs", "elsewhere", "beyond")] = file(sidSomeone)
	got := d.check().inspect(p)
	wantFindings(t, p, got, "foreign_owner "+filepath.Join(p, "identity.key")+" "+sidSomeone,
		"open_to_others "+filepath.Join(p, "runs", "left.json")+" "+sidUsers, "link "+filepath.Join(p, "runs", "elsewhere"))
	for _, f := range got {
		if f.Place != placeInside {
			t.Errorf("%s %s: place %d, not inside", f.Problem, f.Path, f.Place)
		}
	}
	if slices.Contains(d.listed, filepath.Join(p, "runs", "elsewhere")) {
		t.Error("what a link points at was listed")
	}
}

func TestALinkOrAFileWhereAFolderBelongsIsNotTaken(t *testing.T) {
	p := under("ProgramData", "vordr")
	t.Run("a link", func(t *testing.T) {
		d := windowsFolders()
		d.facts[p] = folderFacts{Exists: true, Dir: true, Link: true}
		d.facts[filepath.Join(p, "agent.yaml")] = file(sidSomeone)
		wantFindings(t, p, d.check().inspect(p), "link "+p)
		if len(d.listed) != 0 {
			t.Errorf("listed %q behind a link", d.listed)
		}
	})
	t.Run("a file", func(t *testing.T) {
		d := windowsFolders()
		d.facts[p] = file(sidAdministrators, closed()...)
		wantFindings(t, p, d.check().inspect(p), "not_a_folder "+p)
	})
	t.Run("a link above", func(t *testing.T) {
		d := windowsFolders()
		d.facts[under("data")] = folderFacts{Exists: true, Dir: true, Link: true}
		wantFindings(t, "state_dir behind a link", d.check().inspect(under("data", "vordr")), "link "+under("data"))
	})
	t.Run("a file above", func(t *testing.T) {
		d := windowsFolders()
		d.facts[under("data")] = file(sidAdministrators, closed()...)
		wantFindings(t, "state_dir below a file", d.check().inspect(under("data", "vordr")), "not_a_folder "+under("data"))
	})
}

// A folder nobody else may change is still not the agent's when someone can put another one in its place.
func TestAFolderAboveThatOthersCanReplaceIsRefused(t *testing.T) {
	state := under("tools", "vordr", "state")
	above := under("tools")
	for name, tc := range map[string]struct {
		facts folderFacts
		want  []string
	}{
		"created in the root of a volume: everyone signed in may rename it": {
			folder(sidAdministrators, append(closed(), allows(sidAuthenticated, modify))...),
			[]string{"open_to_others " + above + " " + sidAuthenticated}},
		"another account's": {folder(sidSomeone, closed()...), []string{"foreign_owner " + above + " " + sidSomeone}},
		"others may delete what lies in it": {
			folder(sidAdministrators, append(closed(), allows(sidUsers, readAndRun|rightDeleteChild))...),
			[]string{"open_to_others " + above + " " + sidUsers}},
		"others may change its rights": {
			folder(sidAdministrators, append(closed(), allows(sidUsers, rightWriteDAC))...),
			[]string{"open_to_others " + above + " " + sidUsers}},
		"others may take it": {
			folder(sidAdministrators, append(closed(), allows(sidUsers, rightWriteOwner))...),
			[]string{"open_to_others " + above + " " + sidUsers}},
		"others have every right, said the generic way": {
			folder(sidAdministrators, append(closed(), allows(sidUsers, rightGenericAll))...),
			[]string{"open_to_others " + above + " " + sidUsers}},
		"others may create beside it, as in %ProgramData%": {
			folder(sidAdministrators, append(closed(), allows(sidUsers, readAndRun|rightAddFile|rightAddFolder))...), nil},
		"what it hands down does not reach a closed folder": {
			folder(sidAdministrators, append(closed(), handsDown(sidUsers, modify), allows(sidUsers, readAndRun))...), nil},
	} {
		d := windowsFolders()
		d.facts[above] = tc.facts
		got := d.check().inspect(state)
		wantFindings(t, name, got, tc.want...)
		for _, f := range got {
			if f.Place != placeAbove {
				t.Errorf("%s: place %d, not above", name, f.Place)
			}
		}
	}
	t.Run("a volume's root cannot be renamed", func(t *testing.T) {
		// A data volume as Windows formats it: everyone signed in may modify, which holds no right to replace.
		d := windowsFolders()
		d.facts[volumeRoot] = folder(sidAdministrators, append(closed(), allows(sidAuthenticated, modify))...)
		wantFindings(t, "state_dir in the root", d.check().inspect(under("vordr-state")))
		d.facts[volumeRoot] = folder(sidAdministrators, append(closed(), allows(sidAuthenticated, fullControl))...)
		wantFindings(t, "full control on the root", d.check().inspect(under("vordr-state")),
			"open_to_others "+volumeRoot+" "+sidAuthenticated)
	})
	t.Run("the folder itself is judged as well", func(t *testing.T) {
		d := windowsFolders()
		d.facts[above] = folder(sidSomeone, closed()...)
		d.facts[under("tools", "vordr")] = folder(sidAdministrators, closed()...)
		d.facts[state] = folder(sidAdministrators, append(closed(), allows(sidUsers, rightAddFile))...)
		wantFindings(t, state, d.check().inspect(state), "foreign_owner "+above+" "+sidSomeone,
			"open_to_others "+state+" "+sidUsers)
	})
}

func TestTheWayUpEndsAtTheTop(t *testing.T) {
	d := windowsFolders()
	d.facts[under("tools")] = folder(sidSomeone, closed()...)
	d.facts[under("tools", "sandbox")] = folder(sidAdministrators, closed()...)
	c := d.check()
	c.top = under("tools", "sandbox")
	wantFindings(t, "below the top", c.inspect(under("tools", "sandbox", "vordr")))
	if slices.Contains(d.read, under("tools")) {
		t.Errorf("read above the top: %q", d.read)
	}
}

func TestARelativeFolderIsRefused(t *testing.T) {
	d := windowsFolders()
	wantFindings(t, "state", d.check().inspect("state"), "not_absolute state")
	if len(d.read) != 0 {
		t.Errorf("read %q for a relative path", d.read)
	}
}

func TestMoreEntriesThanTheBoundAreRefusedNotRead(t *testing.T) {
	d := windowsFolders()
	d.bound = 3
	p := under("ProgramData", "vordr")
	d.facts[p] = folder(sidAdministrators, closed()...)
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		d.facts[filepath.Join(p, n)] = file(sidAdministrators, closed()...)
	}
	wantFindings(t, p, d.check().inspect(p), "too_many_entries "+p)
	if slices.Contains(d.read, filepath.Join(p, "e")) {
		t.Errorf("read beyond the bound: %q", d.read)
	}
	d.bound = 6
	wantFindings(t, "at the bound", d.check().inspect(p))
}

func TestWhatCannotBeReadIsAFinding(t *testing.T) {
	d := windowsFolders()
	p := under("ProgramData", "vordr")
	d.facts[p] = folder(sidAdministrators, closed()...)
	d.facts[filepath.Join(p, "runs")] = folder(sidAdministrators, closed()...)
	d.facts[filepath.Join(p, "agent.yaml")] = file(sidAdministrators, closed()...)
	d.broken[filepath.Join(p, "agent.yaml")] = errors.New("access is denied")
	d.broken[filepath.Join(p, "runs")+" (list)"] = errors.New("the device is not ready")
	got := d.check().inspect(p)
	wantFindings(t, p, got, "unreadable "+filepath.Join(p, "agent.yaml"), "unreadable "+filepath.Join(p, "runs"))
	for _, f := range got {
		if f.Detail == "" {
			t.Errorf("%s: what the system said is lost", f.Path)
		}
	}
}

func TestEntriesThatGiveNobodyARightAreNoFinding(t *testing.T) {
	p := under("ProgramData", "vordr")
	d := windowsFolders()
	d.facts[p] = folder(sidAdministrators, append(closed(),
		accessEntry{SID: sidUsers, Kind: accessDenies, Rights: fullControl},
		allows(sidCreatorOwner, fullControl), allows("S-1-3-4", fullControl))...)
	wantFindings(t, "denying and placeholder entries", d.check().inspect(p))
	// A kind whose layout is not read could give anything.
	d.facts[p] = folder(sidAdministrators, append(closed(), accessEntry{Kind: accessUnknown, Raw: 5})...)
	got := d.check().inspect(p)
	wantFindings(t, "an unknown kind", got, "unknown_entry "+p)
	if len(got) == 1 && got[0].Detail != "kind 5" {
		t.Errorf("detail %q", got[0].Detail)
	}
}

func TestServiceFoldersTakesAFolderOnce(t *testing.T) {
	config, program := under("ProgramData", "vordr"), under("Program Files", "Vordr")
	def := serviceFolders(config, strings.ToUpper(config)+string(filepath.Separator), program)
	if len(def) != 2 || def[0].path != config || !def[0].closed || !slices.Equal(def[0].rights.full, closedRights.full) ||
		def[0].what != "the folder of agent.yaml and state_dir" {
		t.Errorf("default state_dir: %+v", def)
	}
	if len(def) == 2 && (def[1].path != program || def[1].closed || !slices.Equal(def[1].rights.read, []string{sidUsers})) {
		t.Errorf("the binary's folder: %+v", def[1])
	}
	own := serviceFolders(config, under("vordr-state"), program)
	if len(own) != 3 || own[1].path != under("vordr-state") || !own[1].closed || own[1].fixed || own[1].what != "state_dir" {
		t.Errorf("a state_dir of its own: %+v", own)
	}
}

// install-service looks at the folders before it asks the hub, which already reads state_dir, and goes on only with
// the folders it is to take.
func TestInstallServiceLooksAtTheFoldersBeforeItAsksTheHub(t *testing.T) {
	config, program := under("ProgramData", "vordr"), under("Program Files", "Vordr")
	dir := t.TempDir()
	cfgPath := writeFile(t, filepath.Join(dir, "agent.yaml"), "node: host-a\nstate_dir: '"+config+"'\n"+
		"hub: {url: '"+testHub+"', public_key: "+testKey(1)+"}\n")
	run := func(d *described, elevated bool, path string, hubCode int) ([]serviceFolder, []string, []string) {
		var asked []string
		_, folders, refused := serviceChecks{elevated: elevated, folders: d.check(), configDir: config,
			programDir: program, hubCheck: func(p string) int { asked = append(asked, p); return hubCode }}.run(path)
		return folders, refused, asked
	}

	d := windowsFolders()
	folders, refused, asked := run(d, true, cfgPath, hubCheckOK)
	if refused != nil || len(folders) != 2 || folders[0].path != config || folders[1].path != program ||
		!slices.Equal(asked, []string{cfgPath}) {
		t.Errorf("nothing in the way: refused %q, folders %+v, hub asked for %q", refused, folders, asked)
	}

	d = windowsFolders()
	d.facts[config] = folder(sidSomeone, closed()...)
	folders, refused, asked = run(d, true, cfgPath, hubCheckOK)
	if len(refused) == 0 || !strings.Contains(refused[0], "refused, folder_not_safe") ||
		!strings.HasSuffix(refused[0], "nothing changed") || folders != nil {
		t.Errorf("another account's folder: refused %q, folders %+v", refused, folders)
	}
	if len(asked) != 0 {
		t.Errorf("the hub was asked, which reads state_dir, before the folder was refused: %q", asked)
	}

	d = windowsFolders()
	folders, refused, _ = run(d, true, cfgPath, hubCheckWrongKey)
	if len(refused) != 1 || !strings.Contains(refused[0], "does not sign with hub.public_key") || folders != nil {
		t.Errorf("a hub with another key: refused %q, folders %+v", refused, folders)
	}

	for name, tc := range map[string]struct {
		elevated bool
		path     string
		says     string
	}{
		"no administrator":      {false, cfgPath, "run it as administrator"},
		"no agent.yaml":         {true, filepath.Join(dir, "missing.yaml"), "is not usable - run check-config"},
		"an agent.yaml, no hub": {true, writeFile(t, filepath.Join(dir, "nohub.yaml"), "node: host-a\n"), "needs hub.url"},
	} {
		d := windowsFolders()
		folders, refused, asked := run(d, tc.elevated, tc.path, hubCheckOK)
		if len(refused) != 1 || !strings.Contains(refused[0], tc.says) || folders != nil {
			t.Errorf("%s: refused %q, folders %+v", name, refused, folders)
		}
		if len(d.read) != 0 || len(asked) != 0 {
			t.Errorf("%s: folders read %q, hub asked %q", name, d.read, asked)
		}
	}
}

func TestTheRefusalNamesCodeStateAndNextStep(t *testing.T) {
	config, program := under("ProgramData", "vordr"), under("Program Files", "Vordr")
	d := windowsFolders()
	if lines := d.check().refusal(serviceFolders(config, config, program)); lines != nil {
		t.Fatalf("nothing there yet, refused: %q", lines)
	}
	d.facts[config] = folder(sidSomeone, closed()...)
	lines := d.check().refusal(serviceFolders(config, config, program))
	if len(lines) != 5 {
		t.Fatalf("want the refusal, one finding and the next step in three lines, got %q", lines)
	}
	if want := "install-service: refused, folder_not_safe: the folder of agent.yaml and state_dir " + config +
		" is not SYSTEM's and the administrators' alone - nothing changed"; lines[0] != want {
		t.Errorf("refusal:\n got  %s\n want %s", lines[0], want)
	}
	if want := "  foreign_owner    " + config + " belongs to " + sidSomeone + ` (HOST\someone)`; lines[1] != want {
		t.Errorf("state:\n got  %s\n want %s", lines[1], want)
	}
	if next := strings.Join(lines[2:], "\n"); !strings.HasPrefix(next, "  next: ") ||
		!strings.Contains(next, "move the folder away and run install-service again") ||
		!strings.Contains(next, "approval at the hub") || !strings.Contains(next, "put a copy in its place") {
		t.Errorf("next step: %s", next)
	}

	// Each kind of finding has its own next step, and a place the operator chose is named as theirs.
	state := under("tools", "state")
	d = windowsFolders()
	d.facts[under("tools")] = folder(sidAdministrators, append(closed(), allows(sidAuthenticated, modify))...)
	lines = d.check().refusal(serviceFolders(config, state, program))
	if len(lines) != 3 || !strings.Contains(lines[0], "state_dir "+state) ||
		!strings.Contains(lines[1], under("tools")+" lets "+sidAuthenticated+" replace what lies in it") ||
		!strings.Contains(lines[2], "choose a state_dir") {
		t.Errorf("a folder above: %q", lines)
	}
	lines = windowsFolders().check().refusal(serviceFolders(config, "state", program))
	if len(lines) != 3 || !strings.Contains(lines[1], "not_absolute") || !strings.Contains(lines[2], "absolute path") {
		t.Errorf("a relative state_dir: %q", lines)
	}

	// Many findings are counted, not all printed.
	d = windowsFolders()
	d.facts[config] = folder(sidAdministrators, closed()...)
	for _, n := range strings.Fields("a b c d e f g h i j k l m n o") {
		d.facts[filepath.Join(config, n)] = file(sidSomeone, closed()...)
	}
	lines = d.check().refusal(serviceFolders(config, config, program))
	if len(lines) != 1+maxFindingLines+1+3 || lines[1+maxFindingLines] != "  ... and 3 more" {
		t.Errorf("15 findings: %d lines, %q", len(lines), lines)
	}
}
