package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Which folders install-service takes over on Windows (ADR-0283), apart from the Windows API, so that the rule is
// tested on every platform: folder_windows.go reads the facts and sets the rights, this file decides.
//
// The service runs as LocalSystem and reads its policy, its identity and its binary from three folders. A folder that
// is missing is created with its rights in the same call. One that is there is taken over only if it, everything in
// it and every folder above it belong to the accounts that rule the machine anyway, and nobody else may change it or
// put another folder in its place. Otherwise install-service refuses before it changes anything.

// The accounts that rule the machine anyway, and the users' group, by SID, which every Windows language spells the
// same.
const (
	sidSystem           = "S-1-5-18"
	sidAdministrators   = "S-1-5-32-544"
	sidUsers            = "S-1-5-32-545"
	sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" // owns %ProgramFiles%
)

// Placeholders in an access list that name no account by themselves: CREATOR OWNER stands for whoever creates an
// entry, which only an account with a right to change the folder can, and OWNER RIGHTS for the owner, who is checked
// as the owner.
var folderPlaceholders = map[string]bool{"S-1-3-0": true, "S-1-3-4": true}

// The rights of a file or folder that count (winnt.h).
const (
	rightAddFile      = 0x0002 // FILE_WRITE_DATA; in a folder FILE_ADD_FILE
	rightAddFolder    = 0x0004 // FILE_APPEND_DATA; in a folder FILE_ADD_SUBDIRECTORY
	rightWriteEA      = 0x0010
	rightDeleteChild  = 0x0040 // remove or rename what lies in a folder, whatever its own rights say
	rightWriteAttr    = 0x0100
	rightDelete       = 0x0001_0000
	rightWriteDAC     = 0x0004_0000
	rightWriteOwner   = 0x0008_0000
	rightGenericAll   = 0x1000_0000
	rightGenericWrite = 0x4000_0000

	// changeRights: what lets an account change an entry, what lies in it, or its rights.
	changeRights = rightAddFile | rightAddFolder | rightWriteEA | rightDeleteChild | rightWriteAttr | rightDelete |
		rightWriteDAC | rightWriteOwner | rightGenericAll | rightGenericWrite
	// replaceRights: what lets an account put another folder in the place of one below: remove or rename it, or give
	// itself the right to. Creating beside it is not enough, so %ProgramData% and a volume's root pass.
	replaceRights = rightDeleteChild | rightDelete | rightWriteDAC | rightWriteOwner | rightGenericAll
)

// maxFolderEntries: how many entries of one folder install-service looks at. The agent's folders hold a few hundred;
// a state_dir that points at a whole disk is refused instead of read for minutes.
const maxFolderEntries = 50000

// folderPlace: where an entry stands, which decides what is asked of it.
type folderPlace int

const (
	placeTaken  folderPlace = iota // a folder install-service takes over
	placeInside                    // a file or folder in one
	placeAbove                     // a folder above one
	placeVolume                    // the volume's root above one: it cannot be removed or renamed
)

type accessKind int

const (
	accessAllows  accessKind = iota
	accessDenies             // takes rights away: never a reason to refuse
	accessUnknown            // a kind this check does not read
)

// accessEntry: one entry of an access list.
type accessEntry struct {
	SID         string
	Kind        accessKind
	Raw         uint8 // the kind as the system numbers it, for the report of an unknown one
	Rights      uint32
	InheritOnly bool // holds for what is created in the folder, not for the folder itself
}

// folderFacts: what the file system says about one path.
type folderFacts struct {
	Exists  bool
	Dir     bool
	Link    bool // a reparse point: junction, symbolic link, mounted volume. Nothing else is read of it.
	Owner   string
	NoList  bool // no access list at all: every account has every right
	Entries []accessEntry
}

// folderProblem: why a folder is not taken over, as a fixed code.
type folderProblem string

const (
	folderNotAbsolute  folderProblem = "not_absolute"     // the service would look for it from its own folder
	folderNoFolder     folderProblem = "not_a_folder"     // a file where a folder belongs
	folderLink         folderProblem = "link"             // a reparse point where a folder or file belongs
	folderForeignOwner folderProblem = "foreign_owner"    // belongs to an account that does not rule the machine
	folderOpenToOthers folderProblem = "open_to_others"   // such an account may change it, or replace what lies in it
	folderNoAccessList folderProblem = "no_access_list"   // every account may change it
	folderUnknownEntry folderProblem = "unknown_entry"    // an access entry of a kind this check does not read
	folderUnreadable   folderProblem = "unreadable"       // its owner and rights cannot be read
	folderTooMany      folderProblem = "too_many_entries" // more entries than install-service looks at
)

// folderFinding: one reason, with the path it is about.
type folderFinding struct {
	Problem folderProblem
	Path    string
	Place   folderPlace
	SID     string // foreign_owner, open_to_others, unknown_entry: the account
	Detail  string // unreadable: what the system says; unknown_entry: the kind; too_many_entries: the bound
}

// folderCheck looks at folders through read and list; on Windows those are the system's (systemFolders).
type folderCheck struct {
	trusted map[string]bool                        // the accounts that rule the machine anyway
	read    func(path string) (folderFacts, error) // a missing path is no error: Exists is false
	list    func(path string) ([]string, error)    // the names in a folder
	name    func(sid string) string                // an account's name for the report; "" when the system has none
	top     string                                 // where the way up ends; "": at the volume's root. For tests.
	max     int                                    // entries of one folder to look at
}

// machineAccounts: SYSTEM, the administrators, and TrustedInstaller, to whom Windows gives its own folders.
func machineAccounts() map[string]bool {
	return map[string]bool{sidSystem: true, sidAdministrators: true, sidTrustedInstaller: true}
}

// judge says what is wrong with one entry at its place; nothing when it is fine.
func (c folderCheck) judge(path string, f folderFacts, place folderPlace) []folderFinding {
	finding := func(p folderProblem, sid string) folderFinding {
		return folderFinding{Problem: p, Path: path, Place: place, SID: sid}
	}
	switch {
	case f.Link:
		// What a link points at is someone else's choice, and the folders above its target are not the ones looked at.
		return []folderFinding{finding(folderLink, "")}
	case place != placeInside && !f.Dir:
		return []folderFinding{finding(folderNoFolder, "")}
	}
	var out []folderFinding
	if !c.trusted[f.Owner] {
		// The owner may always change the rights, whatever the access list says.
		out = append(out, finding(folderForeignOwner, f.Owner))
	}
	if f.NoList {
		return append(out, finding(folderNoAccessList, ""))
	}
	above := place == placeAbove || place == placeVolume
	rights := uint32(changeRights)
	switch place {
	case placeAbove:
		rights = replaceRights
	case placeVolume:
		rights = replaceRights &^ rightDelete
	}
	named := map[string]bool{}
	for _, e := range f.Entries {
		switch {
		case e.Kind == accessDenies, c.trusted[e.SID], folderPlaceholders[e.SID], named[e.SID]:
		case e.Kind == accessUnknown:
			u := finding(folderUnknownEntry, e.SID)
			u.Detail = fmt.Sprintf("kind %d", e.Raw)
			out = append(out, u)
			named[e.SID] = true
		case e.InheritOnly && above:
			// What a folder above hands down does not reach a folder that keeps its own rights.
		case e.Rights&rights != 0:
			out = append(out, finding(folderOpenToOthers, e.SID))
			named[e.SID] = true
		}
	}
	return out
}

// inspect says what keeps install-service from taking the folder at path over. Nothing when it may: the folder is
// missing and will be created, or it and all in it are the trusted accounts' alone; in both cases with the folders
// above it. It only reads.
func (c folderCheck) inspect(path string) []folderFinding {
	if !filepath.IsAbs(path) {
		return []folderFinding{{Problem: folderNotAbsolute, Path: path}}
	}
	path = filepath.Clean(path)
	var out []folderFinding
	look := func(p string, place folderPlace) (folderFacts, bool) {
		f, err := c.read(p)
		if err != nil {
			out = append(out, folderFinding{Problem: folderUnreadable, Path: p, Place: place, Detail: err.Error()})
			return folderFacts{}, false
		}
		if !f.Exists {
			return f, false
		}
		out = append(out, c.judge(p, f, place)...)
		return f, true
	}
	// The folders above, from the top down: whoever may replace one of them decides what stands below it.
	var above []string
	for p := path; p != c.top && p != filepath.Dir(p); {
		p = filepath.Dir(p)
		above = append(above, p)
	}
	for _, p := range slices.Backward(above) {
		place := placeAbove
		if p == filepath.Dir(p) {
			place = placeVolume
		}
		look(p, place)
	}
	f, there := look(path, placeTaken)
	if !there || f.Link || !f.Dir {
		return out
	}
	// Everything in it: what someone else put there stays theirs when the folder's rights change.
	seen, full := 0, false
	var walk func(dir string)
	walk = func(dir string) {
		names, err := c.list(dir)
		if err != nil {
			out = append(out, folderFinding{Problem: folderUnreadable, Path: dir, Place: placeInside, Detail: err.Error()})
			return
		}
		for _, n := range names {
			if full {
				return
			}
			if seen++; seen > c.max {
				full = true
				out = append(out, folderFinding{Problem: folderTooMany, Path: path, Place: placeTaken,
					Detail: fmt.Sprint(c.max)})
				return
			}
			p := filepath.Join(dir, n)
			// An entry that is gone again was the running agent's own: nothing to judge.
			if f, there := look(p, placeInside); there && f.Dir && !f.Link {
				walk(p)
			}
		}
	}
	walk(path)
	return out
}

// account names an account for the report: its SID, which says the same in every language, and its name where the
// system has one.
func (c folderCheck) account(sid string) string {
	if sid == "" {
		return "an account the system does not name"
	}
	if c.name != nil {
		if n := c.name(sid); n != "" {
			return sid + " (" + n + ")"
		}
	}
	return sid
}

// state says a finding as a fact about its path.
func (c folderCheck) state(f folderFinding) string {
	switch f.Problem {
	case folderNotAbsolute:
		return f.Path + " is no absolute path: the service would look for it from its own folder"
	case folderNoFolder:
		return f.Path + " is no folder"
	case folderLink:
		return f.Path + " is a link (reparse point): what it points at is not looked at"
	case folderForeignOwner:
		return f.Path + " belongs to " + c.account(f.SID)
	case folderOpenToOthers:
		if f.Place == placeAbove || f.Place == placeVolume {
			return f.Path + " lets " + c.account(f.SID) + " replace what lies in it"
		}
		return f.Path + " may be changed by " + c.account(f.SID)
	case folderNoAccessList:
		return f.Path + " has no access list: every account may change it"
	case folderUnknownEntry:
		return f.Path + " has an access entry this check does not read (" + f.Detail + ") for " + c.account(f.SID)
	case folderUnreadable:
		return f.Path + " cannot be read: " + f.Detail
	case folderTooMany:
		return f.Path + " holds more than " + f.Detail + " entries: too many to look at"
	}
	return f.Path + ": " + string(f.Problem)
}

// folderRights: who owns a folder of the agent and who may do what in it. full and read hold for the folder and for
// what is created in it; nobody else gets anything, and nothing is handed down from the folder above.
type folderRights struct {
	owner string
	full  []string
	read  []string // read and run
}

var (
	// closedRights: the folder of agent.yaml and state_dir, which hold the policy and the identity key.
	closedRights = folderRights{owner: sidAdministrators, full: []string{sidSystem, sidAdministrators}}
	// programRights: the folder of the binary, as %ProgramFiles% hands it down: users read and run, and change nothing.
	programRights = folderRights{owner: sidAdministrators, full: []string{sidSystem, sidAdministrators},
		read: []string{sidUsers}}
)

// serviceFolder: one folder install-service takes over.
type serviceFolder struct {
	what   string       // for the report
	path   string       //
	rights folderRights // what it gets when install-service creates it, and at every install-service when closed
	closed bool         // nobody but SYSTEM and the administrators reads it: its rights and those in it are set again
	fixed  bool         // its place is not the operator's choice
}

// serviceFolders lists the folders install-service takes over: the folder of agent.yaml, state_dir and the folder of
// the binary. state_dir is by default the folder of agent.yaml: a folder named twice is taken once.
func serviceFolders(configDir, stateDir, programDir string) []serviceFolder {
	var out []serviceFolder
	for _, f := range []serviceFolder{
		{what: "the folder of agent.yaml", path: configDir, rights: closedRights, closed: true, fixed: true},
		{what: "state_dir", path: stateDir, rights: closedRights, closed: true},
		{what: "the folder of the binary", path: programDir, rights: programRights, fixed: true},
	} {
		same := func(o serviceFolder) bool { return strings.EqualFold(filepath.Clean(o.path), filepath.Clean(f.path)) }
		if i := slices.IndexFunc(out, same); i >= 0 {
			out[i].what += " and " + f.what
			continue
		}
		out = append(out, f)
	}
	return out
}

// folderRefusalCode is the code install-service refuses with when a folder is not the trusted accounts' alone.
const folderRefusalCode = "folder_not_safe"

// maxFindingLines: how many findings of one folder a refusal prints; the rest is counted.
const maxFindingLines = 12

// refusal is what install-service prints when it does not take a folder over: that it refused and changed nothing,
// each finding with its code and the state, and the next step. Nil when every folder may be taken.
func (c folderCheck) refusal(folders []serviceFolder) []string {
	var lines []string
	for _, f := range folders {
		found := c.inspect(f.path)
		if len(found) == 0 {
			continue
		}
		lines = append(lines, fmt.Sprintf("install-service: refused, %s: %s %s is not SYSTEM's and the administrators' "+
			"alone - nothing changed", folderRefusalCode, f.what, f.path))
		for i, one := range found {
			if i == maxFindingLines {
				lines = append(lines, fmt.Sprintf("  ... and %d more", len(found)-i))
				break
			}
			lines = append(lines, fmt.Sprintf("  %-16s %s", one.Problem, c.state(one)))
		}
		lines = append(lines, folderNextSteps(f, found)...)
	}
	return lines
}

// folderNextSteps says what the operator does about the findings of one folder, one line per kind of finding.
func folderNextSteps(f serviceFolder, found []folderFinding) []string {
	var relative, above, tooMany, link, within bool
	for _, one := range found {
		switch {
		case one.Problem == folderNotAbsolute:
			relative = true
		case one.Place == placeAbove || one.Place == placeVolume:
			above = true
		case one.Problem == folderTooMany:
			tooMany = true
		case one.Problem == folderLink && one.Place == placeTaken:
			link = true
		default:
			within = true
		}
	}
	var out []string
	next := func(s string) { out = append(out, "  next: "+s) }
	switch {
	case relative && f.fixed:
		next("its place comes from %ProgramData% and %ProgramFiles%: set them as Windows does, and run it again")
	case relative:
		next("write state_dir in agent.yaml as an absolute path, or leave it out for the default")
	}
	switch {
	case above && f.fixed:
		next("put the rights of the folder above back: it must belong to SYSTEM, the administrators or Windows " +
			"itself and let nobody else remove or rename what lies in it")
	case above:
		next("choose a state_dir whose folders above only SYSTEM and the administrators can replace (leave it out " +
			"for the default), or put the rights of the folder above back")
	}
	switch {
	case tooMany && f.fixed:
		next("move away what is not the agent's, and run install-service again")
	case tooMany:
		next("name a state_dir that is the agent's alone (leave it out for the default)")
	}
	switch {
	case link && f.fixed:
		next("remove the link and run install-service again: it creates the folder itself")
	case link:
		next("name the folder itself as state_dir instead of a link to it")
	}
	if within {
		next("an account that is no administrator could put there or change what is named above. Look at it.")
		away := "        What is not yours, or the folder itself: move the folder away and run install-service again, " +
			"it creates the folder itself."
		if f.closed {
			away += " An identity that was in it is then new and waits for approval at the hub."
		}
		out = append(out, away, "        A file you moved in yourself kept its owner and rights: put a copy in its "+
			"place, a copy takes the folder's.")
	}
	return out
}
