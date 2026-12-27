package inventory

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/versions"
)

// Who can change what an update starts (ADR-0282, design 11.4).
//
// An update by button starts a program for a location: the location's own interpreter for pip, npm with the location
// as its folder. It runs with the agent's rights - root, LocalSystem - or, on Linux, with those of the location's
// owner (asOwner). Whoever can change what is started there decides what runs with those rights. So before the first
// command of an update the agent looks at who can change
//
//   - the location: every entry of it; a link is not followed;
//   - each program the update starts: its file, followed through links, and the folder that holds it;
//   - what the package manager reads beside the location: npm's configuration under a global prefix;
//   - the folders above all of these, as the path is written and as it resolves: who can put something else in the
//     place of an entry.
//
// Only the account the update runs as and the host's administrators may be able to; what that means on a platform,
// othersChange says. The first entry another account can change, or that cannot be judged, ends the run with
// precheck_writable_by_others: before the plan, so before anything of the location is started. agent.yaml can name a
// location that is updated all the same, with the reason (Updater.Despite); the agent then logs what it found.
//
// Not looked at: where a link in the location leads, what a program loads from its own installation beyond its
// folder, and the files in the home folder of the account the update runs as. Those are the choice of whoever may
// write the location, the program or that home.

// part says where an entry stands in what an update runs.
type part int

const (
	// inside: an entry of the location, a program, or the folder that holds a program. No other account may change
	// it or, for a folder, add to it.
	inside part = iota
	// above: a folder above. Other accounts may add entries there, as in a drive's root or in /tmp; none may put
	// something else in the place of an entry that is not theirs.
	above
)

// writers is one look at who can change what an update of a location starts.
type writers struct {
	ctx context.Context
	as  account
}

// entry judges what stands at path: "" when only the account and the administrators can change it, otherwise the
// path and why not. Nothing there: nothing anyone could have changed.
func (w *writers) entry(path string, p part) string {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) { // asked of the file system itself: a look before it would race
		return ""
	}
	if err != nil {
		return path + " cannot be judged: " + err.Error()
	}
	return w.judged(path, info, p)
}

func (w *writers) judged(path string, info fs.FileInfo, p part) string {
	if why := othersChange(path, info, w.as, p); why != "" {
		return path + " " + why
	}
	return ""
}

// tree judges dir and every entry below it.
func (w *writers) tree(dir string) string {
	found := ""
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if w.ctx.Err() != nil {
			found = path + " cannot be judged: " + w.ctx.Err().Error()
			return fs.SkipAll
		}
		var info fs.FileInfo
		if err == nil {
			info, err = d.Info()
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil // gone while the agent looked, as in a location that is in use
		case err != nil:
			found = path + " cannot be judged: " + err.Error()
		default:
			found = w.judged(path, info, inside)
		}
		if found != "" {
			return fs.SkipAll
		}
		return nil
	})
	return found
}

// resolved follows the links of path. Nothing there: the path as it is.
func resolved(path string) (real, why string) {
	real, err := filepath.EvalSymlinks(path)
	if errors.Is(err, fs.ErrNotExist) {
		return path, ""
	}
	if err != nil {
		return "", path + " cannot be judged: " + err.Error()
	}
	return real, ""
}

// folders judges the folders above path, as it is written and as it resolves (real).
func (w *writers) folders(path, real string) string {
	for i, p := range []string{path, real} {
		if i > 0 && real == path {
			break
		}
		for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
			if why := w.entry(dir, above); why != "" {
				return why
			}
			if filepath.Dir(dir) == dir {
				break
			}
		}
	}
	return ""
}

// location judges a location: all of it, and the folders above it.
func (w *writers) location(path string) string {
	real, why := resolved(path)
	if why != "" {
		return why
	}
	if why := w.tree(real); why != "" {
		return why
	}
	return w.folders(path, real)
}

// program judges a program an update starts: the file, the folder that holds it, and the folders above. A name that
// is no full path would be looked up when it is started, by rules this check does not know.
func (w *writers) program(path string) string {
	if !filepath.IsAbs(path) {
		return path + " cannot be judged: no full path to the program"
	}
	real, why := resolved(path)
	if why != "" {
		return why
	}
	for _, e := range []string{path, real, filepath.Dir(real)} {
		if why := w.entry(e, inside); why != "" {
			return why
		}
	}
	return w.folders(path, real)
}

// started lists the programs an update of loc starts, and what the package manager reads beside the location.
func started(loc Location) (programs, beside []string) {
	if loc.Ecosystem == versions.PyPI {
		programs = []string{pythonOf(loc.Path)}
		if base := basePython(loc.Path); base != "" {
			programs = append(programs, base)
		}
		return programs, nil
	}
	name, pre, ok := NpmCommand()
	if !ok {
		return nil, nil // nothing to start: the plan says that npm is missing
	}
	programs = append([]string{name}, pre...)
	if loc.Kind == KindNpmGlobal {
		// npm reads <prefix>/etc/npmrc, where one line names the program it runs for a git dependency.
		prefix := globalPrefixOf(loc.Path)
		beside = []string{prefix, filepath.Join(prefix, "etc"), filepath.Join(prefix, "etc", "npmrc")}
	}
	return programs, beside
}

// maxVenvConfig bounds pyvenv.cfg, a file of a few lines.
const maxVenvConfig = 64 << 10

// basePython: under Windows, the interpreter a virtual environment was made from. Scripts\python.exe there only
// starts the python.exe in the folder that pyvenv.cfg names as home. Elsewhere the environment's interpreter is a
// link to it, which program follows. "" when the environment names none.
func basePython(venv string) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	raw, err := readRegular(filepath.Join(venv, "pyvenv.cfg"), maxVenvConfig)
	if err != nil {
		return "" // no file the agent can read: the location's own check has judged what is there
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if home := strings.TrimSpace(value); ok && strings.TrimSpace(key) == "home" && home != "" {
			return filepath.Join(home, "python.exe")
		}
	}
	return ""
}

// soleWriter ends an update of loc when an account other than the one it runs as can change what it starts
// (ADR-0282); a result without a code lets it go on.
func (u *Updater) soleWriter(ctx context.Context, loc Location) UpdateResult {
	as, err := runsAs(loc.Path)
	if err != nil {
		return refused(protocol.CodePrecheckWritableByOthers, "%s: whose rights an update there runs with cannot be "+
			"told: %v", loc.Path, err)
	}
	w := &writers{ctx: ctx, as: as}
	why := w.location(loc.Path)
	programs, beside := started(loc)
	for i := 0; why == "" && i < len(programs); i++ {
		why = w.program(programs[i])
	}
	for i := 0; why == "" && i < len(beside); i++ {
		why = w.entry(beside[i], inside)
	}
	switch {
	case why == "":
		return UpdateResult{}
	case u.Despite != "" && ctx.Err() == nil:
		if u.Logf != nil {
			u.Logf("location %s is updated although %s; the update runs as %s. Reason in agent.yaml: %s", loc.ID, why,
				as, u.Despite)
		}
		return UpdateResult{}
	}
	return refused(protocol.CodePrecheckWritableByOthers, "%s; the update would run as %s and start what is there. "+
		"Take that right away, or name the location with the reason in packages.update_writable_by_others", why, as)
}
