package hub

import (
	"regexp"

	"github.com/psewar/vordr/internal/detection"
)

// Some values of a call are drawn anew for each run or differ on each host although the same thing runs: random file names
// and the name of the computer account. In the id of a call a fixed word stands for them (ADR-0267); what the views show
// stays as logged. The list is short on purpose: whatever is replaced here is what a mark does not look at.

const (
	drawnAnew = "<random>" // no file on Windows can have this name
	guid      = `[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}`
	// nameEnds: a name that goes on, such as x.ps1.exe, is another one.
	nameEnds = `(['"\s]|$)`
	// tempFolder: a folder Temp, or _temp of a build agent, with the numbered folder Windows adds for a session.
	tempFolder = `(\\_?[tT][eE][mM][pP]\\)(?:\d{1,5}\\)?`
)

var (
	// tempScript is a script a program wrote for one run. The mark covers its start; its text is an event of its own, which
	// the rules see.
	tempScript = regexp.MustCompile(tempFolder + guid + `(\.ps1)` + nameEnds)
	// compilerFile holds the arguments .NET gives its compiler, such as for Add-Type in PowerShell.
	compilerFile = regexp.MustCompile(tempFolder + `(?:[a-z0-9]{8}\\)?[a-z0-9]{8}(\.cmdline)` + nameEnds)
	// guidInPath is a folder or file named by a GUID, without the braces of a class or product id.
	guidInPath = regexp.MustCompile(`([\\/])` + guid + `(\.[a-zA-Z0-9]{1,8})?(\\|/|$)`)
)

// steadyPath is the file of a script without names drawn anew. Its text is in the id as well, so any such name may go.
func steadyPath(path string) string {
	return guidInPath.ReplaceAllString(path, "${1}"+drawnAnew+"${2}${3}")
}

// serviceAccounts are the accounts every Windows has under the same SID. The Security log names the first two after the
// computer and the third in the language of Windows.
var serviceAccounts = map[string]bool{"S-1-5-18": true, "S-1-5-20": true, "S-1-5-19": true}

// steadyField is the field n of a process start as it stands in the id.
func steadyField(ev detection.Event, n string) string {
	v := ev.Fields[n]
	switch n {
	case "CommandLine":
		v = tempScript.ReplaceAllString(v, "${1}"+drawnAnew+"${2}${3}")
		return compilerFile.ReplaceAllString(v, "${1}"+drawnAnew+"${2}${3}")
	case "SubjectUserName":
		if sid := ev.Fields["SubjectUserSid"]; serviceAccounts[sid] {
			return sid
		}
	}
	return v
}
