package winget

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/source"
)

// fakeRun answers the list script with the next of its outputs and remembers which scripts ran.
type fakeRun struct {
	outputs []runner.Result
	scripts []string
}

func (f *fakeRun) Run(_ context.Context, _ []string, _ string, args ...string) runner.Result {
	f.scripts = append(f.scripts, args[len(args)-1])
	if len(f.outputs) == 0 {
		return runner.Result{Err: errors.New("no more answers")}
	}
	r := f.outputs[0]
	f.outputs = f.outputs[1:]
	return r
}

// fakeLines plays the upgrade script's lines.
type fakeLines struct {
	lines  []string
	script string
}

func (f *fakeLines) Lines(_ context.Context, onLine func(string), _ string, args ...string) runner.Result {
	f.script = args[len(args)-1]
	for _, l := range f.lines {
		onLine(l)
	}
	return runner.Result{Stdout: []byte(strings.Join(f.lines, "\n"))}
}

func out(s string) runner.Result { return runner.Result{Stdout: []byte(s)} }

const listTwo = `{"status":"ok","winget_version":"v1.29.380","client_version":"1.29.380","user":"bob","packages":[` +
	`{"id":"jqlang.jq","name":"jq","installed":"1.7.0","available":"1.7.1","source":"winget"},` +
	`{"id":"OpenJS.NodeJS.LTS","name":"Node.js (LTS)","installed":"20.11.1","available":"22.2.0","source":"winget"},` +
	`{"id":"bad id; rm","name":"x","installed":"1","available":"2","source":"winget"}]}`
const listNone = `{"status":"ok","winget_version":"v1.29.380","client_version":"1.29.380","user":"bob","packages":[]}`

func newWinget(elevated bool, outputs ...runner.Result) (*Winget, *fakeRun, *fakeLines) {
	r, l := &fakeRun{outputs: outputs}, &fakeLines{}
	return &Winget{Run: r, Lines: l, PowerShell: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		Elevated: elevated, Now: func() time.Time { return time.Date(2026, 10, 30, 2, 0, 0, 0, time.UTC) },
		FreeBytes: func() (uint64, bool) { return 50 << 30, true }, Busy: func() bool { return false },
		Pending: func() source.Reboot { return source.Reboot{Checked: []string{"windows_update"}} }}, r, l
}

func TestCheck(t *testing.T) {
	w, r, _ := newWinget(true, out("WARNING: something\n"+listTwo+"\n"))
	rep := w.Check(context.Background())
	if rep.Source != "winget" || rep.State != protocol.SourceUpdatesAvailable || rep.Pending != 2 || rep.Security != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if p := rep.Packages[0]; p.Name != "jqlang.jq" || p.From != "1.7.0" || p.To != "1.7.1" || !slices.Equal(p.Origins, []string{"winget"}) || p.Major {
		t.Fatalf("first package: %+v", p)
	}
	if p := rep.Packages[1]; p.Name != "OpenJS.NodeJS.LTS" || !p.Major {
		t.Fatalf("Node.js 20 -> 22 is a major jump: %+v", p)
	}
	if rep.Facts["winget_version"] != "v1.29.380" || rep.Facts["winget_client"] != "1.29.380" ||
		rep.Facts["install_context"] != ContextElevated || rep.Facts["winget_user"] != "bob" {
		t.Fatalf("facts: %v", rep.Facts)
	}
	if !strings.Contains(r.scripts[0], "Get-WinGetPackage") {
		t.Fatalf("ran something else: %q", r.scripts[0])
	}
}

// A missing PowerShell module is a fact and a failed check with the next step, not an absent source.
func TestCheckClientMissing(t *testing.T) {
	w, _, _ := newWinget(false, out(`{"status":"client_missing","user":"SYSTEM"}`))
	rep := w.Check(context.Background())
	if rep.State != protocol.SourceCheckFailed || rep.Code != protocol.CodeFailedPackageManager ||
		rep.Facts["winget_client"] != ClientMissing || rep.Facts["install_context"] != ContextUser ||
		!strings.Contains(rep.Detail, "Install-Module Microsoft.WinGet.Client") {
		t.Fatalf("report: %+v", rep)
	}
}

// As the service (LocalSystem) the module refuses Windows PowerShell: a fact and a next step before anything runs.
func TestServiceNeedsPowerShell7(t *testing.T) {
	w, r, _ := newWinget(true)
	w.System = true
	rep := w.Check(context.Background())
	if rep.State != protocol.SourceCheckFailed || rep.Code != protocol.CodeFailedPackageManager ||
		rep.Facts["winget_client"] != ClientNeedsPowerShell7 || !strings.Contains(rep.Detail, "Microsoft.PowerShell") {
		t.Fatalf("report: %+v", rep)
	}
	if res, _, journaled := install(w, all, ""); res.Code != protocol.CodeRejectedUnsupported || journaled || len(r.scripts) != 0 {
		t.Fatalf("install: %+v, ran %d scripts", res, len(r.scripts))
	}

	// with PowerShell 7 for all users the service checks as usual
	w, _, _ = newWinget(true, out(listNone))
	w.System, w.PowerShell = true, `C:\Program Files\PowerShell\7\pwsh.exe`
	if rep := w.Check(context.Background()); rep.State != protocol.SourceUpToDate {
		t.Fatalf("pwsh as LocalSystem: %+v", rep)
	}
}

// A package whose installed version winget does not know ("Unknown", as some launchers report) is neither pending
// nor upgraded, as with "winget upgrade" without --include-unknown; the fact names it.
func TestUnknownVersionIsLeftOut(t *testing.T) {
	withUnknown := strings.Replace(listTwo, `{"id":"bad id; rm"`,
		`{"id":"Example.Launcher","name":"Example Launcher","installed":"Unknown","available":"2.0.0.1000","source":"winget"},{"id":"bad id; rm"`, 1)
	w, _, _ := newWinget(true, out(withUnknown))
	rep := w.Check(context.Background())
	if rep.Pending != 2 || rep.Facts["winget_unknown_version"] != "Example.Launcher" {
		t.Fatalf("report: pending %d, facts %v", rep.Pending, rep.Facts)
	}
	w, _, l := newWinget(true, out(withUnknown), out(listNone))
	l.lines = []string{`{"event":"result","id":"jqlang.jq","status":"Ok"}`,
		`{"event":"result","id":"OpenJS.NodeJS.LTS","status":"Ok"}`, `{"event":"done"}`}
	if res, _, _ := install(w, all, ""); res.Code != protocol.CodeOK || res.Planned != 2 {
		t.Fatalf("install: %s planned %d %q", res.Code, res.Planned, res.Detail)
	}
}

// withMSIX is listTwo with jq's update as an MSIX package, onlyMSIX what is left of it once Node.js is up to date.
var (
	withMSIX = strings.Replace(listTwo, `"available":"1.7.1","source":"winget"`,
		`"available":"1.7.1","source":"winget","msix":true`, 1)
	onlyMSIX = strings.Replace(withMSIX,
		`{"id":"OpenJS.NodeJS.LTS","name":"Node.js (LTS)","installed":"20.11.1","available":"22.2.0","source":"winget"},`, "", 1)
)

// asService makes w the service: LocalSystem with PowerShell 7.
func asService(w *Winget) { w.System, w.PowerShell = true, `C:\Program Files\PowerShell\7\pwsh.exe` }

// Windows registers no MSIX package for LocalSystem (ADR-0275): as the service such an update is not pending and the
// fact names it, also when agent.yaml holds the package. In a user's session it is an update like any other.
func TestTheServiceLeavesOutMSIXPackages(t *testing.T) {
	w, _, _ := newWinget(true, out(withMSIX), out(onlyMSIX))
	asService(w)
	w.Held = map[string]string{"jqlang.jq": "r"}
	if rep := w.Check(context.Background()); rep.Pending != 1 || rep.Packages[0].Name != "OpenJS.NodeJS.LTS" ||
		rep.KeptBack != 0 || rep.Facts[FactMSIXNotByService] != "jqlang.jq" {
		t.Errorf("as the service: %+v", rep)
	}
	if rep := w.Check(context.Background()); rep.Pending != 0 || rep.State != protocol.SourceUpToDate ||
		rep.Facts[FactMSIXNotByService] != "jqlang.jq" {
		t.Errorf("as the service, nothing else pending: %+v", rep)
	}
	w, _, _ = newWinget(true, out(withMSIX))
	if rep := w.Check(context.Background()); rep.Pending != 2 || rep.Facts[FactMSIXNotByService] != "" {
		t.Errorf("as a user: %+v", rep)
	}
}

// No run of the service takes an MSIX package, whoever names it: the others go through and the run is ok, although
// winget still lists it afterwards. A user's run takes it.
func TestTheServiceInstallsNoMSIXPackage(t *testing.T) {
	for _, scope := range []protocol.Scope{all, programs} {
		w, _, l := newWinget(true, out(withMSIX), out(onlyMSIX))
		asService(w)
		l.lines = []string{`{"event":"result","id":"OpenJS.NodeJS.LTS","status":"Ok"}`, `{"event":"done"}`}
		if res, _, _ := install(w, scope, ""); res.Code != protocol.CodeOK ||
			!slices.Equal(res.Packages, []string{"OpenJS.NodeJS.LTS"}) || strings.Contains(l.script, "jqlang.jq") {
			t.Errorf("%s: %+v", scope, res)
		}
	}
	w, _, l := newWinget(true, out(onlyMSIX))
	asService(w)
	if res, _, journaled := install(w, jq, "jqlang.jq"); res.Code != protocol.CodeOK || journaled || l.script != "" {
		t.Errorf("the app itself: %+v, journaled %v", res, journaled)
	}
	w, _, l = newWinget(true, out(onlyMSIX), out(listNone))
	l.lines = []string{`{"event":"result","id":"jqlang.jq","status":"Ok"}`, `{"event":"done"}`}
	if res, _, _ := install(w, all, ""); res.Code != protocol.CodeOK || !slices.Equal(res.Packages, []string{"jqlang.jq"}) {
		t.Errorf("as a user: %+v", res)
	}
}

// withHeldInstalled is an answer of the list script that finds the held ids installed.
func withHeldInstalled(list string, ids ...string) string {
	return strings.TrimSuffix(list, "}") + `,"held_installed":["` + strings.Join(ids, `","`) + `"]}`
}

// What agent.yaml holds stays pending, kept back with the operator's reason (ADR-0229); winget compares ids without
// case, so the hold does too.
func TestCheckKeepsBackWhatIsHeld(t *testing.T) {
	w, r, _ := newWinget(true, out(withHeldInstalled(listTwo, "OpenJS.NodeJS.LTS")))
	w.Held = map[string]string{"openjs.nodejs.lts": "the project needs 20"}
	rep := w.Check(context.Background())
	if rep.Pending != 2 || rep.KeptBack != 1 || rep.KeptBackWhy != protocol.KeptBackHeld {
		t.Fatalf("report: %+v", rep)
	}
	if p := rep.Packages[1]; !p.KeptBack || p.Hold != "the project needs 20" || !p.Major {
		t.Fatalf("held package: %+v", p)
	}
	if p := rep.Packages[0]; p.KeptBack || p.Hold != "" {
		t.Fatalf("the other package: %+v", p)
	}
	if ids, ok := rep.Facts[FactHoldNotInstalled]; ok {
		t.Fatalf("an installed package is named as not installed: %q", ids)
	}
	if !strings.HasPrefix(r.scripts[0], "$VordrHeld = @('openjs.nodejs.lts')\n") {
		t.Fatalf("list script: %q", r.scripts[0][:60])
	}

	// Nothing held: no count, no reason, no fact.
	w, r, _ = newWinget(true, out(listTwo))
	rep = w.Check(context.Background())
	if rep.KeptBack != 0 || rep.KeptBackWhy != protocol.KeptBackNone || rep.Facts[FactHoldNotInstalled] != "" ||
		!strings.HasPrefix(r.scripts[0], "$VordrHeld = @()\n") {
		t.Fatalf("nothing held: %+v, script %q", rep, r.scripts[0][:40])
	}
}

// A hold that matches no installed package - a mistyped id - holds nothing: the fact names it. One that is installed
// and up to date is none of those.
func TestCheckNamesHoldsThatMatchNothing(t *testing.T) {
	w, _, _ := newWinget(true, out(withHeldInstalled(listTwo, "Example.BackupClient")))
	w.Held = map[string]string{"example.backupclient": "r", "example.backupcleint": "r", "example.another": "r"}
	rep := w.Check(context.Background())
	if got := rep.Facts[FactHoldNotInstalled]; got != "example.another, example.backupcleint" {
		t.Fatalf("not installed: %q", got)
	}
	if rep.KeptBack != 0 || rep.KeptBackWhy != protocol.KeptBackNone || rep.Pending != 2 {
		t.Fatalf("report: %+v", rep)
	}
}

// No scope takes what agent.yaml holds: "all" and "programs" upgrade the rest, and with nothing else pending nothing
// runs.
func TestInstallLeavesWhatIsHeld(t *testing.T) {
	held := map[string]string{"openjs.nodejs.lts": "the project needs 20"}
	onlyNode := strings.Replace(listTwo, `{"id":"jqlang.jq","name":"jq","installed":"1.7.0","available":"1.7.1","source":"winget"},`, "", 1)
	for _, scope := range []protocol.Scope{all, programs} {
		w, _, l := newWinget(true, out(listTwo), out(onlyNode))
		w.Held = held
		l.lines = []string{`{"event":"start","id":"jqlang.jq"}`, `{"event":"result","id":"jqlang.jq","status":"Ok"}`, `{"event":"done"}`}
		res, _, _ := install(w, scope, "")
		if res.Code != protocol.CodeOK || !slices.Equal(res.Packages, []string{"jqlang.jq"}) {
			t.Fatalf("%s: %+v", scope, res)
		}
		if !strings.HasPrefix(l.script, "$VordrIds = @('jqlang.jq')\n") {
			t.Fatalf("%s, upgrade script: %q", scope, l.script[:60])
		}
	}
	for name, c := range map[string]struct {
		scope protocol.Scope
		pkg   string
	}{"all": {all, ""}, "programs": {programs, ""}, "the app itself": {protocol.Scope{Kind: protocol.ScopeApp, App: "node"}, "OpenJS.NodeJS.LTS"}} {
		w, _, l := newWinget(true, out(onlyNode))
		w.Held = held
		if res, _, journaled := install(w, c.scope, c.pkg); res.Code != protocol.CodeOK || res.Planned != 0 || journaled || l.script != "" {
			t.Errorf("%s, only the held one pending: %+v, journaled %v", name, res, journaled)
		}
	}
}

// Windows takes a command line of at most 32767 characters: the list script fits with the longest list of holds
// agent.yaml may have.
func TestTheListScriptFitsTheCommandLine(t *testing.T) {
	ids := slices.Repeat([]string{strings.Repeat("x", 128)}, protocol.MaxHolds)
	if !IDPattern.MatchString(ids[0]) || IDPattern.MatchString(ids[0]+"x") {
		t.Fatal("128 characters are not the longest id")
	}
	line := `"C:\Program Files\PowerShell\7\pwsh.exe" ` + strings.Join(ScriptArgs(withHeld(ids)), " ")
	// Windows gets the script in quotes, with a backslash before each quote and twice each backslash before one.
	if n := len(line) + 2 + strings.Count(line, `"`) + strings.Count(line, `\`); n >= 32767 {
		t.Fatalf("the command line has up to %d characters", n)
	}
}

// withOlderCopy is listTwo with jq's update as an older copy: 1.7.1 is installed beside 1.7.0.
var withOlderCopy = strings.Replace(listTwo, `"available":"1.7.1","source":"winget"`,
	`"available":"1.7.1","source":"winget","beside":"1.7.1"`, 1)

// onlyOlderCopy is what is left of it once Node.js is up to date.
var onlyOlderCopy = strings.Replace(withOlderCopy,
	`{"id":"OpenJS.NodeJS.LTS","name":"Node.js (LTS)","installed":"20.11.1","available":"22.2.0","source":"winget"},`, "", 1)

// An older copy with the newest version beside it is no pending update (ADR-0235): the report names it on its own, and
// with nothing else pending the source is up to date. A hold on it changes nothing: there is nothing to hold.
func TestAnOlderCopyIsNotPending(t *testing.T) {
	older := []source.OlderVersion{{Name: "jqlang.jq", Version: "1.7.0", Newest: "1.7.1"}}
	w, _, _ := newWinget(true, out(withOlderCopy))
	if rep := w.Check(context.Background()); rep.Pending != 1 || rep.Packages[0].Name != "OpenJS.NodeJS.LTS" ||
		!slices.Equal(rep.OlderBeside, older) {
		t.Fatalf("report: %+v", rep)
	}
	w, _, _ = newWinget(true, out(onlyOlderCopy))
	w.Held = map[string]string{"jqlang.jq": "r"}
	if rep := w.Check(context.Background()); rep.Pending != 0 || rep.KeptBack != 0 ||
		rep.State != protocol.SourceUpToDate || !slices.Equal(rep.OlderBeside, older) {
		t.Fatalf("only the older copy: %+v", rep)
	}
}

// No run takes an older copy: winget would answer that the newest version is installed, and the copy would still be
// listed. The other updates go through, and with nothing else pending nothing runs.
func TestInstallLeavesAnOlderCopy(t *testing.T) {
	for _, scope := range []protocol.Scope{all, programs} {
		w, _, l := newWinget(true, out(withOlderCopy), out(onlyOlderCopy))
		l.lines = []string{`{"event":"result","id":"OpenJS.NodeJS.LTS","status":"Ok"}`, `{"event":"done"}`}
		if res, _, _ := install(w, scope, ""); res.Code != protocol.CodeOK ||
			!slices.Equal(res.Packages, []string{"OpenJS.NodeJS.LTS"}) {
			t.Fatalf("%s: %+v", scope, res)
		}
	}
	for name, c := range map[string]struct {
		scope protocol.Scope
		pkg   string
	}{"programs": {programs, ""}, "the app itself": {jq, "jqlang.jq"}} {
		w, _, l := newWinget(true, out(onlyOlderCopy))
		if res, _, journaled := install(w, c.scope, c.pkg); res.Code != protocol.CodeOK || journaled || l.script != "" {
			t.Errorf("%s, only an older copy: %+v, journaled %v", name, res, journaled)
		}
	}
}

// An installer that puts the new version beside the old one did what the run asked for: the older copy that is left is
// no failed verification.
func TestAnUpgradeThatLeavesTheOldCopySucceeded(t *testing.T) {
	onlyJQ := strings.Replace(listTwo,
		`{"id":"OpenJS.NodeJS.LTS","name":"Node.js (LTS)","installed":"20.11.1","available":"22.2.0","source":"winget"},`, "", 1)
	for after, want := range map[string]protocol.Code{onlyOlderCopy: protocol.CodeOK, onlyJQ: protocol.CodeFailedVerification} {
		w, _, l := newWinget(true, out(onlyJQ), out(after))
		l.lines = []string{`{"event":"result","id":"jqlang.jq","status":"Ok"}`, `{"event":"done"}`}
		if res, _, _ := install(w, programs, ""); res.Code != want {
			t.Errorf("want %s: %+v", want, res)
		}
	}
}

func TestCheckFailed(t *testing.T) {
	for name, res := range map[string]runner.Result{
		"cannot run": {Err: errors.New("not found")},
		"exit code":  {ExitCode: 1, Stderr: []byte("boom")},
		"no json":    out("Get-WinGetPackage : something\n"),
		"failed":     out(`{"status":"failed","error_type":"System.Runtime.InteropServices.COMException","detail":"x"}`),
	} {
		w, _, _ := newWinget(true, res)
		if rep := w.Check(context.Background()); rep.State != protocol.SourceCheckFailed || rep.Code != protocol.CodeFailedPackageManager {
			t.Errorf("%s: %+v", name, rep)
		}
	}
}

func TestDetectWithoutPowerShell(t *testing.T) {
	w, _, _ := newWinget(true)
	w.PowerShell = ""
	if w.Detect() != source.Absent {
		t.Fatal("present without PowerShell")
	}
}

func install(w *Winget, scope protocol.Scope, pkg string) (source.InstallResult, []source.Progress, bool) {
	var seen []source.Progress
	journaled := false
	res := w.Install(context.Background(), source.InstallRequest{Scope: scope, Package: pkg,
		BeforeChange: func() error { journaled = true; return nil }}, time.Hour, func(p source.Progress) { seen = append(seen, p) })
	return res, seen, journaled
}

var (
	all      = protocol.Scope{Kind: protocol.ScopeAll}
	programs = protocol.Scope{Kind: protocol.ScopePrograms}
	jq       = protocol.Scope{Kind: protocol.ScopeApp, App: "jq"}
)

// Scope programs takes every program winget would upgrade, as all does here, and like all only with elevation.
func TestInstallPrograms(t *testing.T) {
	w, _, l := newWinget(true, out(listTwo), out(listNone))
	l.lines = []string{`{"event":"result","id":"jqlang.jq","status":"Ok"}`,
		`{"event":"result","id":"OpenJS.NodeJS.LTS","status":"Ok"}`, `{"event":"done"}`}
	res, _, journaled := install(w, programs, "")
	if res.Code != protocol.CodeOK || !slices.Equal(res.Packages, []string{"jqlang.jq", "OpenJS.NodeJS.LTS"}) || !journaled {
		t.Fatalf("result: %+v journaled %v", res, journaled)
	}
	w, r, _ := newWinget(false)
	if res, _, journaled := install(w, programs, ""); res.Code != protocol.CodeRejectedUnsupported || journaled || len(r.scripts) != 0 {
		t.Fatalf("not elevated: %+v", res)
	}
}

// One named app: only it is upgraded, with its progress, and the fresh list must no longer show it.
func TestInstallApp(t *testing.T) {
	w, _, l := newWinget(false, out(listTwo), out(listNone))
	l.lines = []string{`{"event":"start","id":"jqlang.jq"}`,
		`{"event":"result","id":"jqlang.jq","status":"Ok","reboot_required":false,"installer_error_code":0,"extended_error_code":0}`,
		`{"event":"done"}`}
	res, seen, journaled := install(w, jq, "JQlang.JQ")
	if res.Code != protocol.CodeOK || res.Planned != 1 || !slices.Equal(res.Packages, []string{"jqlang.jq"}) || !journaled {
		t.Fatalf("result: %+v journaled %v", res, journaled)
	}
	if !strings.HasPrefix(l.script, "$VordrIds = @('jqlang.jq')\n") || !strings.Contains(l.script, "Update-WinGetPackage") {
		t.Fatalf("upgrade script: %q", l.script[:60])
	}
	if !slices.ContainsFunc(seen, func(p source.Progress) bool { return p.Phase == protocol.PhaseInstalling && p.Item == "jqlang.jq" }) {
		t.Fatalf("progress: %+v", seen)
	}
	if !strings.Contains(string(res.Log), `"event":"result"`) {
		t.Fatalf("log: %q", res.Log)
	}
}

func TestInstallAllNeedsElevation(t *testing.T) {
	w, r, _ := newWinget(false)
	if res, _, journaled := install(w, all, ""); res.Code != protocol.CodeRejectedUnsupported || journaled || len(r.scripts) != 0 {
		t.Fatalf("unelevated all: %+v", res)
	}
}

func TestInstallPrechecks(t *testing.T) {
	w, _, _ := newWinget(true)
	w.Busy = func() bool { return true }
	if res, _, _ := install(w, all, ""); res.Code != protocol.CodeRejectedBusy {
		t.Fatalf("busy: %+v", res)
	}
	w, _, _ = newWinget(true)
	w.FreeBytes = func() (uint64, bool) { return 1 << 30, true }
	if res, _, _ := install(w, all, ""); res.Code != protocol.CodePrecheckDiskSpace || !strings.Contains(res.Detail, "1024 MiB") {
		t.Fatalf("disk: %+v", res)
	}
	w, _, _ = newWinget(true, out(`{"status":"client_missing","user":"SYSTEM"}`))
	if res, _, journaled := install(w, all, ""); res.Code != protocol.CodeFailedPackageManager || journaled {
		t.Fatalf("client missing: %+v", res)
	}
}

// winget does not classify updates: the security scope finds nothing and changes nothing.
func TestInstallSecurityFindsNothing(t *testing.T) {
	w, _, l := newWinget(true, out(listTwo))
	res, _, journaled := install(w, protocol.Scope{Kind: protocol.ScopeSecurity}, "")
	if res.Code != protocol.CodeOK || journaled || l.script != "" {
		t.Fatalf("security: %+v", res)
	}
}

func TestInstallResults(t *testing.T) {
	for name, tc := range map[string]struct {
		jq, node string
		after    string
		want     protocol.Code
		detail   string
	}{
		"both ok": {`"status":"Ok"`, `"status":"Ok"`, listNone, protocol.CodeOK, ""},
		"reboot":  {`"status":"Ok","reboot_required":true`, `"status":"Ok"`, listNone, protocol.CodeOKRebootRequired, ""},
		"msi busy": {`"status":"Ok"`, `"status":"InstallError","installer_error_code":1618`, listNone,
			protocol.CodeRejectedBusy, "OpenJS.NodeJS.LTS: InstallError, installer exit code 1618"},
		"installer failed": {`"status":"InstallError","installer_error_code":1603,"extended_error_code":-1978335216`,
			`"status":"Ok"`, listNone, protocol.CodeFailedPackageManager, "jqlang.jq: InstallError, installer exit code 1603, 0x8A150010"},
		// One package not even downloaded while the other went through: the run changed the machine, so not precheck_.
		"download, other ok": {`"status":"DownloadError"`, `"status":"Ok"`, listNone, protocol.CodeFailedPackageManager, "DownloadError"},
		"download, nothing else": {`"status":"CatalogError","extended_error_code":-1978335137`, `"status":"NoApplicableUpgrade"`,
			listNone, protocol.CodePrecheckRepoUnreachable, "jqlang.jq: CatalogError, 0x8A15005F"},
		// ADR-0151: the installer does not match its manifest's hash - its own code, decided on the number.
		"hash mismatch, nothing else": {`"status":"DownloadError","extended_error_code":-1978335215`, `"status":"NoApplicableUpgrade"`,
			listNone, protocol.CodePrecheckHashMismatch, "jqlang.jq: DownloadError, 0x8A150011"},
		"hash mismatch, other ok": {`"status":"DownloadError","extended_error_code":-1978335215`, `"status":"Ok"`,
			listNone, protocol.CodeFailedPackageManager, "jqlang.jq: DownloadError, 0x8A150011"},
		"download failed, other code": {`"status":"DownloadError","extended_error_code":-1978335224`, `"status":"NoApplicableUpgrade"`,
			listNone, protocol.CodePrecheckRepoUnreachable, "jqlang.jq: DownloadError, 0x8A150008"},
		"thrown": {`"status":"exception","error_type":"System.Exception","detail":"No package found"`, `"status":"Ok"`, listNone,
			protocol.CodeFailedPackageManager, "jqlang.jq: exception (System.Exception: No package found)"},
		"still pending": {`"status":"Ok"`, `"status":"NoApplicableUpgrade"`, strings.Replace(listTwo, `{"id":"jqlang.jq","name":"jq","installed":"1.7.0","available":"1.7.1","source":"winget"},`, "", 1),
			protocol.CodeFailedVerification, "still pending after the run: OpenJS.NodeJS.LTS 20.11.1 -> 22.2.0"},
	} {
		w, _, l := newWinget(true, out(listTwo), out(tc.after))
		l.lines = []string{`{"event":"start","id":"jqlang.jq"}`, `{"event":"result","id":"jqlang.jq",` + tc.jq + `}`,
			`{"event":"start","id":"OpenJS.NodeJS.LTS"}`, `{"event":"result","id":"OpenJS.NodeJS.LTS",` + tc.node + `}`,
			`{"event":"done"}`}
		res, _, _ := install(w, all, "")
		if res.Code != tc.want || !strings.Contains(res.Detail, tc.detail) || res.Planned != 2 {
			t.Errorf("%s: %s %q", name, res.Code, res.Detail)
		}
	}
}

// A run that ends without a result for a package (PowerShell died) is no success.
func TestInstallMissingResult(t *testing.T) {
	w, _, l := newWinget(true, out(listTwo), out(listNone))
	l.lines = []string{`{"event":"start","id":"jqlang.jq"}`}
	if res, _, _ := install(w, all, ""); res.Code != protocol.CodeFailedPackageManager || !strings.Contains(res.Detail, "no result") {
		t.Fatalf("missing result: %+v", res)
	}
}

func TestWithIDsQuotes(t *testing.T) {
	if got := withIDs([]string{"a.b", "c'd"}); !strings.HasPrefix(got, "$VordrIds = @('a.b', 'c''d')\n") {
		t.Fatalf("withIDs: %q", got[:40])
	}
}
