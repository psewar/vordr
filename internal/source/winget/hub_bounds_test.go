// An external test: the hub reads winget's ID pattern through the policy, so a test inside the package could not
// import the hub.
package winget_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hub"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/source/winget"
	"github.com/psewar/vordr/internal/wire"
)

// answers plays the list script's outputs in turn.
type answers struct{ outputs []runner.Result }

func (a *answers) Run(context.Context, []string, string, ...string) runner.Result {
	if len(a.outputs) == 0 {
		return runner.Result{Err: errors.New("no more answers")}
	}
	r := a.outputs[0]
	a.outputs = a.outputs[1:]
	return r
}

// session answers every question in a user's session with the same text.
type session string

func (s session) Lines(context.Context, func(string), string, ...string) runner.Result {
	return out(string(s))
}

// The signed-in users write their answers themselves (ADR-0276); whatever they say, the hub takes the report.
func TestTheHubTakesWhatASessionSays(t *testing.T) {
	var packages []string
	for i := range 500 {
		packages = append(packages, fmt.Sprintf(`{"id":"P%d%s","installed":"%s","available":"%s","source":"%s","msix":true}`,
			i, strings.Repeat("x", 100), strings.Repeat("1", 64), strings.Repeat("2", 64+i%2), strings.Repeat("s", i)))
	}
	w := &winget.Winget{Run: &answers{outputs: []runner.Result{out(`{"status":"ok","packages":[]}`)}},
		PowerShell: `C:\Program Files\PowerShell\7\pwsh.exe`, Elevated: true, System: true,
		Now: func() time.Time { return time.Date(2026, 10, 30, 2, 0, 0, 0, time.UTC) }}
	w.Sessions = func() []winget.Session {
		s := winget.Session{Lines: session(`{"status":"ok","packages":[` + strings.Join(packages, ",") + `]}`), Close: func() {}}
		return []winget.Session{s, s}
	}
	got := w.Check(context.Background())
	if got.Pending == 0 {
		t.Fatalf("nothing pending: %+v", got)
	}
	if miss := hub.ReportNotTaken(wire.Report{T: wire.TReport, CheckedAt: w.Now(), Sources: []source.Report{got}}); miss != nil {
		t.Errorf("the hub does not take %v", miss)
	}
}

func out(s string) runner.Result { return runner.Result{Stdout: []byte(s)} }

// What winget reports reaches the hub whole (ADR-0195), in the cases its own tests play: upgrades with one the source
// leaves out, one of an unknown installed version and an older copy with the newest version beside it, one agent.yaml
// holds with the longest reason it may have and one that is not installed, none, the client missing, a failure with
// PowerShell's text, the service without PowerShell 7, a script that did not run or answer.
func TestTheHubTakesWhatWingetReports(t *testing.T) {
	const list = `{"status":"ok","winget_version":"v1.29.380","client_version":"1.29.380","user":"bob","packages":[` +
		`{"id":"jqlang.jq","name":"jq","installed":"1.7.0","available":"1.7.1","source":"winget"},` +
		`{"id":"OpenJS.NodeJS.LTS","name":"Node.js (LTS)","installed":"20.11.1","available":"22.2.0","source":"winget"},` +
		`{"id":"Example.Copies","name":"Example Copies","installed":"4.1.0","available":"4.1.1","source":"winget","beside":"4.1.1"},` +
		`{"id":"Example.Launcher","name":"Example Launcher","installed":"Unknown","available":"2.0.0.1000","source":"winget"},` +
		`{"id":"bad id; rm","name":"x","installed":"1","available":"2","source":"winget"}]}`
	for name, c := range map[string]struct {
		res    runner.Result
		system bool
	}{
		"upgrades": {out("WARNING: something\n" + list + "\n"), false},
		"none": {out(`{"status":"ok","winget_version":"v1.29.380","client_version":"1.29.380","user":"bob",` +
			`"packages":[]}`), false},
		"client missing": {out(`{"status":"client_missing","user":"SYSTEM"}`), false},
		"failed": {out(`{"status":"failed","error_type":"System.Runtime.InteropServices.COMException",` +
			`"detail":"No connection could be made\r\n\tat Microsoft.WinGet"}`), false},
		"the service without PowerShell 7": {runner.Result{}, true},
		"cannot run":                       {runner.Result{Err: errors.New("not found")}, false},
		"exit code":                        {runner.Result{ExitCode: 1, Stderr: []byte("boom")}, false},
		"no json":                          {out("Get-WinGetPackage : something\n"), false},
	} {
		w := &winget.Winget{Run: &answers{outputs: []runner.Result{c.res}},
			PowerShell: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Elevated: true, System: c.system,
			Now:       func() time.Time { return time.Date(2026, 10, 30, 2, 0, 0, 0, time.UTC) },
			FreeBytes: func() (uint64, bool) { return 50 << 30, true }, Busy: func() bool { return false },
			Pending: func() source.Reboot { return source.Reboot{Required: true, Checked: []string{"windows_update"}} },
			Held:    map[string]string{"openjs.nodejs.lts": strings.Repeat("r", protocol.MaxHoldReasonLen), "example.gone": "r"}}
		reboot := w.Reboot()
		rep := wire.Report{T: wire.TReport, CheckedAt: w.Now(), Sources: []source.Report{w.Check(context.Background())},
			Reboot: &reboot}
		if miss := hub.ReportNotTaken(rep); miss != nil {
			t.Errorf("%s: the hub does not take %v", name, miss)
		}
	}
}
