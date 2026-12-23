package hub

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/sigma"
	"github.com/psewar/vordr/internal/wire"
)

const whoamiID = "0f4c2a51-6b1e-4d2f-9a8e-1c2b3d4e5f60"

func startEvent(at time.Time, line, parent string) detection.Event {
	return detection.Event{Channel: "Security", ID: 4688, Record: 7, Time: at, Fields: map[string]string{
		"NewProcessName": `C:\Windows\System32\whoami.exe`, "CommandLine": line, "ParentProcessName": parent,
		"SubjectUserName": "someone"}}
}

func take(t *testing.T, d *Detection, events ...detection.Event) []DetectionMatch {
	t.Helper()
	out, err := d.Take("web", detection.Batch{Events: events})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func callsOf(t *testing.T, d *Detection) []wire.DetectionCallView {
	t.Helper()
	v := d.View("web")
	if v == nil || len(v.Matches) != 1 {
		t.Fatalf("view %+v", v)
	}
	return v.Matches[0].Calls
}

func known(at time.Time) *wire.DetectionKnownView {
	return &wire.DetectionKnownView{By: "ha:operator", At: at, Reason: "monitoring"}
}

// A mark covers the very same start alone: another command line, parent, or user stays open.
func TestAKnownCallCoversOnlyItself(t *testing.T) {
	f, dir := detectionFixture(t)
	d := f.srv.Detection
	const agent, shell = `C:\Program Files\Monitor\monitor.exe`, `C:\Windows\System32\cmd.exe`
	take(t, d, startEvent(f.now, "whoami /all", agent))
	calls := callsOf(t, d)
	if len(calls) != 1 || calls[0].ID == "" || calls[0].Fields["ParentProcessName"] != agent ||
		calls[0].Fields["SubjectUserName"] != "someone" || calls[0].Fields["CommandLine"] != "whoami /all" {
		t.Fatalf("calls %+v", calls)
	}
	id := calls[0].ID
	if code := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	if code := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminAlready {
		t.Fatal(code)
	}

	f.now = f.now.Add(time.Minute)
	other := startEvent(f.now, "whoami /all", agent)
	other.Fields["SubjectUserName"] = "someone else"
	m := take(t, d, startEvent(f.now, "whoami /all", agent), startEvent(f.now, "whoami /priv", agent),
		startEvent(f.now, "whoami /all", shell), other)
	if len(m) != 1 || m[0].Count != 4 || m[0].Known != 1 {
		t.Fatalf("matches %+v", m)
	}
	open := 0
	for _, c := range callsOf(t, d) {
		switch {
		case c.ID == id && (c.Known == nil || c.Count != 2 || c.Known.Reason != "monitoring"):
			t.Fatalf("known call %+v", c)
		case c.ID != id && c.Known == nil:
			open++
		}
	}
	if open != 3 {
		t.Fatalf("%d open calls", open)
	}

	again, err := NewDetection(dir, d.cfg, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if m := take(t, again, startEvent(f.now, "whoami /all", agent)); m[0].Known != 1 {
		t.Fatal("the mark is gone after a restart")
	}
	if code := d.MarkCall("web", whoamiID, id, nil); code != AdminOK {
		t.Fatal(code)
	}
	if m := take(t, d, startEvent(f.now, "whoami /all", agent)); m[0].Known != 0 {
		t.Fatal("still known after the mark was taken back")
	}
}

// What the event does not say, or what may be cut, cannot be told apart and so not be marked.
func TestACallThatIsNotExactHasNoID(t *testing.T) {
	at := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	for name, change := range map[string]func(e *detection.Event){
		"no command line":         func(e *detection.Event) { delete(e.Fields, "CommandLine") },
		"no parent":               func(e *detection.Event) { e.Fields["ParentProcessName"] = "" },
		"maybe cut":               func(e *detection.Event) { e.Fields["CommandLine"] = strings.Repeat("x", detection.MaxFieldLen-3) },
		"maybe cut by its source": func(e *detection.Event) { e.Fields["CommandLine"] = strings.Repeat("x", 3*detection.MaxFieldLen) },
		"the longest":             func(e *detection.Event) { e.Fields["CommandLine"] = strings.Repeat("x", detection.MaxLongFieldLen) },
		"another event":           func(e *detection.Event) { e.ID = 4624 },
	} {
		e := startEvent(at, "whoami", `C:\p.exe`)
		if callID(e) == "" {
			t.Fatal("an exact start has no id")
		}
		change(&e)
		if id := callID(e); id != "" {
			t.Errorf("%s: %s", name, id)
		}
	}
	a, b := startEvent(at, "ab", "c"), startEvent(at, "a", "bc")
	if callID(a) == callID(b) {
		t.Error("the fields run together")
	}
}

// The marks a hub has kept stay with their starts.
func TestTheIDOfAStartStays(t *testing.T) {
	for line, want := range map[string]string{
		"whoami /all": "d00e3e7df5fd817afe545560ea7fe988",
		strings.Repeat("x", detection.MaxFieldLen-utf8.UTFMax): "4072616431a0643ea24d6ce4f995f40a", // the longest with an id
	} {
		if id := callID(startEvent(time.Time{}, line, `C:\p.exe`)); id != want {
			t.Errorf("%d bytes: %s", len(line), id)
		}
	}
}

// Command lines that differ only far behind are never one call, and none of them passes for a known one: whether the
// value came whole, or cut by an older agent or by what logged it.
func TestLongCommandLinesAreNotOneCall(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	start := "whoami " + strings.Repeat("x", detection.MaxFieldLen-utf8.UTFMax-len("whoami "))
	take(t, d, startEvent(f.now, start, `C:\p.exe`))
	id := callsOf(t, d)[0].ID
	if code := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	long := start + strings.Repeat("x", 28000)
	f.now = f.now.Add(time.Minute)
	m := take(t, d, startEvent(f.now, start+"xxxx", `C:\p.exe`), startEvent(f.now, long+"1", `C:\p.exe`),
		startEvent(f.now, long+"2", `C:\p.exe`), startEvent(f.now, start, `C:\p.exe`))
	if len(m) != 1 || m[0].Count != 4 || m[0].Known != 1 {
		t.Fatalf("matches %+v", m)
	}
	for _, c := range callsOf(t, d) {
		if c.ID != id && (c.ID != "" || c.Known != nil || c.Count != 3) || c.ID == id && c.Count != 2 {
			t.Errorf("call %q, known %v, %d times", c.ID, c.Known, c.Count)
		}
	}
	if code := d.MarkCall("web", whoamiID, "", known(f.now)); code != AdminUnknownCall {
		t.Fatalf("marked what has no id: %s", code)
	}
}

// A rule sees the end of the longest command line, and the view keeps its start.
func TestTheEndOfALongCommandLineMatches(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	const rule = "title: Evil\nid: 3c6f0d1e-9a42-4b7d-8e15-2f7a6b5c4d30\nlevel: high\n" +
		"logsource: {product: windows, category: process_creation}\n" +
		"detection:\n  selection:\n    CommandLine|endswith: ' -run evil'\n  condition: selection\n"
	if err := os.WriteFile(filepath.Join(d.cfg.Rules, "evil.yml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	const end = " -run evil"
	line := `C:\t.exe ` + strings.Repeat("\u20ac", 32767-len(`C:\t.exe `)-len(end)) + end
	ev := startEvent(f.now, line, `C:\p.exe`)
	ev.Fields["NewProcessName"] = `C:\t.exe`
	b := detection.Batch{Events: []detection.Event{ev}}
	if o := boundEvents(&b); !o.whole() {
		t.Fatalf("refused: %v", o.notTaken())
	}
	if m := take(t, d, ev); len(m) != 1 || m[0].Count != 1 {
		t.Fatalf("matches %+v", m)
	}
	if got := callsOf(t, d)[0].Fields["CommandLine"]; len(got) > maxDetectionFieldLen || !strings.HasPrefix(line, got) {
		t.Fatalf("kept %d bytes", len(got))
	}
}

const hiddenID = "7d2b9f64-3c15-4e8a-b0a7-5e6f70819203"

const hiddenRule = `title: Hidden Window
id: 7d2b9f64-3c15-4e8a-b0a7-5e6f70819203
level: high
logsource:
  product: windows
  category: ps_script
detection:
  selection:
    ScriptBlockText|contains: '-WindowStyle Hidden'
  condition: selection
`

// lastRecord gives every script event its own record, as Windows does.
var lastRecord atomic.Uint64

func scriptEvent(at time.Time, script, user, path string) detection.Event {
	return detection.Event{Channel: detection.ScriptBlockChannel, ID: detection.ScriptBlockID, Record: lastRecord.Add(1), Time: at,
		Script: script, User: user, Fields: map[string]string{"MessageNumber": "2", "MessageTotal": "3",
			"ScriptBlockText": "start x -WindowStyle Hidden", "Path": path}}
}

// A mark covers the very same script alone: another text, user, or file stays open, and so does a script the agent
// could not name.
func TestAKnownScriptCoversOnlyItself(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	if err := os.WriteFile(filepath.Join(d.cfg.Rules, "hidden.yml"), []byte(hiddenRule), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	const system, file = "S-1-5-18", `C:\Program Files\Thing\Thing.psm1`
	script, other := strings.Repeat("a", detection.MaxScriptLen), strings.Repeat("b", detection.MaxScriptLen)
	take(t, d, scriptEvent(f.now, script, system, file))
	calls := callsOf(t, d)
	if len(calls) != 1 || calls[0].ID == "" || calls[0].Fields["Path"] != file || calls[0].Fields["UserID"] != system ||
		calls[0].Fields["ScriptBlockText"] == "" || len(calls[0].Fields) != 3 {
		t.Fatalf("calls %+v", calls)
	}
	id := calls[0].ID
	if code := d.MarkCall("web", hiddenID, id, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	f.now = f.now.Add(time.Minute)
	m := take(t, d, scriptEvent(f.now, script, system, file), scriptEvent(f.now, other, system, file),
		scriptEvent(f.now, script, "S-1-5-19", file), scriptEvent(f.now, script, system, `C:\Temp\Thing.psm1`),
		scriptEvent(f.now, script, system, ""), scriptEvent(f.now, "", "", file))
	if len(m) != 1 || m[0].Count != 6 || m[0].Known != 1 {
		t.Fatalf("matches %+v", m)
	}
	open, rest := 0, 0
	for _, c := range callsOf(t, d) {
		switch {
		case c.ID == id && (c.Known == nil || c.Count != 2):
			t.Fatalf("known script %+v", c)
		case c.ID == "":
			rest += c.Count
		case c.ID != id && c.Known == nil:
			open++
		}
	}
	if open != 4 || rest != 1 {
		t.Fatalf("%d open scripts, %d without a name", open, rest)
	}
}

// A script longer than one event may hold comes in pieces of the same record: a rule that matches several of them
// counts one run. The parts an older agent sends have a record each and count each, as before.
func TestPiecesOfAScriptCountOnce(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	if err := os.WriteFile(filepath.Join(d.cfg.Rules, "hidden.yml"), []byte(hiddenRule), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	const system, file = "S-1-5-18", `C:\p.ps1`
	script := strings.Repeat("a", detection.MaxScriptLen)
	piece, harmless, again := scriptEvent(f.now, script, system, file), scriptEvent(f.now, script, system, file),
		scriptEvent(f.now.Add(time.Second), script, system, file)
	harmless.Record = piece.Record
	harmless.Fields[detection.ScriptText] = "nothing"
	m := take(t, d, piece, harmless, piece, piece, again, again)
	if len(m) != 1 || m[0].Count != 2 {
		t.Fatalf("matches %+v", m)
	}
	if c := callsOf(t, d); len(c) != 1 || c[0].Count != 2 || !c[0].Last.Equal(again.Time) {
		t.Fatalf("calls %+v", c)
	}
	unnamed := scriptEvent(f.now, "", "", file)
	if m := take(t, d, unnamed, unnamed, scriptEvent(f.now, "", "", file)); len(m) != 1 || m[0].Count != 2 {
		t.Fatalf("without a name: %+v", m)
	}
}

// The logs of Windows PowerShell and of PowerShell 7 number their events apart: the same number in both is not the same
// run. The same script is one call in both, so a mark covers it in both (ADR-0265).
func TestAScriptInBothPowerShellsIsOneCall(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	if err := os.WriteFile(filepath.Join(d.cfg.Rules, "hidden.yml"), []byte(hiddenRule), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
	const system, file = "S-1-5-18", `C:\p.ps1`
	windows := scriptEvent(f.now, strings.Repeat("a", detection.MaxScriptLen), system, file)
	seven := windows
	seven.Channel = detection.PowerShell7Channel
	if m := take(t, d, windows, seven, seven); len(m) != 1 || m[0].Count != 2 {
		t.Fatalf("matches %+v", m)
	}
	calls := callsOf(t, d)
	if len(calls) != 1 || calls[0].ID == "" || calls[0].Count != 2 {
		t.Fatalf("calls %+v", calls)
	}
	if code := d.MarkCall("web", hiddenID, calls[0].ID, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	other := seven
	other.Script, other.Record = strings.Repeat("b", detection.MaxScriptLen), lastRecord.Add(1)
	if m := take(t, d, seven, other); len(m) != 1 || m[0].Count != 2 || m[0].Known != 1 {
		t.Fatalf("after the mark %+v", m)
	}
}

func TestAScriptThatIsNotExactHasNoID(t *testing.T) {
	const system, file = "S-1-5-18", `C:\p.ps1`
	script := strings.Repeat("a", detection.MaxScriptLen)
	for what, change := range map[string]func(ev *detection.Event){
		"a file name that may be cut": func(ev *detection.Event) { ev.Fields["Path"] = strings.Repeat("x", detection.MaxFieldLen) },
		"no script":                   func(ev *detection.Event) { ev.Script = "" },
		"no user":                     func(ev *detection.Event) { ev.User = "" },
		"another event":               func(ev *detection.Event) { ev.ID = 4105 },
		"another channel":             func(ev *detection.Event) { ev.Channel = "Windows PowerShell" },
	} {
		ev := scriptEvent(time.Time{}, script, system, file)
		change(&ev)
		if id := callID(ev); id != "" {
			t.Errorf("%s: id %s", what, id)
		}
	}
	// What an agent sends must not stop the hub.
	ev := scriptEvent(time.Time{}, script, system, file)
	ev.Fields = nil
	if got := keptOf(&sigma.Rule{}, ev); len(got) != 1 || got["UserID"] != system {
		t.Errorf("without fields: %v", got)
	}
}

func TestCallsAreBounded(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	total := 0
	for i := range wire.MaxDetectionCalls + 20 {
		take(t, d, startEvent(f.now.Add(time.Duration(i)*time.Second), fmt.Sprint("whoami ", i), `C:\p.exe`))
		if i < wire.MaxDetectionKnown+1 {
			want := AdminOK
			if i == wire.MaxDetectionKnown {
				want = AdminTooManyKnown
			}
			if code := d.MarkCall("web", whoamiID, callsOf(t, d)[0].ID, known(f.now)); code != want {
				t.Fatalf("mark %d: %s", i, code)
			}
		}
	}
	named, marked, rest := 0, 0, 0
	for _, c := range callsOf(t, d) {
		total += c.Count
		switch {
		case c.ID == "":
			rest += c.Count
		case c.Known != nil:
			marked++
			fallthrough
		default:
			named++
		}
	}
	if named != wire.MaxDetectionCalls || marked != wire.MaxDetectionKnown || rest != 20 || total != wire.MaxDetectionCalls+20 {
		t.Fatalf("named %d, known %d, rest %d, total %d", named, marked, rest, total)
	}

	f.now = f.now.AddDate(0, 0, 31)
	take(t, d, startEvent(f.now, "whoami 0", `C:\p.exe`))
	if c := callsOf(t, d); len(c) != 1 || c[0].Known != nil {
		t.Fatalf("a known call unseen for keep_days is still known: %+v", c)
	}
}

// A match kept by an earlier hub counts as open.
func TestAnOldMatchIsOpen(t *testing.T) {
	m := wire.DetectionMatchView{Count: 3, Fields: map[string]string{"Image": "x"}}
	splitOldMatch(&m)
	if len(m.Calls) != 1 || m.Calls[0].Count != 3 || m.Calls[0].ID != "" || m.Calls[0].Known != nil {
		t.Fatalf("%+v", m.Calls)
	}
}

func TestKnownCallThroughTheHub(t *testing.T) {
	f, ts := liveServer(t)
	cfg := DetectionConfig{Rules: rulesDir(t)}
	cfg.applyDefaults()
	d, err := NewDetection(t.TempDir(), cfg, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Detection = d
	f.host(t, "web", nil, wire.PolicySummary{}, true)
	take(t, d, startEvent(f.now, "whoami /all", `C:\p.exe`))
	id := callsOf(t, d)[0].ID

	operator, _ := dialHA(t, ts.URL, "operator", adminClient(t, f, "operator", RoleOperate))
	looks, _ := dialHA(t, ts.URL, "looks", adminClient(t, f, "looks", RoleObserve))
	ask := func(c *haConn, k wire.KnownCall) string {
		t.Helper()
		k.T, k.RequestID, k.Node = wire.TKnownCall, "r1", "web"
		c.send(k)
		var res wire.KnownCallResult
		c.next(wire.TKnownCallResult, &res)
		return res.Code
	}
	good := wire.KnownCall{Rule: whoamiID, Call: id, Known: true, Reason: "monitoring"}
	if code := ask(looks, good); code != string(AdminRoleForbids) {
		t.Errorf("observe: %s", code)
	}
	for name, c := range map[string]struct {
		change func(k *wire.KnownCall)
		want   AdminCode
	}{
		"no reason":            {func(k *wire.KnownCall) { k.Reason = " " }, AdminBadRequest},
		"reason without known": {func(k *wire.KnownCall) { k.Known = false }, AdminBadRequest},
		"no call":              {func(k *wire.KnownCall) { k.Call = "" }, AdminBadRequest},
		"unknown call":         {func(k *wire.KnownCall) { k.Call = "nope" }, AdminUnknownCall},
		"another rule":         {func(k *wire.KnownCall) { k.Rule = "nope" }, AdminUnknownCall},
		"not marked":           {func(k *wire.KnownCall) { k.Known, k.Reason = false, "" }, AdminAlready},
	} {
		k := good
		c.change(&k)
		if code := ask(operator, k); code != string(c.want) {
			t.Errorf("%s: %s, want %s", name, code, c.want)
		}
	}
	if callsOf(t, d)[0].Known != nil {
		t.Fatal("a refused request marked the call")
	}
	if code := ask(operator, good); code != string(AdminOK) {
		t.Fatal(code)
	}
	if k := callsOf(t, d)[0].Known; k == nil || k.By != "ha:operator" || k.Reason != "monitoring" || !k.At.Equal(f.now) {
		t.Fatalf("known %+v", k)
	}
	if e := eventsOf(t, f, "known_call", "web"); len(e) != 1 || e[0]["reason"] != "monitoring" || e[0]["client"] != "operator" {
		t.Fatalf("events %v", e)
	}
	if code := ask(operator, wire.KnownCall{Rule: whoamiID, Call: id}); code != string(AdminOK) || callsOf(t, d)[0].Known != nil {
		t.Fatalf("take back: %s", code)
	}
}
