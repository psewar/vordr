package hub

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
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

// onHost is take for another host.
func onHost(t *testing.T, d *Detection, node string, events ...detection.Event) []DetectionMatch {
	t.Helper()
	out, err := d.Take(node, detection.Batch{Events: events})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func addRule(t *testing.T, d *Detection, name, rule string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(d.cfg.Rules, name), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(); err != nil {
		t.Fatal(err)
	}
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
	if code, _ := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	if code, _ := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminAlready {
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
	if code, _ := d.MarkCall("web", whoamiID, id, nil); code != AdminOK {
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
	if code, _ := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminOK {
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
	if code, _ := d.MarkCall("web", whoamiID, "", known(f.now)); code != AdminUnknownCall {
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
	if code, _ := d.MarkCall("web", hiddenID, id, known(f.now)); code != AdminOK {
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
	if code, _ := d.MarkCall("web", hiddenID, calls[0].ID, known(f.now)); code != AdminOK {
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
	const marks = wire.MaxDetectionKnown + 5
	for i := range wire.MaxDetectionCalls + 20 {
		take(t, d, startEvent(f.now.Add(time.Duration(i)*time.Second), fmt.Sprint("whoami ", i), `C:\p.exe`))
		if i < marks {
			if code, _ := d.MarkCall("web", whoamiID, callsOf(t, d)[0].ID, known(f.now)); code != AdminOK {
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
	const open = wire.MaxDetectionCalls + 20 - marks
	const kept = wire.MaxDetectionCalls - wire.MaxDetectionKnown
	if named != wire.MaxDetectionCalls || marked != wire.MaxDetectionKnown || rest != open-kept || total != wire.MaxDetectionKnown+open {
		t.Fatalf("named %d, known %d, rest %d, total %d", named, marked, rest, total)
	}
	// A known call that the view had no room for is still known.
	if m := take(t, d, startEvent(f.now.Add(time.Hour), "whoami 0", `C:\p.exe`)); m[0].Known != 1 {
		t.Fatalf("matches %+v", m)
	}

	f.now = f.now.AddDate(0, 0, 31)
	take(t, d, startEvent(f.now, "whoami 0", `C:\p.exe`))
	if c := callsOf(t, d); len(c) != 1 || c[0].Known != nil || len(d.marks) != 0 {
		t.Fatalf("a known call unseen for keep_days is still known: %+v", c)
	}
}

func TestMarksAreBounded(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	for i := range maxCallMarks {
		d.setMark(fmt.Sprint(i), []string{whoamiID}, *known(f.now), f.now)
	}
	take(t, d, startEvent(f.now, "whoami", `C:\p.exe`))
	id := callsOf(t, d)[0].ID
	if code, _ := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminTooManyKnown || callsOf(t, d)[0].Known != nil {
		t.Fatal(code)
	}
	delete(d.marks, "0")
	if code, _ := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
}

// One verdict holds on every host, also on one that runs the call later, until it is taken back anywhere.
func TestAMarkHoldsOnEveryHost(t *testing.T) {
	f, dir := detectionFixture(t)
	d := f.srv.Detection
	ev := startEvent(f.now, "whoami /all", `C:\p.exe`)
	take(t, d, ev)
	onHost(t, d, "db", ev)
	id := callsOf(t, d)[0].ID
	if code, rules := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminOK || len(rules) != 1 {
		t.Fatal(code, rules)
	}
	again, err := NewDetection(dir, d.cfg, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []*Detection{d, again} {
		if c := d.View("db").Matches[0].Calls[0]; c.Known == nil || c.Known.Reason != "monitoring" {
			t.Fatalf("on the other host %+v", c)
		}
		if m := onHost(t, d, "new", ev, startEvent(f.now, "whoami /priv", `C:\p.exe`)); m[0].Count != 2 || m[0].Known != 1 {
			t.Fatalf("on a new host %+v", m)
		}
	}
	d.Forget("web") // the mark is not the host's
	if m := onHost(t, d, "new", ev); m[0].Known != 1 {
		t.Fatalf("after its host is gone %+v", m)
	}
	if code, _ := d.MarkCall("web", whoamiID, id, nil); code != AdminUnknownCall {
		t.Fatal(code)
	}
	if code, _ := d.MarkCall("db", whoamiID, id, nil); code != AdminOK {
		t.Fatal(code)
	}
	if m := onHost(t, d, "new", ev); m[0].Known != 0 {
		t.Fatalf("still known after the mark was taken back: %+v", m)
	}
}

const allID = "5a0c7be2-41d9-4f36-9b1e-08d3c2f4a617"

const allRule = `title: Whoami All
id: 5a0c7be2-41d9-4f36-9b1e-08d3c2f4a617
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: '/all'
  condition: selection
`

// The mark covers the rules the call had matched when a person judged it. One that matches it only later is open.
func TestAMarkCoversTheRulesMatchedSoFar(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	ev := startEvent(f.now, "whoami /all", `C:\p.exe`)
	take(t, d, ev)
	id := callsOf(t, d)[0].ID
	if code, _ := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	addRule(t, d, "all.yml", allRule)
	knownOf := func() map[string]int {
		out := map[string]int{}
		for _, m := range take(t, d, ev) {
			out[m.Rule] = m.Known
		}
		return out
	}
	if k := knownOf(); len(k) != 2 || k[whoamiID] != 1 || k[allID] != 0 {
		t.Fatalf("known %v", k)
	}
	later := known(f.now.Add(time.Minute))
	later.Reason = "looked again"
	if code, rules := d.MarkCall("web", allID, id, later); code != AdminOK || len(rules) != 2 {
		t.Fatal(code, rules)
	}
	if k := knownOf(); k[whoamiID] != 1 || k[allID] != 1 {
		t.Fatalf("known %v", k)
	}
	for _, m := range d.View("web").Matches {
		if m.Calls[0].Known.Reason != "looked again" {
			t.Fatalf("%s: %+v", m.Rule, m.Calls[0].Known)
		}
	}
	if code, rules := d.MarkCall("web", whoamiID, id, nil); code != AdminOK || len(rules) != 2 {
		t.Fatal(code, rules)
	}
	if k := knownOf(); k[whoamiID] != 0 || k[allID] != 0 {
		t.Fatalf("taken back, but known %v", k)
	}
	if code, rules := d.MarkCall("web", whoamiID, id, later); code != AdminOK || len(rules) != 2 {
		t.Fatalf("one mark for both rules: %s, %v", code, rules)
	}
}

// A call that some host runs stays known, and the marks reach the disk without a save per batch.
func TestAMarkLastsWhileAnyHostRunsTheCall(t *testing.T) {
	f, dir := detectionFixture(t)
	d := f.srv.Detection
	ev := startEvent(f.now, "whoami", `C:\p.exe`)
	take(t, d, ev)
	if code, _ := d.MarkCall("web", whoamiID, callsOf(t, d)[0].ID, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	for range 3 {
		f.now = f.now.AddDate(0, 0, 20)
		ev.Time = f.now
		onHost(t, d, "db", ev)
	}
	ev.Time = f.now
	if m := take(t, d, ev); m[0].Known != 1 {
		t.Fatalf("matches %+v", m)
	}
	again, err := NewDetection(dir, d.cfg, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if m := onHost(t, again, "db", ev); m[0].Known != 1 {
		t.Fatal("the hub forgot over a restart when a host last ran the call")
	}
}

// The marks an earlier hub kept with the calls of a host go on.
func TestMarksOfAnEarlierHubAreTakenOver(t *testing.T) {
	f, dir := detectionFixture(t)
	d := f.srv.Detection
	ev := startEvent(f.now, "whoami", `C:\p.exe`)
	take(t, d, ev)
	id := callsOf(t, d)[0].ID
	d.hosts["web"].View.Matches[0].Calls[0].Known = known(f.now)
	if err := saveList(d.file("web"), d.hosts["web"]); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second hub reads the marks from their own file
		again, err := NewDetection(dir, d.cfg, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
		if err != nil {
			t.Fatal(err)
		}
		if c := callsOf(t, again); c[0].ID != id || c[0].Known == nil || c[0].Known.Reason != "monitoring" {
			t.Fatalf("calls %+v", c)
		}
		if m := onHost(t, again, "db", ev); m[0].Known != 1 {
			t.Fatalf("matches %+v", m)
		}
		take(t, again, ev)
	}
}

// Damaged marks open every call again; they neither stop the hub nor keep a new mark from being set.
func TestDamagedMarksOpenEveryCall(t *testing.T) {
	f, dir := detectionFixture(t)
	d := f.srv.Detection
	ev := startEvent(f.now, "whoami", `C:\p.exe`)
	take(t, d, ev)
	id := callsOf(t, d)[0].ID
	if code, _ := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	if err := os.WriteFile(d.marksFile, []byte(`[{"call":"`+id), 0o600); err != nil {
		t.Fatal(err)
	}
	var said strings.Builder
	for _, want := range []bool{false, true} {
		again, err := NewDetection(dir, d.cfg, func() time.Time { return f.now }, log.New(&said, "", 0))
		if err != nil {
			t.Fatal(err)
		}
		if c := callsOf(t, again); (c[0].Known != nil) != want {
			t.Fatalf("known %v, want %v", c[0].Known, want)
		}
		if code, _ := again.MarkCall("web", whoamiID, id, known(f.now)); !want && code != AdminOK {
			t.Fatal(code)
		}
	}
	if strings.Count(said.String(), "unreadable") != 1 {
		t.Fatalf("log %q", said.String())
	}
}

func TestAMarkThatCannotBeSavedIsNotSet(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	take(t, d, startEvent(f.now, "whoami", `C:\p.exe`))
	id := callsOf(t, d)[0].ID
	good := d.marksFile
	d.marksFile = filepath.Join(d.cfg.Rules, "none.yml", "x") // below a file
	if err := os.WriteFile(filepath.Dir(d.marksFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminStoreFailed || callsOf(t, d)[0].Known != nil {
		t.Fatal(code)
	}
	d.marksFile, good = good, d.marksFile
	if code, _ := d.MarkCall("web", whoamiID, id, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	d.marksFile = good
	if code, _ := d.MarkCall("web", whoamiID, id, nil); code != AdminStoreFailed || callsOf(t, d)[0].Known == nil {
		t.Fatal(code)
	}
}

// What is drawn anew for each run, or differs per host for the same account, is one call; anything else is not.
func TestNamesDrawnAnewAreOneCall(t *testing.T) {
	const a, b = "0b7c3d52-9e14-4f6a-8d21-5c6e7f801234", "F1E2D3C4-1234-4ABC-9DEF-00112233AABB"
	start := func(line, user, sid string) string {
		ev := startEvent(time.Time{}, line, `C:\p.exe`)
		ev.Fields["SubjectUserName"], ev.Fields["SubjectUserSid"] = user, sid
		return callID(ev)
	}
	line := func(l string) string { return start(l, "someone", "S-1-5-21-1-2-3-1001") }
	file := func(p string) string {
		return callID(scriptEvent(time.Time{}, strings.Repeat("a", detection.MaxScriptLen), "S-1-5-18", p))
	}
	for what, c := range map[string]struct {
		one, other string
		same       bool
	}{
		"a script a build agent wrote": {line(`pwsh -Command ". 'C:\agent\_work\_temp\` + a + `.ps1'"`), line(`pwsh -Command ". 'C:\agent\_work\_temp\` + b + `.ps1'"`), true},
		"a script in a session's Temp": {line(`powershell -File C:\Users\someone\AppData\Local\Temp\2\` + a + `.ps1`), line(`powershell -File C:\Users\someone\AppData\Local\Temp\13\` + b + `.ps1`), true},
		"the compiler's arguments":     {line(`csc.exe /noconfig @"C:\Windows\Temp\ab12cd34\ab12cd34.cmdline"`), line(`csc.exe /noconfig @"C:\Windows\Temp\zz98yy76\zz98yy76.cmdline"`), true},
		"the same without a folder":    {line(`csc.exe @"C:\Windows\Temp\ab12cd34.cmdline"`), line(`csc.exe @"C:\Windows\Temp\zz98yy76.cmdline"`), true},
		"the system on two hosts":      {start("whoami", "WEB$", "S-1-5-18"), start("whoami", "DB$", "S-1-5-18"), true},
		"a service in two languages":   {start("whoami", "LOCAL SERVICE", "S-1-5-19"), start("whoami", "LOKALER DIENST", "S-1-5-19"), true},
		"a script file":                {file(`C:\ProgramData\Tool\` + a + `.ps1`), file(`C:\ProgramData\Tool\` + b + `.ps1`), true},
		"a folder of a script file":    {file(`C:\ProgramData\` + a + `\x.ps1`), file(`C:\ProgramData\` + b + `\x.ps1`), true},

		"another folder":                {line(`powershell -File C:\ProgramData\` + a + `.ps1`), line(`powershell -File C:\ProgramData\` + b + `.ps1`), false},
		"a program in Temp":             {line(`C:\Windows\Temp\` + a + `.exe`), line(`C:\Windows\Temp\` + b + `.exe`), false},
		"a script file that goes on":    {line(`C:\Windows\Temp\` + a + `.ps1.exe`), line(`C:\Windows\Temp\` + b + `.ps1.exe`), false},
		"a name that is not random":     {line(`powershell -File C:\Windows\Temp\setup.ps1`), line(`powershell -File C:\Windows\Temp\other.ps1`), false},
		"a class id":                    {line(`rundll32.exe -sta {` + a + `}`), line(`rundll32.exe -sta {` + b + `}`), false},
		"what follows the script":       {line(`powershell -File C:\Windows\Temp\` + a + `.ps1 -Mode Test`), line(`powershell -File C:\Windows\Temp\` + b + `.ps1 -Mode Run`), false},
		"another drive":                 {line(`powershell -File C:\Temp\` + a + `.ps1`), line(`powershell -File D:\Temp\` + b + `.ps1`), false},
		"two computers in the domain":   {start("whoami", "WEB$", "S-1-5-21-1-2-3-1101"), start("whoami", "DB$", "S-1-5-21-1-2-3-1102"), false},
		"the system and a service":      {start("whoami", "WEB$", "S-1-5-18"), start("whoami", "WEB$", "S-1-5-20"), false},
		"a user named like the system":  {start("whoami", "S-1-5-18x", "S-1-5-21-1-2-3-1001"), start("whoami", "WEB$", "S-1-5-18"), false},
		"a product id in a script file": {file(`C:\ProgramData\{` + a + `}\x.ps1`), file(`C:\ProgramData\{` + b + `}\x.ps1`), false},
	} {
		if c.one == "" || c.other == "" || (c.one == c.other) != c.same {
			t.Errorf("%s: %q, %q", what, c.one, c.other)
		}
	}
	// A value that may be cut has no id, however short it gets without its random names.
	if id := line(strings.Repeat(`C:\Windows\Temp\`+a+`.ps1 `, 80)); id != "" {
		t.Errorf("a cut command line has the id %s", id)
	}
}

func signedScript(at time.Time, script, user, path string) detection.Event {
	ev := scriptEvent(at, script, user, path)
	ev.Signer = detection.SignerMicrosoft
	return ev
}

// A script its publisher signed is known without a mark, under every rule and on every host. It stays in the view.
func TestASignedScriptIsKnown(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	addRule(t, d, "hidden.yml", hiddenRule)
	const system, file = "S-1-5-18", `C:\Program Files\Thing\Thing.psm1`
	script, other := strings.Repeat("a", detection.MaxScriptLen), strings.Repeat("b", detection.MaxScriptLen)

	take(t, d, scriptEvent(f.now, script, system, file)) // before the agent could tell
	if c := callsOf(t, d); len(c) != 1 || c[0].Known != nil || c[0].Signer != "" {
		t.Fatalf("calls %+v", c)
	}
	f.now = f.now.Add(time.Minute)
	m := take(t, d, signedScript(f.now, script, system, file), scriptEvent(f.now, other, system, file))
	if len(m) != 1 || m[0].Count != 2 || m[0].Known != 1 {
		t.Fatalf("matches %+v", m)
	}
	calls := callsOf(t, d)
	if len(calls) != 2 {
		t.Fatalf("calls %+v", calls)
	}
	id := ""
	for _, c := range calls {
		signed := c.Signer == detection.SignerMicrosoft
		if signed != (c.Known != nil) || signed && (c.Count != 2 || c.Known.By != "hub" || c.Known.Reason == "" || c.Known.At.IsZero()) {
			t.Fatalf("call %+v", c)
		}
		if signed {
			id = c.ID
		}
	}
	// There is no mark to take back; a person can still set one.
	for _, k := range []*wire.DetectionKnownView{nil, known(f.now)} {
		code, _ := d.MarkCall("web", hiddenID, id, k)
		if want := map[bool]AdminCode{true: AdminAlready, false: AdminOK}[k == nil]; code != want {
			t.Fatalf("mark %v: %s", k, code)
		}
	}
	if c := callsOf(t, d); !slices.ContainsFunc(c, func(c wire.DetectionCallView) bool { return c.ID == id && c.Known.By == "ha:operator" }) {
		t.Fatalf("a person's mark comes first: %+v", c)
	}
}

// Only a script the agent read completely can be known by its signature, and only by a publisher the hub knows.
func TestASignatureCountsOnlyForANamedScript(t *testing.T) {
	const system, file = "S-1-5-18", `C:\p.ps1`
	script := strings.Repeat("a", detection.MaxScriptLen)
	for what, change := range map[string]func(ev *detection.Event){
		"no name":               func(ev *detection.Event) { ev.Script = "" },
		"no user":               func(ev *detection.Event) { ev.User = "" },
		"a path that is cut":    func(ev *detection.Event) { ev.Fields["Path"] = strings.Repeat("x", detection.MaxFieldLen) },
		"another publisher":     func(ev *detection.Event) { ev.Signer = "someone" },
		"a process start":       func(ev *detection.Event) { *ev = startEvent(ev.Time, "whoami", `C:\p.exe`); ev.Signer = "microsoft" },
		"a start with a script": func(ev *detection.Event) { ev.ID = 4688; ev.Channel = "Security" },
	} {
		ev := signedScript(time.Time{}, script, system, file)
		if c := callOf(&sigma.Rule{}, ev); c.Signer != detection.SignerMicrosoft {
			t.Fatalf("signed: %+v", c)
		}
		change(&ev)
		if c := callOf(&sigma.Rule{}, ev); c.Signer != "" {
			t.Errorf("%s: %+v", what, c)
		}
	}
	ev := signedScript(time.Time{}, script, system, file)
	ev.Signer = "not a code"
	if o := boundEvents(&detection.Batch{Events: []detection.Event{ev}}); o.whole() {
		t.Error("took a signer that is no code")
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

// nameless is a start whose command line may be cut, so nobody can tell it from others like it.
func nameless(at time.Time, what string) detection.Event {
	return startEvent(at, "whoami "+what+strings.Repeat("x", detection.MaxFieldLen), `C:\p.exe`)
}

// The rest is known for what the person saw, and open again with the next match, also one that is late.
func TestTheRestIsKnownUntilMoreOfItComes(t *testing.T) {
	f, dir := detectionFixture(t)
	d := f.srv.Detection
	take(t, d, nameless(f.now, "1"), nameless(f.now, "2"), startEvent(f.now, "whoami", `C:\p.exe`))
	onHost(t, d, "db", nameless(f.now, "1"), nameless(f.now, "2"))
	rest := func(d *Detection, node string) wire.DetectionCallView {
		t.Helper()
		v := d.View(node)
		i := slices.IndexFunc(v.Matches[0].Calls, func(c wire.DetectionCallView) bool { return c.ID == "" })
		if i < 0 {
			t.Fatalf("no rest in %+v", v.Matches[0].Calls)
		}
		return v.Matches[0].Calls[i]
	}
	if code := d.MarkRest("web", whoamiID, 1, known(f.now)); code != AdminCallChanged || rest(d, "web").Known != nil {
		t.Fatalf("a match nobody saw: %s", code)
	}
	if code := d.MarkRest("web", whoamiID, 2, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	if k := rest(d, "web").Known; k == nil || k.Reason != "monitoring" || rest(d, "db").Known != nil || len(d.marks) != 0 {
		t.Fatalf("known %+v, on the other host %+v, marks %d", k, rest(d, "db").Known, len(d.marks))
	}
	for _, c := range callsOf(t, d) {
		if c.ID != "" && c.Known != nil {
			t.Fatalf("the mark of the rest covers %+v", c)
		}
	}
	// A call that is told apart leaves the rest alone, and so does a restart of the hub.
	take(t, d, startEvent(f.now.Add(time.Minute), "whoami", `C:\p.exe`))
	again, err := NewDetection(dir, d.cfg, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if rest(again, "web").Known == nil {
		t.Fatal("the mark is gone after a restart")
	}
	seen := rest(again, "web")
	if m := take(t, again, nameless(f.now.Add(-time.Hour), "3")); m[0].Known != 0 {
		t.Fatalf("matches %+v", m)
	}
	if c := rest(again, "web"); c.Known != nil || c.Count != 3 || seen.Known == nil {
		t.Fatalf("after another match %+v, in the view from before %+v", c, seen)
	}
}

// Taking the mark back opens the rest; what does not fit is refused and changes nothing.
func TestTheMarkOfTheRestIsTakenBack(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	take(t, d, nameless(f.now, "1"))
	want := func(what string, got, want AdminCode, marked bool) {
		t.Helper()
		if got != want || (callsOf(t, d)[0].Known != nil) != marked {
			t.Fatalf("%s: %s, want %s, known %+v", what, got, want, callsOf(t, d)[0].Known)
		}
	}
	want("not marked", d.MarkRest("web", whoamiID, 0, nil), AdminAlready, false)
	want("another host", d.MarkRest("db", whoamiID, 1, known(f.now)), AdminUnknownCall, false)
	want("another rule", d.MarkRest("web", "nope", 1, known(f.now)), AdminUnknownCall, false)
	want("mark", d.MarkRest("web", whoamiID, 1, known(f.now)), AdminOK, true)
	want("twice", d.MarkRest("web", whoamiID, 1, known(f.now)), AdminAlready, true)

	good := d.dir
	d.dir = filepath.Join(d.cfg.Rules, "none.yml") // a file
	if err := os.WriteFile(d.dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	want("back, not saved", d.MarkRest("web", whoamiID, 0, nil), AdminStoreFailed, true)
	d.dir = good
	want("back", d.MarkRest("web", whoamiID, 0, nil), AdminOK, false)

	take(t, d, startEvent(f.now, "whoami", `C:\p.exe`))
	f.now = f.now.AddDate(0, 0, 31)
	if code := d.MarkRest("web", whoamiID, 1, known(f.now)); code != AdminUnknownCall {
		t.Fatalf("after keep_days: %s", code)
	}
}

// An open call that loses its id counts with the rest, which is then open again.
func TestACallWithoutRoomOpensTheRest(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	take(t, d, nameless(f.now, "1"))
	if code := d.MarkRest("web", whoamiID, 1, known(f.now)); code != AdminOK {
		t.Fatal(code)
	}
	for i := range wire.MaxDetectionCalls + 1 {
		c := callsOf(t, d)
		if k := c[len(c)-1]; k.ID != "" || k.Known == nil {
			t.Fatalf("after %d calls the rest is %+v", i, k)
		}
		take(t, d, startEvent(f.now.Add(time.Duration(i+1)*time.Second), fmt.Sprint("whoami ", i), `C:\p.exe`))
	}
	c := callsOf(t, d)
	if i := slices.IndexFunc(c, func(c wire.DetectionCallView) bool { return c.ID == "" }); i < 0 || c[i].Known != nil || c[i].Count != 2 {
		t.Fatalf("calls %+v", c)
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
		"no call and no count": {func(k *wire.KnownCall) { k.Call = "" }, AdminBadRequest},
		"a call and a count":   {func(k *wire.KnownCall) { k.Count = 1 }, AdminBadRequest},
		"back with a count":    {func(k *wire.KnownCall) { k.Known, k.Reason, k.Count = false, "", 1 }, AdminBadRequest},
		"no rest":              {func(k *wire.KnownCall) { k.Call, k.Count = "", 1 }, AdminUnknownCall},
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
	if e := eventsOf(t, f, "known_call", "web"); len(e) != 1 || e[0]["reason"] != "monitoring" || e[0]["client"] != "operator" ||
		fmt.Sprint(e[0]["rules"]) != "["+whoamiID+"]" {
		t.Fatalf("events %v", e)
	}
	if code := ask(operator, wire.KnownCall{Rule: whoamiID, Call: id}); code != string(AdminOK) || callsOf(t, d)[0].Known != nil {
		t.Fatalf("take back: %s", code)
	}

	// The rest, which has no id: known for as many as the person saw.
	take(t, d, nameless(f.now, "1"))
	rest := wire.KnownCall{Rule: whoamiID, Count: 2, Known: true, Reason: "seen"}
	if code := ask(operator, rest); code != string(AdminCallChanged) {
		t.Fatalf("another count: %s", code)
	}
	rest.Count = 1
	if code := ask(operator, rest); code != string(AdminOK) {
		t.Fatal(code)
	}
	open := func() (n int) {
		for _, c := range callsOf(t, d) {
			if c.Known == nil {
				n++
			}
		}
		return n
	}
	if e := eventsOf(t, f, "known_call", "web"); open() != 1 || len(e) != 3 || fmt.Sprintf("%v %v %v", e[2]["count"], e[2]["reason"], e[2]["rules"]) != "1 seen ["+whoamiID+"]" {
		t.Fatalf("open %d, events %v", open(), e)
	}
	if code := ask(operator, wire.KnownCall{Rule: whoamiID}); code != string(AdminOK) || open() != 2 {
		t.Fatalf("take back the rest: %s, open %d", code, open())
	}
}
