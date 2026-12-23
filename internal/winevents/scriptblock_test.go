package winevents

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/detection"
)

const (
	script     = "function Get-Thing {\r\n    param($Name)\n    # a < b && c\r\n    \"$Name\"\r\n}\r\n"
	scriptFile = `C:\Program Files\Thing\Thing.psm1`
)

// logged is one event of a script block as it is logged.
type logged struct {
	block, pid, user, path string
	number, total          int
	text                   string
}

func (l logged) xml() string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace
	return `<Event ` + eventNS + `><System><Provider Name="Microsoft-Windows-PowerShell"/><EventID>4104</EventID>` +
		`<TimeCreated SystemTime="2026-03-04T05:06:07.1234567Z"/><EventRecordID>42</EventRecordID>` +
		`<Execution ProcessID="` + l.pid + `" ThreadID="8"/><Security UserID="` + l.user + `"/></System><EventData>` +
		`<Data Name="MessageNumber">` + fmt.Sprint(l.number) + `</Data><Data Name="MessageTotal">` + fmt.Sprint(l.total) +
		`</Data><Data Name="ScriptBlockText">` + esc(l.text) + `</Data><Data Name="ScriptBlockId">` + l.block +
		`</Data><Data Name="Path">` + l.path + `</Data></EventData></Event>`
}

// split logs text in events of size bytes, as PowerShell does with a size it draws anew each time.
func split(block, text string, size int) []logged {
	var out []logged
	for rest := text; rest != ""; {
		n := min(size, len(rest))
		out = append(out, logged{block: block, pid: "4", user: "S-1-5-18", path: scriptFile, number: len(out) + 1, text: rest[:n]})
		rest = rest[n:]
	}
	for i := range out {
		out[i].total = len(out)
	}
	return out
}

func read(t *testing.T, w *Watcher, events ...logged) {
	t.Helper()
	for _, l := range events {
		ev, part, ok := parseEvent(detection.ScriptBlockChannel, []byte(l.xml()))
		if !ok || part == nil {
			t.Fatalf("event %+v: part %v, ok %v", l, part, ok)
		}
		w.add(ev, part)
	}
}

// scriptOf reads the events alone and returns the one name all of them carry.
func scriptOf(t *testing.T, events []logged) string {
	t.Helper()
	w := newWatcher(nil, 0, newClock().now)
	read(t, w, events...)
	got := w.Take().Events
	if len(got) != len(events) {
		t.Fatalf("%d of %d events", len(got), len(events))
	}
	for i, ev := range got {
		if len(ev.Script) != detection.MaxScriptLen || ev.Script != got[0].Script || ev.User != "S-1-5-18" ||
			ev.Fields["MessageNumber"] != fmt.Sprint(i+1) {
			t.Fatalf("event %d: %+v", i, ev)
		}
	}
	return got[0].Script
}

func TestAScriptHasOneNameHoweverItIsSplit(t *testing.T) {
	want := scriptOf(t, split("a", script, len(script)))
	for size := 1; size < len(script); size++ { // also between CR and LF
		if got := scriptOf(t, split("a", script, size)); got != want {
			t.Fatalf("events of %d bytes: another name", size)
		}
	}
	long := strings.Repeat("x", 3*detection.MaxFieldLen)
	names := map[string]string{want: "script"}
	for what, text := range map[string]string{
		"one letter more":     script + "x",
		"other line breaks":   strings.ReplaceAll(script, "\r\n", "\n"),
		"long":                long,
		"differs after a cut": long[1:] + "y",
	} {
		got := scriptOf(t, split("a", text, 2*detection.MaxFieldLen))
		if other, seen := names[got]; seen {
			t.Errorf("%s has the name of %s", what, other)
		}
		names[got] = what
	}
}

func TestAnIncompleteScriptHasNoName(t *testing.T) {
	for what, change := range map[string]func(e []logged) []logged{
		"the first is missing": func(e []logged) []logged { return e[1:] },
		"one is missing":       func(e []logged) []logged { return append(e[:1], e[2:]...) },
		"the last is missing":  func(e []logged) []logged { return e[:len(e)-1] },
		"one comes twice":      func(e []logged) []logged { return append(e[:2:2], e[1:]...) },
		"another user":         func(e []logged) []logged { e[1].user = "S-1-5-19"; return e },
		"another file":         func(e []logged) []logged { e[1].path = `C:\other.ps1`; return e },
		"another process":      func(e []logged) []logged { e[1].pid = "5"; return e },
		"another count":        func(e []logged) []logged { e[1].total++; return e },
	} {
		c := newClock()
		w := newWatcher(nil, 0, c.now)
		events := change(split("a", script, 30))
		read(t, w, events...)
		c.t = c.t.Add(partWait)
		got := w.Take().Events
		if len(got) != len(events) || w.waiting != 0 || len(w.blocks) != 0 {
			t.Errorf("%s: %d of %d events, %d still wait", what, len(got), len(events), w.waiting)
		}
		for _, ev := range got {
			if ev.Script != "" || ev.User != "" {
				t.Errorf("%s: named %+v", what, ev)
			}
		}
	}
}

// A Take between the events of a block leaves them for the next one, which then has them named.
func TestTakeWaitsForTheRestOfAScript(t *testing.T) {
	c := newClock()
	w := newWatcher(nil, 0, c.now)
	events := split("a", script, 30)
	read(t, w, events[0])
	w.add(event(1), nil)
	if got := w.Take().Events; len(got) != 1 || got[0].ID != 4624 {
		t.Fatalf("events %+v", got)
	}
	c.t = c.t.Add(partWait - 1)
	read(t, w, events[1:]...)
	got := w.Take().Events
	if len(got) != len(events) || got[0].Script == "" {
		t.Fatalf("%d events, first %+v", len(got), got[0])
	}
}

func TestScriptsLoggedAtTheSameTime(t *testing.T) {
	w := newWatcher(nil, 0, newClock().now)
	a, b := split("a", script, 30), split("b", script+"x", 30)
	for i := range a {
		read(t, w, a[i], b[i])
	}
	names := map[string]int{}
	for _, ev := range w.Take().Events {
		names[ev.Script]++
	}
	if len(names) != 2 || names[scriptOf(t, a)] != len(a) || names[scriptOf(t, b)] != len(b) {
		t.Fatalf("names %v", names)
	}
}

func TestWaitingScriptsAreBounded(t *testing.T) {
	w := newWatcher(nil, detection.MaxEventsPerMinute, newClock().now)
	for i := range maxOpenBlocks + 3 {
		read(t, w, split(fmt.Sprint(i), script, 30)[0])
	}
	if len(w.blocks) != maxOpenBlocks || w.waiting != maxOpenBlocks || len(w.events) != 3 {
		t.Fatalf("%d blocks, %d waiting, %d events", len(w.blocks), w.waiting, len(w.events))
	}
	if got := w.admit(maxBuffered); got != maxBuffered-maxOpenBlocks-3 {
		t.Fatalf("admitted %d", got)
	}
	w = newWatcher(nil, 0, newClock().now)
	many := split("a", strings.Repeat("x", maxBuffered+1), 1)
	read(t, w, many...)
	if w.waiting != maxBuffered || w.dropped != 1 {
		t.Fatalf("%d waiting, %d dropped", w.waiting, w.dropped)
	}
}

func TestOnlyAScriptBlockIsAPart(t *testing.T) {
	good := split("a", script, len(script))[0]
	for what, c := range map[string]struct {
		channel, raw string
	}{
		"another channel": {"Windows PowerShell", good.xml()},
		"another event":   {detection.ScriptBlockChannel, strings.Replace(good.xml(), "4104", "4105", 1)},
		"no number":       {detection.ScriptBlockChannel, strings.Replace(good.xml(), "MessageNumber", "Other", 1)},
		"beyond its count": {detection.ScriptBlockChannel, strings.Replace(good.xml(),
			`"MessageNumber">1`, `"MessageNumber">2`, 1)},
		"no block": {detection.ScriptBlockChannel, strings.Replace(good.xml(), "ScriptBlockId", "Other", 1)},
		"no text":  {detection.ScriptBlockChannel, strings.Replace(good.xml(), "ScriptBlockText", "Other", 1)},
		"no user":  {detection.ScriptBlockChannel, strings.Replace(good.xml(), "S-1-5-18", "", 1)},
	} {
		if _, part, ok := parseEvent(c.channel, []byte(c.raw)); !ok || part != nil {
			t.Errorf("%s: part %+v, ok %v", what, part, ok)
		}
	}
}
