package winevents

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/sigma"
	"github.com/psewar/vordr/internal/wire"
)

// maxLine is the longest command line Windows takes, in characters of UTF-16.
const maxLine = 32767

// lineOf puts evil at pos into filler, repeated to a line of maxLine characters.
func lineOf(filler string, pos int) string {
	units := utf16.Encode([]rune(strings.Repeat(filler, maxLine/len(utf16.Encode([]rune(filler)))+1)))
	pos = min(pos, maxLine-len(evil))
	return string(utf16.Decode(units[:pos])) + evil + string(utf16.Decode(units[pos:maxLine-len(evil)]))
}

// source is an event with a long value as Windows logs it, and a rule on it.
type source struct {
	channel, id, field, body string // body holds %s for the value
	rules                    *sigma.Set
}

func (s source) event(t *testing.T, value string) detection.Event {
	t.Helper()
	var esc strings.Builder
	if err := xml.EscapeText(&esc, []byte(value)); err != nil {
		t.Fatal(err)
	}
	ev, part, ok := parseEvent(s.channel, []byte(eventXML(s.id, "<EventData>"+fmt.Sprintf(s.body, esc.String())+"</EventData>")))
	if !ok || part != nil {
		t.Fatalf("%s %s: ok %v, part %v", s.channel, s.id, ok, part)
	}
	return ev
}

func sources(t *testing.T) map[string]source {
	const sysmon = "Microsoft-Windows-Sysmon/Operational"
	on := func(field string) string {
		return "  sel:\n    " + field + "|contains: \"" + strings.ToLower(evil) + "\"\n  condition: sel\n"
	}
	return map[string]source{
		"4688": {"Security", "4688", "CommandLine", `<Data Name="NewProcessName">C:\t.exe</Data><Data Name="CommandLine">%s</Data>`,
			ruleOn(t, "category: process_creation", on("CommandLine"))},
		"Sysmon 1": {sysmon, "1", "CommandLine", `<Data Name="Image">C:\t.exe</Data><Data Name="CommandLine">%s</Data>`,
			ruleOn(t, "category: process_creation", on("CommandLine"))},
		"Sysmon 1, parent": {sysmon, "1", "ParentCommandLine", `<Data Name="CommandLine">t</Data><Data Name="ParentCommandLine">%s</Data>`,
			ruleOn(t, "category: process_creation", on("ParentCommandLine"))},
		"new service": {"System", "7045", "ImagePath", `<Data Name="ServiceName">t</Data><Data Name="ImagePath">%s</Data>`,
			ruleOn(t, "service: system", on("ImagePath"))},
		"classic PowerShell": {"Windows PowerShell", "400", "Data3", `<Data>Available</Data><Data>None</Data><Data>%s</Data>`,
			ruleOn(t, "service: powershell-classic", "  keywords:\n    - \""+strings.ToLower(evil)+"\"\n  condition: keywords\n")},
	}
}

// The point of ADR-0262: a rule finds its pattern wherever it stands in a command line of any length Windows takes. A hub
// that does not take such a value gets its start, as before, and not a message it refuses.
func TestAPatternIsFoundAnywhereInACommandLine(t *testing.T) {
	rnd := rand.New(rand.NewPCG(5, 6))
	positions := []int{0, detection.MaxFieldLen - len(evil)/2, detection.MaxFieldLen, 8191, 16384, maxLine}
	for range 20 {
		positions = append(positions, rnd.IntN(maxLine))
	}
	for name, s := range sources(t) {
		for _, filler := range []string{"x", "/p:Name=\"\u00e4 b\" ", "\u20ac"} { // up to three bytes each
			for _, pos := range positions {
				line := lineOf(filler, pos)
				if n := len(utf16.Encode([]rune(line))); n != maxLine || !strings.Contains(line, evil) {
					t.Fatalf("a line of %d characters", n)
				}
				w := newWatcher(nil, 0, newClock().now)
				w.add(s.event(t, line), nil)
				w.add(s.event(t, line), nil)
				w.events[1].Record++
				got := throughJSON(t, w.Take(newHub))
				if len(got) != 2 || got[0].Fields[s.field] != line || matches(s.rules, got[:1]) != 1 {
					t.Fatalf("%s, filler %q, pattern at %d: %d events, %d matches", name, filler, pos, len(got), matches(s.rules, got))
				}
				w.add(s.event(t, line), nil)
				got = throughJSON(t, w.Take(oldHub))
				if v := got[0].Fields[s.field]; len(got) != 1 || len(v) > detection.MaxFieldLen ||
					len(v) <= detection.MaxFieldLen-utf8.UTFMax || !strings.HasPrefix(line, v) {
					t.Fatalf("%s: an older hub gets %d bytes", name, len(v))
				}
			}
		}
		if n := matches(s.rules, []detection.Event{s.event(t, strings.Repeat("x", maxLine))}); n != 0 {
			t.Fatalf("%s: a harmless line matches", name)
		}
	}
}

// throughJSON returns the events of b as the hub reads them.
func throughJSON(t *testing.T, b detection.Batch) []detection.Event {
	t.Helper()
	raw, err := json.Marshal(wire.Events{T: wire.TEvents, Batch: b})
	if err != nil || len(raw) > wire.MaxEvents || len(b.Events) > detection.MaxEventsPerMessage {
		t.Fatalf("message of %d bytes, %d events: %v", len(raw), len(b.Events), err)
	}
	var msg wire.Events
	if err := json.Unmarshal(raw, &msg); err != nil {
		t.Fatal(err)
	}
	return msg.Events
}

// process is a process start with a command line of n characters that take six bytes each in JSON.
func process(record uint64, n int) detection.Event {
	return detection.Event{Channel: "Security", ID: 4688, Record: record, Fields: map[string]string{
		"NewProcessName": `C:\t.exe`, "CommandLine": strings.Repeat("<", n)}}
}

// What does not fit into a message waits for the next one, in its order; nothing is dropped or cut.
func TestLongCommandLinesFitIntoMessages(t *testing.T) {
	const events = 60
	w := newWatcher(nil, 0, newClock().now)
	for i := range events {
		w.add(process(uint64(i), maxLine), nil)
	}
	next, messages := 0, 0
	for ; len(w.events) > 0; messages++ {
		b := w.Take(newHub)
		if b.Dropped != 0 || len(b.Events) == 0 {
			t.Fatalf("%d events, %d dropped", len(b.Events), b.Dropped)
		}
		for _, ev := range throughJSON(t, b) {
			if ev.Record != uint64(next) || len(ev.Fields["CommandLine"]) != maxLine {
				t.Fatalf("event %d with %d bytes, want %d whole", ev.Record, len(ev.Fields["CommandLine"]), next)
			}
			next++
		}
	}
	if next != events || messages < 2 {
		t.Fatalf("%d events in %d messages", next, messages)
	}
}

// An event with more long values than a message holds goes with all of them cut, instead of getting lost. One that waits
// keeps its values: the hub that takes it later may take them whole.
func TestAnEventBeyondAMessageIsCut(t *testing.T) {
	many := func(record uint64, size int) detection.Event {
		ev := process(record, 1)
		for i := range 50 {
			ev.Fields[fmt.Sprint("F", i)] = strings.Repeat("<", size)
		}
		return ev
	}
	w := newWatcher(nil, 0, newClock().now)
	w.add(many(1, detection.MaxLongFieldLen), nil)
	w.add(many(2, detection.MaxFieldLen+1), nil)
	got := throughJSON(t, w.Take(newHub))
	if len(got) != 1 || got[0].Record != 1 || len(got[0].Fields) != 52 || len(got[0].Fields["F7"]) != detection.MaxFieldLen {
		t.Fatalf("%d events, a value of %d bytes", len(got), len(got[0].Fields["F7"]))
	}
	w.add(many(3, detection.MaxFieldLen+1), nil)
	if got := throughJSON(t, w.Take(oldHub)); len(got) != 1 || got[0].Record != 2 || len(got[0].Fields["F7"]) != detection.MaxFieldLen {
		t.Fatalf("an older hub gets %d events, a value of %d bytes", len(got), len(got[0].Fields["F7"]))
	}
	if got := throughJSON(t, w.Take(newHub)); len(got) != 1 || got[0].Record != 3 || len(got[0].Fields["F7"]) != detection.MaxFieldLen+1 {
		t.Fatalf("the event that waited: %d events, a value of %d bytes", len(got), len(got[0].Fields["F7"]))
	}
}

// With too much waiting in long values the next ones come cut and are counted; ordinary events and scripts are not
// touched, and long values come whole again once there is room.
func TestBufferedLongValuesAreBounded(t *testing.T) {
	w := newWatcher(nil, detection.MaxEventsPerMinute, newClock().now)
	fits := (maxBufferedLong + maxLine - 1) / maxLine
	for i := range fits + 2 {
		w.add(process(uint64(i), maxLine), nil)
	}
	if n := w.bufferedLong(); n < maxBufferedLong || n >= maxBufferedLong+maxLine || len(w.events) != fits+2 || w.dropped != 2 {
		t.Fatalf("%d bytes wait in %d events, %d dropped", n, len(w.events), w.dropped)
	}
	if n := len(w.events[fits].Fields["CommandLine"]); n != detection.MaxFieldLen {
		t.Fatalf("a value beyond the bound has %d bytes", n)
	}
	w.add(process(1000, detection.MaxFieldLen), nil)
	read(t, w, split("a", strings.Repeat("x", 3*detection.MaxFieldLen), 20000)...)
	if n := len(w.events); n != fits+4 || w.dropped != 2 || len(w.events[n-1].Fields[detection.ScriptText]) != 3*detection.MaxFieldLen {
		t.Fatalf("%d events, %d dropped", n, w.dropped)
	}
	for len(w.events) > 0 {
		w.Take(newHub)
	}
	w.add(process(1001, maxLine), nil)
	if n := len(w.events[0].Fields["CommandLine"]); n != maxLine || w.dropped != 0 {
		t.Fatalf("with room again: %d bytes, %d dropped", n, w.dropped)
	}
}
