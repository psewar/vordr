package winevents

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/sigma"
	"github.com/psewar/vordr/internal/wire"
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
	return splitBy(block, text, func() int { return size })
}

func splitBy(block, text string, size func() int) []logged {
	var out []logged
	for rest := text; rest != ""; {
		n := min(size(), len(rest))
		for n < len(rest) && !utf8.RuneStart(rest[n]) {
			n++
		}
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
			t.Fatalf("event %.300v: part %.100v, ok %v", l, part, ok)
		}
		w.add(ev, part)
	}
}

// whole reads the events alone and returns the one event they come to.
func whole(t *testing.T, events ...logged) detection.Event {
	t.Helper()
	w := newWatcher(nil, 0, newClock().now)
	read(t, w, events...)
	got := w.Take(newHub).Events
	if len(got) != 1 || w.waiting != 0 || len(w.blocks) != 0 {
		t.Fatalf("%d events, %d still wait", len(got), w.waiting)
	}
	return got[0]
}

// scriptOf returns the name of the script whose events these are.
func scriptOf(t *testing.T, events []logged) string {
	t.Helper()
	ev := whole(t, events...)
	if len(ev.Script) != detection.MaxScriptLen || ev.User != "S-1-5-18" || ev.Fields["MessageNumber"] != "1" ||
		ev.Fields["Path"] != scriptFile {
		t.Fatalf("event %+v", ev)
	}
	return ev.Script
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
	const parts = "aabbccdd" // four events of two letters
	for what, c := range map[string]struct {
		change func(e []logged) []logged
		want   string // the texts that go on: what was read in order stays together
	}{
		"the first is missing": {func(e []logged) []logged { return e[1:] }, "bbccdd"},
		"one is missing":       {func(e []logged) []logged { return append(e[:1], e[2:]...) }, "aa ccdd"},
		"the last is missing":  {func(e []logged) []logged { return e[:len(e)-1] }, "aabbcc"},
		"only one is there":    {func(e []logged) []logged { return e[1:2] }, "bb"},
		"one comes twice":      {func(e []logged) []logged { return append(e[:2:2], e[1:]...) }, "aabb bbccdd"},
		"another user":         {func(e []logged) []logged { e[1].user = "S-1-5-19"; return e }, "aa bb ccdd"},
		"another file":         {func(e []logged) []logged { e[1].path = `C:\other.ps1`; return e }, "aa bb ccdd"},
		"another process":      {func(e []logged) []logged { e[1].pid = "5"; return e }, "aa ccdd bb"},
		"another count":        {func(e []logged) []logged { e[1].total++; return e }, "aa bb ccdd"},
	} {
		clock := newClock()
		w := newWatcher(nil, 0, clock.now)
		read(t, w, c.change(split("a", parts, 2))...)
		clock.t = clock.t.Add(partWait)
		var texts []string
		for _, ev := range w.Take(newHub).Events {
			texts = append(texts, ev.Fields[detection.ScriptText])
			if ev.Script != "" || ev.User != "" {
				t.Errorf("%s: named %+v", what, ev)
			}
		}
		slices.Sort(texts)
		want := strings.Fields(c.want)
		slices.Sort(want)
		if !slices.Equal(texts, want) || w.waiting != 0 || len(w.blocks) != 0 {
			t.Errorf("%s: %q, want %q; %d still wait", what, texts, want, w.waiting)
		}
	}
}

// A Take between the events of a block leaves them for the next one, which then has the script.
func TestTakeWaitsForTheRestOfAScript(t *testing.T) {
	c := newClock()
	w := newWatcher(nil, 0, c.now)
	events := split("a", script, 30)
	read(t, w, events[0])
	w.add(event(1), nil)
	if got := w.Take(newHub).Events; len(got) != 1 || got[0].ID != 4624 {
		t.Fatalf("events %+v", got)
	}
	c.t = c.t.Add(partWait - 1)
	read(t, w, events[1:]...)
	got := w.Take(newHub).Events
	if len(got) != 1 || got[0].Script == "" {
		t.Fatalf("events %+v", got)
	}
}

func TestScriptsLoggedAtTheSameTime(t *testing.T) {
	w := newWatcher(nil, 0, newClock().now)
	a, b := split("a", script, 30), split("b", script+"x", 30)
	for i := range a {
		read(t, w, a[i], b[i])
	}
	names := map[string]int{}
	for _, ev := range w.Take(newHub).Events {
		names[ev.Script]++
	}
	if len(names) != 2 || names[scriptOf(t, a)] != 1 || names[scriptOf(t, b)] != 1 {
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

func rule(t *testing.T, detect string) *sigma.Set {
	t.Helper()
	return ruleOn(t, "category: ps_script", detect)
}

func ruleOn(t *testing.T, logsource, detect string) *sigma.Set {
	t.Helper()
	r, reason := sigma.Parse([]byte("title: t\nstatus: test\nlevel: high\nlogsource: {product: windows, "+logsource+"}\n"+
		"detection:\n"+detect), sigma.Low)
	if reason != "" {
		t.Fatal(reason)
	}
	return sigma.New([]*sigma.Rule{r})
}

func matches(rules *sigma.Set, events []detection.Event) int {
	n := 0
	for _, ev := range events {
		n += len(rules.Match(ev))
	}
	return n
}

const evil = "Invoke-Evil -From <there> & 'now'"

// at puts pattern into a long harmless script.
func at(pos, length int, pattern string) string {
	const line = "# a harmless line, \u00e4\u00f6\u00fc\r\n"
	filler := strings.Repeat(line, length/len(line)+1)
	for !utf8.RuneStart(filler[pos]) {
		pos++
	}
	return filler[:pos] + pattern + filler[pos:]
}

// The point of ADR-0261: a rule finds its pattern wherever it stands in a long script and however PowerShell splits it,
// at a hub that takes the whole text and at one that does not.
func TestAPatternIsFoundWhereverItStands(t *testing.T) {
	rules := rule(t, "  sel:\n    ScriptBlockText|contains: \"invoke-evil -from <there> & 'now'\"\n  condition: sel\n")
	const length = 45000
	rnd := rand.New(rand.NewPCG(1, 2))
	positions := []int{0, detection.MaxFieldLen - len(evil)/2, detection.MaxFieldLen, 9990, 10000, length}
	for range 60 {
		positions = append(positions, rnd.IntN(length))
	}
	for _, pos := range positions {
		text := at(pos, length, evil)
		var all string
		for run := range 3 {
			events := splitBy("a", text, func() int { return 10000 + rnd.IntN(10001) })
			if run == 0 { // a break inside the pattern
				i := strings.Index(text, evil) + 1 + rnd.IntN(len(evil)-1)
				events = split("a", text[:i], i)
				events = append(events, split("a", text[i:], len(text))...)
				events[0].total, events[1].total, events[1].number = 2, 2, 2
			}
			ev := whole(t, events...)
			if run > 0 && ev.Fields[detection.ScriptText] != all {
				t.Fatalf("pattern at %d: another text with another split", pos)
			}
			all = ev.Fields[detection.ScriptText]
			if n := matches(rules, []detection.Event{ev}); n != 1 {
				t.Fatalf("pattern at %d in %d events: %d matches", pos, len(events), n)
			}
			w := newWatcher(nil, 0, newClock().now)
			read(t, w, events...)
			older := w.Take(oldHub).Events
			for _, ev := range older {
				if len(ev.Fields[detection.ScriptText]) > detection.MaxFieldLen || ev.Script == "" {
					t.Fatalf("an older hub refuses %d bytes, or misses the name %q", len(ev.Fields[detection.ScriptText]), ev.Script)
				}
			}
			if n := matches(rules, older); n < 1 {
				t.Fatalf("pattern at %d in %d events, older hub: no match in %d pieces", pos, len(events), len(older))
			}
		}
	}
	if n := matches(rules, []detection.Event{whole(t, split("a", at(0, length, ""), 10000)...)}); n != 0 {
		t.Fatalf("harmless: %d matches", n)
	}
}

// A rule with several conditions looks at the whole script, not at one event of it.
func TestARuleSeesTheWholeScript(t *testing.T) {
	rules := rule(t, "  sel:\n    ScriptBlockText|contains|all: [Get-First, Get-Second]\n"+
		"  filter:\n    ScriptBlockText|contains: Known-Tool\n  condition: sel and not filter\n")
	gap := strings.Repeat("# x\n", 10000)
	for text, want := range map[string]int{
		"Get-First\n" + gap + "Get-Second\n":                      1,
		"Get-First\n" + gap:                                       0,
		"Get-First\n" + gap + "Get-Second\n" + gap + "Known-Tool": 0,
	} {
		for _, size := range []int{10000, 13333, 20000, len(text)} {
			if n := matches(rules, []detection.Event{whole(t, split("a", text, size)...)}); n != want {
				t.Errorf("%d bytes in events of %d: %d matches, want %d", len(text), size, n, want)
			}
		}
	}
}

func TestPiecesOverlap(t *testing.T) {
	const limit = 32
	ev := detection.Event{Channel: detection.ScriptBlockChannel, ID: detection.ScriptBlockID, Record: 9, Script: "s",
		Fields: map[string]string{"Path": scriptFile}}
	rnd := rand.New(rand.NewPCG(3, 4))
	for length := range 200 {
		var b strings.Builder
		for b.Len() < length {
			b.WriteString([]string{"a", "b", "\u00e4", "\u20ac", "\U0001f600"}[rnd.IntN(5)])
		}
		text := b.String()
		var texts []string
		for rest := new(withText(ev, text)); rest != nil; {
			var piece detection.Event
			piece, rest = nextPiece(*rest, limit)
			got := piece.Fields[detection.ScriptText]
			if len(got) > limit || !utf8.ValidString(got) || piece.Record != 9 || piece.Script != "s" || piece.Fields["Path"] != scriptFile {
				t.Fatalf("piece %+v", piece)
			}
			texts = append(texts, got)
		}
		if len(text) <= limit && len(texts) != 1 {
			t.Fatalf("%d bytes in %d pieces", len(text), len(texts))
		}
		const pattern = limit/4 - utf8.UTFMax + 1
		for i := 0; i+pattern <= len(text); i++ {
			if !slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(s, text[i:i+pattern]) }) {
				t.Fatalf("%q at %d is in none of %q", text[i:i+pattern], i, texts)
			}
		}
	}
	other := detection.Event{Channel: "Windows PowerShell", ID: 800, Fields: map[string]string{detection.ScriptText: strings.Repeat("x", 99)}}
	if _, rest := nextPiece(other, limit); rest != nil {
		t.Fatal("cut an event that is no script block")
	}
}

// Whatever a Take hands out fits into one message and what does not waits for the next one: nothing is dropped.
func TestLongScriptsFitIntoMessages(t *testing.T) {
	for _, limits := range []detection.Limits{newHub, oldHub} {
		w := newWatcher(nil, detection.MaxEventsPerMinute, newClock().now)
		texts := []string{
			strings.Repeat("<", detection.MaxScriptTextLen), // six bytes each in JSON
			strings.Repeat("a", 3*detection.MaxScriptTextLen) + evil,
			strings.Repeat("b", 2*detection.MaxScriptTextLen) + evil,
			evil,
		}
		for i, text := range texts {
			read(t, w, split(fmt.Sprint(i), text, 20000)...)
		}
		w.add(event(1), nil)
		found := map[string]bool{}
		others, messages := 0, 0
		for len(w.events) > 0 {
			messages++
			b := w.Take(limits)
			raw, err := json.Marshal(wire.Events{T: wire.TEvents, Batch: b})
			if err != nil || len(raw) > wire.MaxEvents || len(b.Events) == 0 || len(b.Events) > detection.MaxEventsPerMessage || b.Dropped != 0 {
				t.Fatalf("message of %d bytes, %d events, %d dropped: %v", len(raw), len(b.Events), b.Dropped, err)
			}
			for _, ev := range b.Events {
				if !ev.IsScriptBlock() {
					others++
				} else if strings.Contains(ev.Fields[detection.ScriptText], evil) {
					found[ev.Script] = true
				}
			}
		}
		if len(found) != 3 || others != 1 || messages < 2 {
			t.Errorf("hub that takes %+v: found %d scripts and %d other events in %d messages", limits, len(found), others, messages)
		}
	}
}

func TestBufferedTextIsBounded(t *testing.T) {
	const size = 30000
	w := newWatcher(nil, 0, newClock().now)
	read(t, w, split("a", strings.Repeat("x", maxBufferedText+3*size), size)...)
	if n := w.bufferedText(); n < maxBufferedText || n >= maxBufferedText+size || w.dropped != 3 {
		t.Fatalf("%d bytes wait, %d dropped", n, w.dropped)
	}
	w.add(event(1), nil)
	if len(w.events) != 1 || w.dropped != 3 {
		t.Fatal("scripts keep the events of another channel out")
	}
	w.release(0)
	read(t, w, split("b", script, len(script))...)
	if w.dropped != 4 {
		t.Fatal("takes another script although the text still waits")
	}
	for len(w.events) > 0 {
		w.Take(newHub)
	}
	read(t, w, split("b", script, len(script))...)
	if len(w.events) != 1 || w.dropped != 0 {
		t.Fatal("takes no script although no text waits")
	}
}

// A script block without the numbers that say where it belongs goes alone, with its whole text.
func TestAnEventThatIsNoPartIsNotCut(t *testing.T) {
	l := split("", strings.Repeat("x", 2*detection.MaxLongFieldLen)+evil, 1<<20)[0]
	ev, part, ok := parseEvent(detection.ScriptBlockChannel, []byte(l.xml()))
	if !ok || part != nil || !strings.HasSuffix(ev.Fields[detection.ScriptText], evil) {
		t.Fatalf("part %v, ok %v, %d bytes", part, ok, len(ev.Fields[detection.ScriptText]))
	}
	ev, _, _ = parseEvent("Windows PowerShell", []byte(l.xml()))
	if n := len(ev.Fields[detection.ScriptText]); n != detection.MaxLongFieldLen {
		t.Fatalf("another channel: %d bytes", n)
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
