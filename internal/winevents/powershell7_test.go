package winevents

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/detection"
)

// core is the XML of an event as PowerShell 7 writes it.
func core(xml string) []byte {
	return []byte(strings.Replace(xml, `"Microsoft-Windows-PowerShell"`, `"PowerShellCore"`, 1))
}

// From the XML of a long script in the log of PowerShell 7 to the rule: it arrives as one event with the whole text, and
// has the name it has in the log of Windows PowerShell.
func TestAScriptRuleSeesALongScriptOfPowerShell7(t *testing.T) {
	rules := rule(t, "  sel:\n    ScriptBlockText|contains|all: [Get-First, \"invoke-evil -from <there> & 'now'\"]\n  condition: sel\n")
	const length = 45000
	rnd := rand.New(rand.NewPCG(5, 6))
	for _, pos := range []int{100, 9990, 20000, length} {
		text := "Get-First\r\n" + at(pos, length, evil)
		events := splitBy("a", text, func() int { return 10000 + rnd.IntN(10001) })
		w := newWatcher(nil, 0, newClock().now)
		for _, l := range events {
			ev, part, ok := parseEvent(detection.PowerShell7Channel, core(l.xml()))
			if !ok || part == nil || ev.Provider != "PowerShellCore" {
				t.Fatalf("read %v, part of a script %v, provider %q", ok, part != nil, ev.Provider)
			}
			w.add(ev, part)
		}
		got := w.Take(newHub).Events
		if len(events) < 3 || len(got) != 1 {
			t.Fatalf("%d events of a script in %d", len(got), len(events))
		}
		want := strings.ReplaceAll(text, "\r\n", "\n") // as XML has line breaks
		if ev := got[0]; ev.Channel != detection.PowerShell7Channel || ev.Fields[detection.ScriptText] != want ||
			ev.User != "S-1-5-18" || ev.Script != scriptOf(t, events) {
			t.Errorf("pattern at %d: %d bytes of %d from %s, name %q", pos, len(ev.Fields[detection.ScriptText]), len(want), ev.Channel, ev.Script)
		}
		if n := matches(rules, got); n != 1 {
			t.Errorf("pattern at %d: %d matches", pos, n)
		}
	}
}

func TestAModuleRuleSeesACallInPowerShell7(t *testing.T) {
	rules := ruleOn(t, "category: ps_module", "  sel:\n    Payload|contains: 'Get-Thing'\n"+
		"    ContextInfo|contains: '7\\pwsh.dll'\n  condition: sel\n")
	for payload, want := range map[string]int{"Get-Thing": 1, "Get-Other": 0} {
		ev, part, ok := parseEvent(detection.PowerShell7Channel, core(eventXML("4103", `<EventData><Data Name="ContextInfo">`+
			"        Host Name = ConsoleHost\n        Host Application = C:\\Program Files\\PowerShell\\7\\pwsh.dll -NoProfile\n</Data>"+
			`<Data Name="UserData"></Data><Data Name="Payload">CommandInvocation(`+payload+`): "`+payload+"\"\n</Data></EventData>")))
		if !ok || part != nil {
			t.Fatalf("read %v, part of a script %v", ok, part)
		}
		if got := matches(rules, []detection.Event{ev}); got != want {
			t.Errorf("%s: %d matches", payload, got)
		}
	}
}

// The agent reads the same events from the logs of both.
func TestTheCatalogHasTheEventsOfBothPowerShells(t *testing.T) {
	ids := map[string][]int{}
	for _, q := range detection.Catalog {
		ids[q.Channel] = q.IDs
	}
	if got := ids[detection.PowerShell7Channel]; !slices.Equal(got, []int{4103, 4104}) || !slices.Equal(got, ids[detection.ScriptBlockChannel]) {
		t.Errorf("PowerShell 7: %v, Windows PowerShell: %v", got, ids[detection.ScriptBlockChannel])
	}
}
