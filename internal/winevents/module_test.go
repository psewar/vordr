package winevents

import (
	"slices"
	"testing"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/sigma"
)

// From the XML of a call that module logging wrote (4103) to the rule, and the agent reads that event.
func TestAModuleRuleSeesACallOfModuleLogging(t *testing.T) {
	r, reason := sigma.Parse([]byte("title: t\nstatus: test\nlevel: high\n"+
		"logsource: {product: windows, category: ps_module}\ndetection:\n"+
		"  sel:\n    Payload|contains: 'Get-Thing'\n"+
		"  filter:\n    ContextInfo|contains: '= powershell'\n  condition: sel and not filter\n"), sigma.Low)
	if reason != "" {
		t.Fatal(reason)
	}
	rules := sigma.New([]*sigma.Rule{r})
	for app, want := range map[string]int{`C:\x\other.exe`: 1, "powershell.exe": 0} {
		ev, part, ok := parseEvent(detection.ScriptBlockChannel, []byte(eventXML("4103", `<EventData><Data Name="ContextInfo">`+
			"        Severity = Informational\n        Host Name = ConsoleHost\n        Host Application = "+app+"\n</Data>"+
			`<Data Name="UserData"></Data><Data Name="Payload">CommandInvocation(Get-Thing): "Get-Thing"`+"\n</Data></EventData>")))
		if !ok || part != nil {
			t.Fatalf("read %v, part of a script %v", ok, part)
		}
		if got := matches(rules, []detection.Event{ev}); got != want {
			t.Errorf("%s: %d matches", app, got)
		}
		if !slices.ContainsFunc(detection.Catalog, func(q detection.Query) bool {
			return q.Channel == ev.Channel && slices.Contains(q.IDs, ev.ID)
		}) {
			t.Error("the agent does not read the event")
		}
	}
}
