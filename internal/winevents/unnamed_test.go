package winevents

import (
	"testing"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/sigma"
)

// The agent numbers the values without a name, and the hub reads Data as all of them: from the XML of an event to the
// rule, so that neither side changes the names alone.
func TestARuleOnDataSeesTheValuesWithoutAName(t *testing.T) {
	r, reason := sigma.Parse([]byte("title: t\nstatus: test\nlevel: high\n"+
		"logsource: {product: windows, category: ps_classic_start}\ndetection:\n"+
		"  sel:\n    Data|contains|all: ['Available', 'HostName=ConsoleHost']\n"+
		"  filter:\n    Data|contains: 'HostApplication=powershell'\n  condition: sel and not filter\n"), sigma.Low)
	if reason != "" {
		t.Fatal(reason)
	}
	rules := sigma.New([]*sigma.Rule{r})
	for app, want := range map[string]int{`C:\x\other.exe`: 1, "powershell.exe": 0} {
		ev, _, ok := parseEvent("Windows PowerShell", []byte(eventXML("400", "<EventData><Data>Available</Data><Data>None</Data>"+
			"<Data>\tNewEngineState=Available\n\tHostName=ConsoleHost\n\tHostApplication="+app+"\n</Data></EventData>")))
		if !ok {
			t.Fatal("refused")
		}
		if got := matches(rules, []detection.Event{ev}); got != want {
			t.Errorf("%s: %d matches", app, got)
		}
	}
}
