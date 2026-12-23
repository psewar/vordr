package sigma

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/detection"
)

// unnamedEvent is an event whose values have no names, as the agent forwards it.
func unnamedEvent(id int, values ...string) detection.Event {
	f := map[string]string{}
	for i, v := range values {
		f[fmt.Sprint("Data", i+1)] = v
	}
	return detection.Event{Channel: chPSClassic, ID: id, Provider: "PowerShell", Fields: f}
}

// The three values PowerShell gives these events: two short ones and the details.
func engineStart(app string) detection.Event {
	return unnamedEvent(400, "Available", "None", "\tNewEngineState=Available\r\n\tPreviousEngineState=None\r\n\r\n"+
		"\tSequenceNumber=13\r\n\r\n\tHostName=ConsoleHost\r\n\tHostVersion=5.1.1.1\r\n"+
		"\tHostId=00000000-0000-4000-8000-000000000001\r\n\tHostApplication="+app+"\r\n\tEngineVersion=5.1.1.1\r\n")
}

func providerStart(app string) detection.Event {
	return unnamedEvent(600, "WSMan", "Started", "\tProviderName=WSMan\r\n\tNewProviderState=Started\r\n\r\n"+
		"\tSequenceNumber=5\r\n\r\n\tHostName=ConsoleHost\r\n\tHostApplication="+app+"\r\n")
}

func pipeline(line, app string) detection.Event {
	return unnamedEvent(800, line, "\tDetailSequence=1\r\n\tDetailTotal=1\r\n\r\n\tUserId=EXAMPLE\\someone\r\n"+
		"\tHostName=ConsoleHost\r\n\tHostApplication="+app+"\r\n", "CommandInvocation(Out-Null): \"Out-Null\"\r\n")
}

// Rules of the public rule set for the classic PowerShell log look for their texts in Data.
func TestDataIsEveryValueWithoutAName(t *testing.T) {
	const (
		start    = "category: ps_classic_start"
		provider = "category: ps_classic_provider_start"
		module   = "category: ps_module"
		classic  = "service: powershell-classic"
	)
	renamed := `
sel:
  Data|contains: 'HostName=ConsoleHost'
filter_ps:
  Data|contains:
    - 'HostApplication=powershell'
    - 'HostApplication=C:\Windows\System32\WindowsPowerShell\v1.0\powershell'
filter_none:
  Data|re: 'HostId=[a-zA-Z0-9-]{36}\s+EngineVersion='
condition: sel and not 1 of filter_*`
	wsman := `
sel:
  Data|contains: 'ProviderName=WSMan'
filter:
  Data|contains: 'HostApplication=powershell'
condition: sel and not filter`
	all := func(texts ...string) string {
		return "sel:\n  Data|contains|all:\n    - '" + strings.Join(texts, "'\n    - '") + "'\ncondition: sel"
	}
	one := func(field, value string) string { return "sel:\n  " + field + ": " + value + "\ncondition: sel" }
	not := func(field, value string) string { return "sel:\n  " + field + ": " + value + "\ncondition: not sel" }
	cases := []struct {
		name, logsource, det string
		ev                   detection.Event
		want                 bool
	}{
		{"contains, last value", start, one("Data|contains", "'HostName=ConsoleHost'"), engineStart("x.exe"), true},
		{"contains, first value", start, one("Data|contains", "'vailabl'"), engineStart("x.exe"), true},
		{"contains, no value", start, one("Data|contains", "'HostName=Other'"), engineStart("x.exe"), false},
		{"exact is one whole value", start, one("Data", "none"), engineStart("x.exe"), true},
		{"exact is not a part", start, one("Data", "'HostName=ConsoleHost'"), engineStart("x.exe"), false},
		{"startswith", module, one("Data|startswith", "'CommandInvocation(Out-Null)'"), pipeline("a", "x.exe"), true},
		{"cased", start, one("Data|contains|cased", "'hostname=consolehost'"), engineStart("x.exe"), false},
		{"a text does not run over two values", start, one("Data|contains", "'AvailableNone'"), engineStart("x.exe"), false},
		{"list, one of them", start, "sel:\n  Data|contains:\n    - 'nowhere'\n    - 'EngineVersion=5.'\ncondition: sel", engineStart("x.exe"), true},
		{"list, none of them", start, "sel:\n  Data|contains:\n    - 'nowhere'\n    - 'EngineVersion=2.'\ncondition: sel", engineStart("x.exe"), false},

		{"all in one value", start, all("HostName=ConsoleHost", "x.exe"), engineStart("x.exe"), true},
		{"all in several values", module, all("Get-Thing", "HostName=ConsoleHost", "Out-Null"), pipeline("Get-Thing | Out-Null", "x.exe"), true},
		{"all, one missing", module, all("Get-Thing", "nowhere"), pipeline("Get-Thing | Out-Null", "x.exe"), false},
		{"all and a list", start, "sel:\n  Data|contains|all:\n    - 'Get-WmiObject'\n    - 'Win32_ShadowCopy'\n  Data|contains:\n    - 'Delete()'\n    - 'Remove-WmiObject'\ncondition: sel",
			engineStart("powershell.exe Get-WmiObject Win32_ShadowCopy | Remove-WmiObject"), true},
		{"all and a list, no entry of the list", start, "sel:\n  Data|contains|all:\n    - 'Get-WmiObject'\n    - 'Win32_ShadowCopy'\n  Data|contains:\n    - 'Delete()'\n    - 'Remove-WmiObject'\ncondition: sel",
			engineStart("powershell.exe Get-WmiObject Win32_ShadowCopy"), false},

		{"not, 400, nothing to exclude", start, renamed, engineStart(`C:\x\other.exe`), true},
		{"not, 400, excluded by the list", start, renamed, engineStart("PowerShell.exe -File a.ps1"), false},
		{"not, 400, excluded by the expression", start, renamed, unnamedEvent(400, "Available", "None",
			"\tHostName=ConsoleHost\r\n\tHostId=00000000-0000-4000-8000-000000000001\r\n\tEngineVersion=5.1.1.1\r\n"), false},
		{"not, 600, nothing to exclude", provider, wsman, providerStart(`C:\x\other.exe`), true},
		{"not, 600, excluded", provider, wsman, providerStart("powershell.exe"), false},
		{"not, 800, excluded by another value", module, "sel:\n  Data|contains: 'Get-Thing'\nfilter:\n  Data|contains: 'HostApplication=powershell'\ncondition: sel and not filter",
			pipeline("Get-Thing", "powershell.exe"), false},
		{"not, 800, nothing to exclude", module, "sel:\n  Data|contains: 'Get-Thing'\nfilter:\n  Data|contains: 'HostApplication=powershell'\ncondition: sel and not filter",
			pipeline("Get-Thing", `C:\x\other.exe`), true},
		{"service names every classic event", classic, wsman, providerStart(`C:\x\other.exe`), true},

		{"exists", start, one("Data|exists", "true"), engineStart("x.exe"), true},
		{"exists with empty values", start, one("Data|exists", "true"), unnamedEvent(400, "", ""), true},
		{"exists without values", start, one("Data|exists", "true"), unnamedEvent(400), false},
		{"exists false", start, one("Data|exists", "false"), engineStart("x.exe"), false},
		{"exists false without values", start, one("Data|exists", "false"), unnamedEvent(400), true},
		{"null without values", start, one("Data", "null"), unnamedEvent(400), true},
		{"null, all values empty", start, one("Data", "null"), unnamedEvent(400, "", ""), true},
		{"null, only one value empty", start, one("Data", "null"), unnamedEvent(400, "", "x"), false},
		{"not null, only one value empty", start, not("Data", "null"), unnamedEvent(400, "x", ""), true},
		{"empty string, one value empty", start, one("Data", "''"), unnamedEvent(400, "x", ""), true},
		{"no values", start, one("Data|contains", "'x'"), unnamedEvent(400), false},
		{"not, no values", start, not("Data|contains", "'x'"), unnamedEvent(400), true},
		{"beyond nine values", start, one("Data", "last"), unnamedEvent(400, "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "last"), true},

		{"a value by its place", start, one("Data2", "none"), engineStart("x.exe"), true},
		{"a value the event names Data", start, one("Data|contains", "'own'"),
			detection.Event{Channel: chPSClassic, ID: 400, Fields: map[string]string{"Data": "own", "Data1": "x"}}, true},
		{"only the value the event names Data", start, one("Data|contains", "'x'"),
			detection.Event{Channel: chPSClassic, ID: 400, Fields: map[string]string{"Data": "own", "Data1": "x"}}, false},
		{"values with names", "category: process_creation", one("Data|contains", "'x'"), sysmon1(map[string]string{"Image": "x"}), false},
		{"4688 has no Data", "category: process_creation", one("Data|contains", "'x'"),
			detection.Event{Channel: chSecurity, ID: 4688, Fields: map[string]string{"Data1": "x"}}, false},
	}
	for _, c := range cases {
		r := mustParse(t, ruleYAML(c.logsource, c.det))
		if got := matches(r, c.ev); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// What the hub keeps of a match: under the names the event has them.
func TestFieldsNameTheValuesWithoutAName(t *testing.T) {
	r := mustParse(t, ruleYAML("category: ps_classic_start", "sel:\n  Data|contains: 'ConsoleHost'\n  Other: null\ncondition: sel"))
	if got := r.Fields(engineStart("x.exe")); !slices.Equal(got, []string{"Data1", "Data2", "Data3"}) {
		t.Errorf("of 400: %q", got)
	}
	if got := r.Fields(detection.Event{Fields: map[string]string{"Data": "own", "Data1": "x", "Other": ""}}); !slices.Equal(got, []string{"Data", "Other"}) {
		t.Errorf("of an event that names Data: %q", got)
	}
	if got := r.Fields(unnamedEvent(400)); got != nil {
		t.Errorf("of an event without values: %q", got)
	}
}
