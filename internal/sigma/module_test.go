package sigma

import (
	"testing"

	"github.com/psewar/vordr/internal/detection"
)

// moduleEvent is a call of a cmdlet as PowerShell's module logging writes it (4103).
func moduleEvent(host, app, payload string) detection.Event {
	return detection.Event{Channel: chPowerShell, ID: 4103, Provider: "Microsoft-Windows-PowerShell", Fields: map[string]string{
		"ContextInfo": "        Severity = Informational\n        Host Name = " + host + "\n        Host Version = 5.1.1.1\n" +
			"        Host ID = 00000000-0000-4000-8000-000000000001\n        Host Application = " + app + "\n" +
			"        Engine Version = 5.1.1.1\n        Command Name = Get-Thing\n        Command Type = Cmdlet\n" +
			"        Script Name = \n        User = EXAMPLE\\someone\n        Shell ID = Microsoft.PowerShell\n",
		"UserData": "",
		"Payload":  payload,
	}}
}

// Rules of the public rule set for module logging look for their texts in Payload and ContextInfo, written as 4103 has
// them.
func TestModuleRulesDecideOnTheCallsOfModuleLogging(t *testing.T) {
	const (
		ps     = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile`
		remote = `C:\Windows\System32\wsmprovhost.exe -Embedding`
		call   = "CommandInvocation(Get-Thing): \"Get-Thing\"\nParameterBinding(Get-Thing): name=\"Path\"; value=\"C:\\x\"\n"
	)
	payload := "sel:\n  Payload|contains: 'Get-Thing'\ncondition: sel"
	otherHost := `
sel:
  ContextInfo|contains: '*'
filter_ps:
  ContextInfo|contains:
    - '= powershell'
    - '= C:\Windows\System32\WindowsPowerShell\v1.0\powershell'
filter_help:
  Payload|contains: 'Update-Help'
condition: sel and not 1 of filter_*`
	session := `
sel:
  ContextInfo|contains|all:
    - '= ServerRemoteHost'
    - 'wsmprovhost.exe'
condition: sel`
	either := "sel:\n  - Payload|contains: 'get-other'\n  - ContextInfo|contains: 'get-other'\ncondition: sel"
	cases := []struct {
		name, det string
		ev        detection.Event
		want      bool
	}{
		{"payload", payload, moduleEvent("ConsoleHost", ps, call), true},
		{"payload of another call", payload, moduleEvent("ConsoleHost", ps, "CommandInvocation(Get-Date): \"Get-Date\"\n"), false},
		{"payload by an expression", "sel:\n  Payload|re: 'name=\"Path\"; value=\"C:.x\"'\ncondition: sel", moduleEvent("ConsoleHost", ps, call), true},
		{"another host", otherHost, moduleEvent("ConsoleHost", `C:\x\other.exe`, call), true},
		{"PowerShell itself by its path", otherHost, moduleEvent("ConsoleHost", ps, call), false},
		{"PowerShell itself by its name", otherHost, moduleEvent("ConsoleHost", "powershell -File a.ps1", call), false},
		{"another host, excluded by the payload", otherHost, moduleEvent("ConsoleHost", `C:\x\other.exe`, "CommandInvocation(Update-Help): \"Update-Help\"\n"), false},
		{"remote session", session, moduleEvent("ServerRemoteHost", remote, call), true},
		{"no remote session", session, moduleEvent("ConsoleHost", ps, call), false},
		{"one of two fields, the context", either, moduleEvent("ConsoleHost", "powershell.exe Get-Other", call), true},
		{"one of two fields, neither", either, moduleEvent("ConsoleHost", ps, call), false},
		// 800 tells of the same call in values without a name and with other names in its text. A rule for 4103 does not
		// look at it: "another host" would match there for PowerShell itself.
		{"not on 800, payload", payload, pipeline("Get-Thing", "powershell.exe"), false},
		{"not on 800, context", otherHost, pipeline("Get-Thing", `C:\x\other.exe`), false},
	}
	for _, c := range cases {
		r := mustParse(t, ruleYAML("category: ps_module", c.det))
		if got := matches(r, c.ev); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}
