package policy

import (
	"strings"
	"testing"
)

// packages.update_writable_by_others (ADR-0282) names single locations that are updated although another account
// can change what the update starts, each with its reason. An entry is one location of packages.update by its id -
// no pattern, so that none covers a location nobody looked at - and a reason in plain text that fits a log line.
func TestALocationOthersCanChangeIsNamedWithAReason(t *testing.T) {
	const alone = "the host has no account besides its administrator"
	const group = "a group of administrators the agent does not know may write there"
	at := strings.Repeat("a", MaxWriterReason)
	cfg, issues := Parse([]byte("packages: {update: [node-red, 'services-*'], update_writable_by_others: [" +
		"{location: node-red, reason: '" + alone + "'}, {location: services-web, reason: '" + group + "'}, " +
		"{location: services-api, reason: " + at + "}]}\n"))
	if len(issues) != 0 {
		t.Fatalf("issues = %v", issues)
	}
	for id, want := range map[string]string{"node-red": alone, "services-web": group, "services-api": at,
		"services-db": "", "services-*": "", "": ""} {
		if got := cfg.Packages.WritableByOthers(id); got != want {
			t.Errorf("reason for %q: %q, want %q", id, got, want)
		}
	}
	if cfg, issues := Parse([]byte("packages: {update: [node-red]}\n")); len(issues) != 0 ||
		cfg.Packages.WritableByOthers("node-red") != "" {
		t.Errorf("without the key no location is excepted: issues = %v", issues)
	}

	const list = "packages.update_writable_by_others"
	for name, c := range map[string]struct{ entries, field string }{
		"a pattern":             {"{location: 'services-*', reason: r}", list + "[0].location"},
		"no location id":        {"{location: 'My Venv', reason: r}", list + "[0].location"},
		"no location":           {"{reason: r}", list + "[0].location"},
		"a location twice":      {"{location: node-red, reason: r}, {location: node-red, reason: s}", list + "[1].location"},
		"a location not in use": {"{location: npm-global, reason: r}", list + "[0].location"},
		"no reason":             {"{location: node-red}", list + "[0].reason"},
		"a blank reason":        {"{location: node-red, reason: '   '}", list + "[0].reason"},
		"a reason too long":     {"{location: node-red, reason: " + at + "a}", list + "[0].reason"},
		"a reason of two lines": {`{location: node-red, reason: "a\nb"}`, list + "[0].reason"},
	} {
		raw := "packages: {update: [node-red, 'services-*'], update_writable_by_others: [" + c.entries + "]}\n"
		if _, issues := Parse([]byte(raw)); len(issues) != 1 || issues[0].Field != c.field {
			t.Errorf("%s: issues = %v, want exactly one on %s", name, issues, c.field)
		}
	}
	// A key the agent does not know is refused like everywhere in agent.yaml: a typo excepts nothing silently.
	raw := "packages: {update: [node-red], update_writable_by_others: [{location: node-red, reson: r}]}\n"
	if _, issues := Parse([]byte(raw)); len(issues) == 0 {
		t.Errorf("no issue for %q", raw)
	}
}
