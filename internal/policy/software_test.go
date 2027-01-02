package policy

import (
	"slices"
	"testing"
)

func TestSoftwarePolicy(t *testing.T) {
	defer func(was string) { goos = was }(goos)
	goos = "linux"
	c, issues := Parse([]byte("software: {containers: true, services: ['shop*'], problem: true}\n"))
	if len(issues) > 0 || !c.Software.On() || !c.Software.Problem {
		t.Fatalf("%v %+v", issues, c.Software)
	}
	if c, issues := Parse([]byte("node: web\n")); len(issues) > 0 || c.Software.On() {
		t.Fatalf("not closed by default: %v %+v", issues, c.Software)
	}
	for raw, field := range map[string]string{
		"software: {services: ['*']}\n": "software.services[0]",
		"software: {problem: true}\n":   "software.problem",
	} {
		if _, issues := Parse([]byte(raw)); len(issues) != 1 || issues[0].Field != field {
			t.Errorf("%s: %v", raw, issues)
		}
	}
	// An instance for an appliance would name the services of the host it runs on; containers only through the proxy.
	_, issues = Parse([]byte("node: nas\nsoftware: {containers: true, services: [shop]}\n" +
		"target: {driver: opnsense, address: nas.example.org}\n"))
	for _, field := range []string{"software.services", "software.containers"} {
		if !slices.ContainsFunc(issues, func(i Issue) bool { return i.Field == field }) {
			t.Errorf("%s is taken for an appliance: %v", field, issues)
		}
	}
	// A firewall that lists its services itself (ADR-0290).
	_, issues = Parse([]byte("node: fw\nsoftware: {services: [unbound, 'kea-*']}\n" +
		"target: {driver: pfsense, address: 'ssh://someone@192.0.2.1'}\n"))
	if slices.ContainsFunc(issues, func(i Issue) bool { return i.Field == "software.services" }) {
		t.Errorf("refused for a firewall: %v", issues)
	}
}
