package main

import (
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/hub"
)

// show names the machine of a host whose agent reports it (ADR-0289), and has no line for one that does not.
func TestShowNamesTheHardware(t *testing.T) {
	for want, hw := range map[string]facts.Hardware{
		"Example Corp Server 100, Example CPU 6100, 62.5 GiB memory\n": {Vendor: "Example Corp", Model: "Server 100",
			CPU: "Example CPU 6100", Memory: 125 << 29},
		"Example Pi 4\n":   {Model: "Example Pi 4"},
		"1.0 GiB memory\n": {Memory: 1 << 30},
		"":                 {},
	} {
		var out strings.Builder
		printShow(&out, hub.NodeView{Node: "alpha", Facts: facts.Host{OS: "TestOS 1", Hardware: hw}}, time.UTC)
		_, got, found := strings.Cut(out.String(), "  hardware        ")
		if found != (want != "") || !strings.HasPrefix(got, want) {
			t.Errorf("%+v: %s", hw, out.String())
		}
	}
}
