package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/software"
)

// An instance for an appliance never reads the services of the host it runs on: where the appliance's cannot be read, the
// report says so, and the log says why, once (ADR-0290).
func TestAnAppliancesServicesAreNotTheHosts(t *testing.T) {
	var logged []string
	logf := func(format string, a ...any) { logged = append(logged, fmt.Sprintf(format, a...)) }
	cfg := policy.Config{Software: software.Config{Services: []string{"*d*"}},
		Target: &policy.Target{Driver: "pfsense", Address: "ssh://someone@192.0.2.1", Credentials: t.TempDir() + "/none"}}
	r := SoftwareReader(cfg, logf)
	for range 2 {
		found := r.Look(context.Background())[software.KindService]
		if found.Unread != software.ReasonServices || len(found.Entries) != 0 {
			t.Fatalf("%+v", found)
		}
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "credentials") {
		t.Fatalf("log: %q", logged)
	}
	if s := NewSoftware(cfg, logf); s.every != software.TargetInterval {
		t.Fatalf("looks every %s", s.every)
	}
	cfg.Target = nil
	if s := NewSoftware(cfg, logf); s.every != software.Interval {
		t.Fatalf("on a host: looks every %s", s.every)
	}
}
