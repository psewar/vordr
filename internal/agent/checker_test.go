package agent

import (
	"testing"

	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/policy"
)

// The check and the install run take what agent.yaml holds from the same place (ADR-0229).
func TestWingetSourceTakesTheHold(t *testing.T) {
	in := policy.Install{Hold: []policy.Hold{{Source: "winget-package", Package: "Example.BackupClient", Reason: "r"}}}
	if wingetSource(in).Sessions != nil || wingetSource(policy.Install{MSIXInUserSession: true}).Sessions == nil {
		t.Error("the users' sessions do not follow install.msix_in_user_session (ADR-0276)")
	}
	if held := wingetSource(in).Held; len(held) != 1 || held["example.backupclient"] != "r" {
		t.Fatalf("held: %v", held)
	}
	c, ok := System(facts.Host{}, false, in).(systemChecker)
	if !ok || len(wingetSource(c.install).Held) != 1 {
		t.Fatalf("the checker lost the hold: %+v", c)
	}
}

// The checker hands install.mode of the policy to apt, which reports it as the fact install_mode (ADR-0095).
func TestSystemCheckerPassesPolicyMode(t *testing.T) {
	got := System(facts.Host{}, false, policy.Install{Mode: "upgrade"})
	c, ok := got.(systemChecker)
	if !ok {
		t.Fatalf("System returned %T", got)
	}
	if m := c.aptSource().PolicyMode; m != "upgrade" {
		t.Fatalf("apt PolicyMode %q, want upgrade", m)
	}
}
