package agent

import (
	"testing"
	"time"

	"github.com/psewar/vordr/internal/wire"
)

// The hub takes any message after the notice as "awake again": no heartbeat goes out until the host had time to sleep,
// and one does before the hub would give the connection up.
func TestNoHeartbeatRightAfterThePowerNotice(t *testing.T) {
	c := &Client{}
	if c.quiet() {
		t.Fatal("quiet without a notice")
	}
	var sent []any
	c.setSender(func(v any) error { sent = append(sent, v); return nil })
	if !c.Power(wire.PowerSleeping) || len(sent) != 1 {
		t.Fatalf("sent %v", sent)
	}
	if !c.quiet() {
		t.Fatal("a heartbeat would take the notice back")
	}
	if left := time.Until(c.quietUntil) + wire.HeartbeatInterval; left >= wire.IdleTimeout {
		t.Fatalf("the next heartbeat may take %s, the hub gives up after %s", left, wire.IdleTimeout)
	}
	c.quietUntil = time.Now().Add(-time.Second)
	if c.quiet() {
		t.Fatal("still quiet: a host that stayed up would look asleep")
	}
}
