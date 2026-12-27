package main

import (
	"context"
	"log"
	"time"

	"github.com/psewar/vordr/internal/agent"
	"github.com/psewar/vordr/internal/logind"
	"github.com/psewar/vordr/internal/wire"
)

const (
	// powerSendMax: how long a sleep or a power-off waits for the notice to go out. logind waits 5 s by default.
	powerSendMax = 2 * time.Second
	powerRetry   = 5 * time.Minute
)

// powerStates: what the hub hears for each event.
var powerStates = map[logind.Event]string{logind.Sleep: wire.PowerSleeping, logind.PowerOff: wire.PowerShutdown}

// announcePower tells the hub before this host sleeps, and before a personal device is switched off, so that neither is
// an "offline" problem (ADR-0286); the Windows service hears it from Windows. It runs until ctx ends. Without logind
// (a container) nothing is announced: the log says so once, and the agent asks again now and then.
func announcePower(ctx context.Context, client *agent.Client, logger *log.Logger) {
	last := ""
	for ctx.Err() == nil {
		err := watchPower(ctx, client, logger)
		if err != nil && ctx.Err() == nil && err.Error() != last {
			last = err.Error()
			logger.Printf("power: sleep is not announced to the hub: %v - asking again every %s", err, powerRetry)
		}
		select {
		case <-ctx.Done():
		case <-time.After(powerRetry):
		}
	}
}

func watchPower(ctx context.Context, client *agent.Client, logger *log.Logger) error {
	w, err := logind.Open(ctx)
	if err != nil {
		return err
	}
	defer w.Close()
	what := "sleep"
	if w.PowersOff() {
		what = "sleep and power-off"
	}
	logger.Printf("power: %s announced to the hub (chassis %q)", what, w.Chassis)
	return w.Run(ctx, func(e logind.Event) {
		state := powerStates[e]
		sent := make(chan bool, 1)
		go func() { sent <- client.Power(state) }()
		select {
		case ok := <-sent:
			if ok {
				logger.Printf("power: %s - the hub was told", state)
			} else {
				logger.Printf("power: %s - the hub was not told, there is no session", state)
			}
		case <-time.After(powerSendMax):
			logger.Printf("power: %s - the notice did not go out within %s", state, powerSendMax)
		}
	})
}
