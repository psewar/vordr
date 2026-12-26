package agent

import (
	"context"
	"runtime"
	"time"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/source/apt"
	"github.com/psewar/vordr/internal/source/winget"
	"github.com/psewar/vordr/internal/wire"
)

// ReadingsTimeout bounds one reading; what it did not reach is unknown (ADR-0237).
const ReadingsTimeout = 5 * time.Minute

// ReadingsOptions is what this host reads: its own volumes and the storage section of agent.yaml. A volume is never
// called fine with less space than the check before an install asks for there.
func ReadingsOptions(cfg policy.Config) readings.Options {
	opt := readings.Options{MinLow: map[string]int64{readings.VolumeBoot: apt.BootMinFree}}
	if runtime.GOOS == "windows" {
		opt.MinLow = map[string]int64{readings.VolumeSystem: winget.MinFree}
	}
	opt.Volumes, opt.Folders = cfg.Storage.Read()
	// In a container on its appliance the instance's own root is the container's (ADR-0271).
	if cfg.Target.FromFiles() {
		opt.OnlyEntries, opt.DeviceRoot = true, cfg.Target.Root
	}
	return opt
}

// Readings measures free space and the folders of agent.yaml; nil on a system it is not built for.
func Readings(cfg policy.Config) func(ctx context.Context) readings.Readings {
	if !readings.Supported() {
		return nil
	}
	opt := ReadingsOptions(cfg)
	return func(ctx context.Context) readings.Readings {
		ctx, cancel := context.WithTimeout(ctx, ReadingsTimeout)
		defer cancel()
		return readings.Read(ctx, opt, time.Now())
	}
}

// startReadings measures in the background and sends the result over the session of that moment, if its hub takes it: a
// folder with many files takes a while, and neither the check nor an install waits for it. One at a time, so a check
// while one runs starts none.
func (c *Client) startReadings() {
	c.startOne(&c.readingsRunning, func(ctx context.Context) {
		r := c.Readings(ctx)
		if ctx.Err() != nil || !c.hubAccepts(wire.FeatureReadings) {
			return
		}
		if c.OldFiles == nil {
			for i := range r.Folders {
				// agent.yaml allows it, but this agent may not (ADR-0248, ADR-0250)
				r.Folders[i].Removable, r.Folders[i].Auto = false, false
			}
		}
		if err := c.sendNow(wire.Readings{T: wire.TReadings, Readings: r}); err != nil {
			c.Log.Printf("readings not sent: %v", err)
		}
	})
}
