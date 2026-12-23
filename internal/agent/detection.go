package agent

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/wire"
)

// EventSource is what Detection needs of winevents.Watcher; tests put a fake in its place.
type EventSource interface {
	Take(l detection.Limits) detection.Batch
}

// Detection forwards the catalog's Windows events to a hub that evaluates Sigma rules on them (ADR-0251). The reading
// starts with the first session whose hub announced wire.FeatureDetection and then runs for the life of the agent:
// while no hub takes the events, the reader's buffer stays full and what comes beyond it is counted as dropped, so
// nothing grows. nil when agent.yaml leaves detection off, or the system cannot read events.
type Detection struct {
	start func(ctx context.Context) EventSource

	once   sync.Once
	source EventSource
}

// NewDetection is nil when on is false; start begins reading (winevents.Start with the catalog and the budget).
func NewDetection(on bool, start func(ctx context.Context) EventSource) *Detection {
	if !on || start == nil {
		return nil
	}
	return &Detection{start: start}
}

func (d *Detection) reader(ctx context.Context) EventSource {
	d.once.Do(func() { d.source = d.start(ctx) })
	return d.source
}

// forwardEvents sends a batch every wire.EventsInterval while the session lasts, also an empty one: the hub shows when
// it last heard from the host's detection, and a quiet host is not a host that stopped reading.
func (c *Client) forwardEvents(ctx context.Context, send func(any) error) {
	src := c.Detection.reader(c.root())
	t := time.NewTicker(wire.EventsInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if send(c.nextEvents(src)) != nil {
				return
			}
		}
	}
}

func (c *Client) nextEvents(src EventSource) wire.Events {
	l := detection.Limits{Script: detection.MaxFieldLen, Field: detection.MaxFieldLen}
	if c.hubAccepts(wire.FeatureScriptText) {
		l.Script = detection.MaxScriptTextLen
	}
	if c.hubAccepts(wire.FeatureLongFields) {
		l.Field = detection.MaxLongFieldLen
	}
	b := src.Take(l)
	if !c.hubAccepts(wire.FeaturePowerShell7) {
		const ch = detection.PowerShell7Channel
		b.Events = slices.DeleteFunc(b.Events, func(e detection.Event) bool { return e.Channel == ch })
		b.Channels = slices.DeleteFunc(b.Channels, func(s detection.Channel) bool { return s.Name == ch })
	}
	return eventsMessage(b)
}

// eventsMessage holds a batch to the hub's bounds (wire.MaxEvents, detection.MaxDropped). The reader already hands out
// what fits; should it not, the newest events are counted as dropped, as the budget would have.
func eventsMessage(b detection.Batch) wire.Events {
	msg := wire.Events{T: wire.TEvents, Batch: b}
	for len(msg.Events) > 0 {
		raw, err := json.Marshal(msg)
		if err == nil && len(raw) <= wire.MaxEvents {
			break
		}
		keep := len(msg.Events) / 2
		msg.Dropped += len(msg.Events) - keep
		msg.Events = msg.Events[:keep]
	}
	msg.Dropped = min(msg.Dropped, detection.MaxDropped)
	return msg
}
