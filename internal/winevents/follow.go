package winevents

import (
	"context"
	"time"

	"github.com/psewar/vordr/internal/detection"
)

// retryEvery is how long the agent waits before it subscribes again to a channel it cannot read (ADR-0266). An attempt
// takes a few milliseconds at most.
const retryEvery = time.Minute

// reader reads one channel's subscriptions into the watcher until the context they were made for ends, or the channel
// can no longer be read. It releases them and returns the state the channel is then in.
type reader func(*Watcher) detection.ChannelState

// follow reads a channel until ctx ends; read and state are what the first call of subscribe gave. A channel that is
// missing or whose subscriptions ended gets new ones, from then on: what it logged in between is not read. One the
// agent may not read stays as it is, because the agent gets other rights only with its next start.
func (w *Watcher) follow(ctx context.Context, channel string, subscribe func() (reader, detection.ChannelState),
	read reader, state detection.ChannelState) {
	for {
		w.setState(channel, state)
		if state == detection.ChannelOK {
			if state = read(w); ctx.Err() != nil {
				return
			}
			w.setState(channel, state)
		}
		if state == detection.ChannelDenied {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(w.retry):
		}
		read, state = subscribe()
	}
}
