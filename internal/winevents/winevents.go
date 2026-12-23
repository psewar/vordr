// Package winevents reads the Windows events of the detection catalog as they arrive (ADR-0251). Windows filters them
// by channel and id; the agent renders at most its budget per minute and only counts what comes beyond it, so a flood
// of events costs the host little more than the budget.
package winevents

import (
	"slices"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/detection"
)

// maxBuffered is how many rendered events wait for the next Take; what comes beyond them is counted as dropped.
const maxBuffered = 2 * detection.MaxEventsPerMessage

// Watcher holds what the subscriptions read until Take collects it.
type Watcher struct {
	mu          sync.Mutex
	perMinute   int
	now         func() time.Time
	windowStart time.Time
	windowCount int
	events      []detection.Event
	blocks      []*scriptBlock // the oldest first
	waiting     int            // events in blocks
	dropped     int
	channels    []detection.Channel
	done        chan struct{}
}

func newWatcher(queries []detection.Query, perMinute int, now func() time.Time) *Watcher {
	if now == nil {
		now = time.Now
	}
	w := &Watcher{perMinute: clampPerMinute(perMinute), now: now, done: make(chan struct{})}
	for _, q := range queries {
		w.channels = append(w.channels, detection.Channel{Name: q.Channel, State: detection.ChannelOK})
	}
	return w
}

func clampPerMinute(n int) int {
	switch {
	case n == 0:
		return detection.DefaultEventsPerMinute
	case n < 1:
		return 1
	case n > detection.MaxEventsPerMinute:
		return detection.MaxEventsPerMinute
	}
	return n
}

// usableQueries merges queries of the same channel and leaves out those without a usable channel name or id, at most
// detection.MaxChannels channels.
func usableQueries(queries []detection.Query) []detection.Query {
	var out []detection.Query
	for _, q := range queries {
		if q.Channel == "" || len(q.Channel) > detection.MaxChannelLen || len(idTerms(q.IDs)) == 0 {
			continue
		}
		i := slices.IndexFunc(out, func(o detection.Query) bool { return o.Channel == q.Channel })
		switch {
		case i >= 0:
			out[i].IDs = append(slices.Clone(out[i].IDs), q.IDs...)
		case len(out) < detection.MaxChannels:
			out = append(out, detection.Query{Channel: q.Channel, IDs: slices.Clone(q.IDs)})
		}
	}
	return out
}

// admit is asked before n read events are rendered. It returns how many of them fit the minute's budget and the
// buffer; the rest are counted as dropped and must be closed without rendering.
func (w *Watcher) admit(n int) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	t := w.now()
	if w.windowStart.IsZero() || t.Sub(w.windowStart) >= time.Minute || t.Before(w.windowStart) {
		w.windowStart, w.windowCount = t, 0
	}
	room := min(w.perMinute-w.windowCount, maxBuffered-len(w.events)-w.waiting)
	k := max(min(n, room), 0)
	w.windowCount += k
	w.dropped += n - k
	return k
}

// add takes a rendered event; p is not nil for one of a script block, which may wait for the block's other events.
func (w *Watcher) add(ev detection.Event, p *scriptPart) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case len(w.events)+w.waiting >= maxBuffered:
		w.dropped++
	case p != nil:
		w.addPart(ev, p)
	default:
		w.events = append(w.events, ev)
	}
}

func (w *Watcher) drop(n int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dropped += n
}

func (w *Watcher) setState(channel string, state detection.ChannelState) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.channels {
		if w.channels[i].Name == channel {
			w.channels[i].State = state
		}
	}
}

// Take returns what arrived since the last Take: at most detection.MaxEventsPerMessage events, the count dropped over
// the budget or beyond the buffer, and the state of every channel. Events beyond the message, and those of a script
// block that is just being logged, stay for the next Take.
func (w *Watcher) Take() detection.Batch {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.releaseLate()
	b := detection.Batch{Dropped: w.dropped, Channels: slices.Clone(w.channels)}
	if k := min(len(w.events), detection.MaxEventsPerMessage); k > 0 {
		b.Events = slices.Clone(w.events[:k])
		w.events = slices.Clone(w.events[k:])
	}
	w.dropped = 0
	return b
}

// Done is closed once the watcher has stopped reading and released its subscriptions after its context ended.
func (w *Watcher) Done() <-chan struct{} {
	return w.done
}
