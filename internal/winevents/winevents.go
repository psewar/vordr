// Package winevents reads the Windows events of the detection catalog as they arrive (ADR-0251). Windows filters them
// by channel and id; the agent renders at most its budget per minute and only counts what comes beyond it, so a flood
// of events costs the host little more than the budget.
package winevents

import (
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/wire"
)

const (
	// maxBuffered is how many rendered events wait for the next Take; what comes beyond them is counted as dropped.
	maxBuffered = 2 * detection.MaxEventsPerMessage
	// maxBufferedText: with that much script text waiting, further scripts are counted as dropped. The events of the
	// other channels still come: scripts must not keep them out.
	maxBufferedText = 8 << 20
	// maxBufferedLong: with that much waiting in long values, as two messages carry, further events come with their
	// values cut to detection.MaxFieldLen, and count as dropped.
	maxBufferedLong = 2 * wire.MaxEvents
	// maxBatch is what the events of one Take come to as JSON: a message without the rest of the batch.
	maxBatch = wire.MaxEvents - 64<<10
)

// Watcher holds what the subscriptions read until Take collects it.
type Watcher struct {
	mu          sync.Mutex
	perMinute   int
	retry       time.Duration // retryEvery; tests take less
	now         func() time.Time
	windowStart time.Time
	windowCount int
	events      []detection.Event
	blocks      []*scriptBlock // the oldest first
	waiting     int            // events read into blocks
	dropped     int
	channels    []detection.Channel
	done        chan struct{}

	verify    verifier // nil where nothing can check a signature, or once a check did not come back
	unchecked []unchecked
	verdicts  map[string]verdict // by the name of the script
}

func newWatcher(queries []detection.Query, perMinute int, now func() time.Time) *Watcher {
	if now == nil {
		now = time.Now
	}
	w := &Watcher{perMinute: clampPerMinute(perMinute), retry: retryEvery, now: now, done: make(chan struct{}),
		verdicts: map[string]verdict{}}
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
	if len(w.events)+w.waiting >= maxBuffered || ev.IsScriptBlock() && w.bufferedText() >= maxBufferedText {
		w.dropped++
		return
	}
	if longText(ev) > 0 && w.bufferedLong() >= maxBufferedLong {
		ev = cutFields(ev, detection.MaxFieldLen)
		w.dropped++
	}
	if p != nil {
		w.addPart(ev, p)
	} else {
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

// Take returns what arrived since the last Take: the events that fit into one message, the count dropped over the budget
// or beyond the buffer, and the state of every channel. Events beyond the message, and a script block that is just being
// logged, stay for the next Take. It first has the signatures of new scripts checked, which can take a while. l is what the
// hub takes of a value: a longer script comes in pieces, any other value cut.
func (w *Watcher) Take(l detection.Limits) detection.Batch {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.releaseLate()
	w.checkSigners()
	b := detection.Batch{Dropped: w.dropped, Channels: slices.Clone(w.channels)}
	w.dropped = 0
	for size := 0; len(w.events) > 0 && len(b.Events) < detection.MaxEventsPerMessage; {
		piece, rest := nextPiece(w.events[0], l.Script)
		piece = cutFields(piece, l.Field)
		piece.Signer = w.verdicts[piece.Script].signer
		n := jsonLen(piece)
		if n > maxBatch { // more long values than Windows puts into one event
			piece = cutFields(piece, detection.MaxFieldLen)
			n = jsonLen(piece)
		}
		size += n
		if size > maxBatch && len(b.Events) > 0 {
			break
		}
		b.Events = append(b.Events, piece)
		if rest != nil {
			w.events[0] = *rest
		} else {
			w.events = w.events[1:]
		}
	}
	w.events = slices.Clone(w.events) // the array holds the events taken
	return b
}

func jsonLen(ev detection.Event) int {
	raw, err := json.Marshal(ev)
	if err != nil {
		return 0 // no event does that; the message is checked as a whole before it goes out
	}
	return len(raw) + 1
}

func (w *Watcher) bufferedText() int {
	n := 0
	for _, ev := range w.events {
		if ev.IsScriptBlock() {
			n += len(ev.Fields[detection.ScriptText])
		}
	}
	for _, b := range w.blocks {
		n += b.raw.Len()
	}
	return n
}

func (w *Watcher) bufferedLong() int {
	n := 0
	for _, ev := range w.events {
		n += longText(ev)
	}
	for _, b := range w.blocks {
		n += longText(b.event)
	}
	return n
}

// Done is closed once the watcher has stopped reading and released its subscriptions after its context ended.
func (w *Watcher) Done() <-chan struct{} {
	return w.done
}
