package winevents

import (
	"context"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/psewar/vordr/internal/detection"
)

const followed = "Test/Operational"

// fakeChannel stands for Windows: state is what the next attempt to subscribe finds, lost ends the open subscription.
type fakeChannel struct {
	lost chan detection.ChannelState

	mu       sync.Mutex
	state    detection.ChannelState
	attempts int
	open     int
}

func (f *fakeChannel) set(state detection.ChannelState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = state
}

func (f *fakeChannel) counts() (attempts, open int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempts, f.open
}

func (f *fakeChannel) closed() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.open--
}

func (f *fakeChannel) subscribe(ctx context.Context) func() (reader, detection.ChannelState) {
	return func() (reader, detection.ChannelState) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.attempts++
		if f.state != detection.ChannelOK {
			return nil, f.state
		}
		f.open++
		record := uint64(f.attempts)
		return func(w *Watcher) detection.ChannelState {
			defer f.closed()
			w.add(detection.Event{Channel: followed, ID: 1, Record: record}, nil)
			select {
			case <-ctx.Done():
				return detection.ChannelOK
			case state := <-f.lost:
				return state
			}
		}, detection.ChannelOK
	}
}

// follow starts reading f as Start does and gives the watcher, and what ends it and waits for the end.
func (f *fakeChannel) follow(t *testing.T) (*Watcher, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	f.lost = make(chan detection.ChannelState)
	w := newWatcher([]detection.Query{{Channel: followed, IDs: []int{1}}}, 0, nil)
	done := make(chan struct{})
	subscribe := f.subscribe(ctx)
	read, state := subscribe()
	go func() {
		defer close(done)
		w.follow(ctx, followed, subscribe, read, state)
	}()
	synctest.Wait()
	return w, func() {
		cancel()
		<-done
		if _, open := f.counts(); open != 0 {
			t.Errorf("%d subscriptions left open", open)
		}
	}
}

func expect(t *testing.T, w *Watcher, f *fakeChannel, state detection.ChannelState, attempts int, records ...uint64) {
	t.Helper()
	b := w.Take(newHub)
	var got []uint64
	for _, e := range b.Events {
		got = append(got, e.Record)
	}
	tried, _ := f.counts()
	if b.Channels[0].State != state || tried != attempts || !slices.Equal(got, records) {
		t.Fatalf("state %s after %d attempts with the events %v; want %s, %d, %v",
			b.Channels[0].State, tried, got, state, attempts, records)
	}
}

func later(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestAChannelThatAppearsLaterIsRead(t *testing.T) {
	for _, before := range []detection.ChannelState{detection.ChannelMissing, detection.ChannelFailed} {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeChannel{state: before}
			w, end := f.follow(t)
			defer end()
			expect(t, w, f, before, 1)
			later(retryEvery - time.Second)
			expect(t, w, f, before, 1)
			later(time.Second)
			expect(t, w, f, before, 2)
			f.set(detection.ChannelOK)
			later(retryEvery)
			expect(t, w, f, detection.ChannelOK, 3, 3)
			later(24 * time.Hour)
			expect(t, w, f, detection.ChannelOK, 3) // nothing is subscribed twice, nothing read twice
		})
	}
}

func TestAChannelThatWasLostIsReadAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeChannel{state: detection.ChannelOK}
		w, end := f.follow(t)
		defer end()
		expect(t, w, f, detection.ChannelOK, 1, 1)
		f.lost <- detection.ChannelMissing
		synctest.Wait()
		expect(t, w, f, detection.ChannelMissing, 1)
		if _, open := f.counts(); open != 0 {
			t.Fatal("the lost subscription is still open")
		}
		later(retryEvery)
		expect(t, w, f, detection.ChannelOK, 2, 2)
	})
}

// A channel that fails right after each attempt costs one attempt per interval, not a busy loop.
func TestAChannelThatFailsAtOnceIsTriedOncePerInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeChannel{state: detection.ChannelOK}
		w, end := f.follow(t)
		defer end()
		for range 10 {
			f.lost <- detection.ChannelFailed
			later(retryEvery)
		}
		if tried, _ := f.counts(); tried != 11 {
			t.Fatalf("%d attempts in 10 intervals", tried)
		}
		if b := w.Take(newHub); len(b.Events) != 11 {
			t.Fatalf("%d events in 10 intervals", len(b.Events))
		}
	})
}

func TestADeniedChannelIsNotTriedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeChannel{state: detection.ChannelDenied}
		w, end := f.follow(t)
		defer end()
		later(24 * time.Hour)
		expect(t, w, f, detection.ChannelDenied, 1)
	})
	synctest.Test(t, func(t *testing.T) { // the channel comes back with other rights
		f := &fakeChannel{state: detection.ChannelOK}
		w, end := f.follow(t)
		defer end()
		f.set(detection.ChannelDenied)
		f.lost <- detection.ChannelMissing
		later(24 * time.Hour)
		expect(t, w, f, detection.ChannelDenied, 2, 1)
	})
}

func TestFollowEndsWithItsContext(t *testing.T) {
	for _, state := range []detection.ChannelState{detection.ChannelOK, detection.ChannelMissing} {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeChannel{state: state}
			w, end := f.follow(t)
			begin := time.Now()
			end()
			if d := time.Since(begin); d != 0 {
				t.Errorf("%s: ended after %s", state, d)
			}
			if got := w.Take(newHub).Channels[0].State; got != state {
				t.Errorf("%s became %s with the end", state, got)
			}
		})
	}
}
