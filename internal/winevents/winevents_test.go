package winevents

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/detection"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// What a hub takes that announced wire.FeatureScriptText and wire.FeatureLongFields, and one that announced neither.
var (
	newHub = detection.Limits{Script: detection.MaxScriptTextLen, Field: detection.MaxLongFieldLen}
	oldHub = detection.Limits{Script: detection.MaxFieldLen, Field: detection.MaxFieldLen}
)

func newClock() *clock { return &clock{time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)} }

func event(record uint64) detection.Event {
	return detection.Event{Channel: "Security", ID: 4624, Record: record}
}

func TestClampPerMinute(t *testing.T) {
	for in, want := range map[int]int{
		0:                                detection.DefaultEventsPerMinute,
		-3:                               1,
		1:                                1,
		250:                              250,
		detection.MaxEventsPerMinute + 1: detection.MaxEventsPerMinute,
	} {
		if got := clampPerMinute(in); got != want {
			t.Errorf("clampPerMinute(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestAdmitKeepsTheMinuteBudget(t *testing.T) {
	c := newClock()
	w := newWatcher(nil, 100, c.now)
	if got := w.admit(64); got != 64 {
		t.Fatalf("first batch: %d", got)
	}
	if got := w.admit(64); got != 36 {
		t.Fatalf("second batch: %d", got)
	}
	if got := w.admit(10); got != 0 {
		t.Fatalf("over the budget: %d", got)
	}
	if b := w.Take(newHub); b.Dropped != 28+10 {
		t.Fatalf("dropped %d", b.Dropped)
	}
	c.t = c.t.Add(59 * time.Second)
	if got := w.admit(5); got != 0 {
		t.Fatalf("same minute: %d", got)
	}
	c.t = c.t.Add(time.Second)
	if got := w.admit(5); got != 5 {
		t.Fatalf("next minute: %d", got)
	}
	if b := w.Take(newHub); b.Dropped != 5 {
		t.Fatalf("dropped %d", b.Dropped)
	}
}

func TestAdmitStartsANewWindowWhenTheClockGoesBack(t *testing.T) {
	c := newClock()
	w := newWatcher(nil, 1, c.now)
	w.admit(1)
	c.t = c.t.Add(-time.Hour)
	if got := w.admit(1); got != 1 {
		t.Fatalf("admitted %d", got)
	}
}

func TestAdmitKeepsTheBuffer(t *testing.T) {
	w := newWatcher(nil, detection.MaxEventsPerMinute, newClock().now)
	for i := range maxBuffered - 10 {
		w.add(event(uint64(i)), nil)
	}
	if got := w.admit(64); got != 10 {
		t.Fatalf("admitted %d with room for 10", got)
	}
	for i := range 11 {
		w.add(event(uint64(i)), nil)
	}
	b := w.Take(newHub)
	if b.Dropped != 54+1 {
		t.Fatalf("dropped %d", b.Dropped)
	}
	if len(b.Events) != detection.MaxEventsPerMessage {
		t.Fatalf("events %d", len(b.Events))
	}
}

func TestTakeDrainsInMessages(t *testing.T) {
	w := newWatcher([]detection.Query{{Channel: "Security", IDs: []int{4624}}}, 0, newClock().now)
	for i := range detection.MaxEventsPerMessage + 7 {
		w.add(event(uint64(i)), nil)
	}
	w.drop(3)
	first := w.Take(newHub)
	if len(first.Events) != detection.MaxEventsPerMessage || first.Dropped != 3 || first.Events[0].Record != 0 {
		t.Fatalf("first: %d events, dropped %d", len(first.Events), first.Dropped)
	}
	second := w.Take(newHub)
	if len(second.Events) != 7 || second.Dropped != 0 || second.Events[0].Record != detection.MaxEventsPerMessage {
		t.Fatalf("second: %d events, dropped %d", len(second.Events), second.Dropped)
	}
	third := w.Take(newHub)
	if third.Events != nil || third.Dropped != 0 {
		t.Fatalf("third: %+v", third)
	}
	want := []detection.Channel{{Name: "Security", State: detection.ChannelOK}}
	if !slices.Equal(third.Channels, want) {
		t.Fatalf("channels %v", third.Channels)
	}
}

func TestSetStateChangesOnlyItsChannel(t *testing.T) {
	w := newWatcher([]detection.Query{{Channel: "Security"}, {Channel: "System"}}, 0, nil)
	w.setState("System", detection.ChannelMissing)
	want := []detection.Channel{{Name: "Security", State: detection.ChannelOK}, {Name: "System", State: detection.ChannelMissing}}
	if got := w.Take(newHub).Channels; !slices.Equal(got, want) {
		t.Fatalf("channels %v", got)
	}
}

func TestUsableQueries(t *testing.T) {
	long := make([]byte, detection.MaxChannelLen+1)
	for i := range long {
		long[i] = 'c'
	}
	got := usableQueries([]detection.Query{
		{Channel: "Security", IDs: []int{4624}},
		{Channel: "", IDs: []int{1}},
		{Channel: string(long), IDs: []int{1}},
		{Channel: "System", IDs: nil},
		{Channel: "Other", IDs: []int{-1}},
		{Channel: "Security", IDs: []int{4625}},
	})
	if len(got) != 1 || got[0].Channel != "Security" || !slices.Equal(got[0].IDs, []int{4624, 4625}) {
		t.Fatalf("got %+v", got)
	}
}

func TestUsableQueriesKeepsAtMostMaxChannels(t *testing.T) {
	var qs []detection.Query
	for i := range detection.MaxChannels + 3 {
		qs = append(qs, detection.Query{Channel: "Channel-" + string(rune('A'+i)), IDs: []int{1}})
	}
	if got := usableQueries(qs); len(got) != detection.MaxChannels {
		t.Fatalf("channels %d", len(got))
	}
}

func TestStartWithoutWindows(t *testing.T) {
	if Supported() {
		t.Skip("this platform reads events; the Windows tests cover Start")
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := Start(ctx, detection.Catalog, 0, nil)
	if b := w.Take(newHub); b.Events != nil || b.Dropped != 0 || b.Channels != nil {
		t.Fatalf("batch %+v", b)
	}
	cancel()
	<-w.Done()
}
