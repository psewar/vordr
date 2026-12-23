package agent

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/investigate"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

type fakeInvestigation struct {
	mu      sync.Mutex
	scopes  []investigate.Scope
	code    protocol.Code
	result  investigate.Result
	started chan struct{}
	release chan struct{}
}

func (f *fakeInvestigation) Run(_ context.Context, _ string, s investigate.Scope) (investigate.Result, protocol.Code) {
	f.mu.Lock()
	f.scopes = append(f.scopes, s)
	f.mu.Unlock()
	if f.started != nil {
		f.started <- struct{}{}
		<-f.release
	}
	return f.result, f.code
}

func investigateClient(t *testing.T, r *fakeInvestigation, kinds ...investigate.Kind) (*Client, *outbox) {
	t.Helper()
	cfg := policy.Config{Node: "host-a", StateDir: t.TempDir()}
	c := NewClient(cfg, nil, "test", facts.Host{}, &fakeChecker{}, log.New(io.Discard, "", 0))
	if r != nil {
		c.Investigations = &Investigations{runner: r, allowed: func(k investigate.Kind) bool { return slices.Contains(kinds, k) }}
	}
	out := &outbox{}
	c.setSender(out.send)
	return c, out
}

func investigateJob(scope string) protocol.Job {
	return protocol.Job{ID: "j1", Verb: protocol.VerbInvestigate, Scope: scope}
}

// The tool runs for a kind agent.yaml names; the result goes back with the job's code (ADR-0252).
func TestInvestigateJob(t *testing.T) {
	at := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	r := &fakeInvestigation{code: protocol.CodeOK, result: investigate.Result{Kind: investigate.KindEventLogs, Started: at,
		Detections: []investigate.Detection{{Rule: "Suspicious service", Level: "high", Count: 3}}}}
	c, out := investigateClient(t, r, investigate.KindEventLogs)
	if !slices.Contains(c.Verbs(), protocol.VerbInvestigate) {
		t.Fatalf("verbs %v", c.Verbs())
	}
	c.investigateJob(investigateJob("eventlogs:48"), out.send)
	st := out.final()
	if st.Code != protocol.CodeOK || st.Investigation == nil || len(st.Investigation.Detections) != 1 ||
		len(r.scopes) != 1 || r.scopes[0] != (investigate.Scope{Kind: investigate.KindEventLogs, Hours: 48}) {
		t.Fatalf("%+v %v", st, r.scopes)
	}
	r.code, r.result = protocol.CodePrecheckHashMismatch, investigate.Result{}
	c.investigateJob(investigateJob("eventlogs:1"), out.send)
	if st := out.final(); st.Code != protocol.CodePrecheckHashMismatch || st.Investigation != nil {
		t.Fatalf("refused by the runner: %+v", st)
	}
}

// Refused before any tool runs: no investigate section, a scope that is none, a kind agent.yaml does not name, and a
// second investigation while one runs.
func TestInvestigateRefusals(t *testing.T) {
	c, out := investigateClient(t, nil)
	if slices.Contains(c.Verbs(), protocol.VerbInvestigate) {
		t.Fatal("announced without a section")
	}
	c.investigateJob(investigateJob("webshells"), out.send)
	if st := out.final(); st.Code != protocol.CodeRejectedNotAllowed {
		t.Fatalf("without a section: %+v", st)
	}

	r := &fakeInvestigation{code: protocol.CodeOK, started: make(chan struct{}), release: make(chan struct{})}
	c, out = investigateClient(t, r, investigate.KindWebshells)
	for scope, want := range map[string]protocol.Code{"memory": protocol.CodeRejectedInvalidJob,
		"eventlogs:0": protocol.CodeRejectedInvalidJob, "traces": protocol.CodeRejectedNotAllowed} {
		c.investigateJob(investigateJob(scope), out.send)
		if st := out.final(); st.Code != want {
			t.Errorf("%s: %+v", scope, st)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.investigateJob(investigateJob("webshells"), func(any) error { return nil })
	}()
	<-r.started
	c.investigateJob(investigateJob("webshells"), out.send)
	if st := out.final(); st.Code != protocol.CodeRejectedBusy {
		t.Errorf("while one runs: %+v", st)
	}
	close(r.release)
	<-done
	if len(r.scopes) != 1 {
		t.Fatalf("ran %v", r.scopes)
	}
}

// The hello names the allowed kinds only to a hub that announced investigate.
func TestSummaryNamesInvestigations(t *testing.T) {
	cfg := policy.Config{Investigate: &investigate.Config{Webshells: &investigate.Webshells{}, Traces: &investigate.Traces{}}}
	if s := Summary(cfg); s.Investigate != nil {
		t.Fatalf("without the feature: %v", s.Investigate)
	}
	if s := Summary(cfg, wire.FeatureInvestigate); !slices.Equal(s.Investigate,
		[]investigate.Kind{investigate.KindWebshells, investigate.KindTraces}) {
		t.Fatalf("with the feature: %v", s.Investigate)
	}
	if s := Summary(policy.Config{}, wire.FeatureInvestigate); s.Investigate != nil {
		t.Fatalf("without a section: %v", s.Investigate)
	}
}

// A batch larger than the hub takes is halved until it fits; what is left out counts as dropped.
func TestEventsMessageFits(t *testing.T) {
	var b detection.Batch
	for range detection.MaxEventsPerMessage {
		b.Events = append(b.Events, detection.Event{Channel: "Security", ID: 4688, Time: time.Now(),
			Fields: map[string]string{"CommandLine": strings.Repeat("x", detection.MaxFieldLen)}})
	}
	b.Dropped = 7
	m := eventsMessage(b)
	raw, _ := json.Marshal(m)
	if len(raw) > wire.MaxEvents || len(m.Events) == 0 || len(m.Events)+m.Dropped != len(b.Events)+7 {
		t.Fatalf("%d bytes, %d events, %d dropped", len(raw), len(m.Events), m.Dropped)
	}
	if m := eventsMessage(detection.Batch{Dropped: detection.MaxDropped + 1}); m.Dropped != detection.MaxDropped {
		t.Fatalf("after a long time without a hub: %d dropped, the hub refuses more than %d", m.Dropped, detection.MaxDropped)
	}
	small := eventsMessage(detection.Batch{Events: b.Events[:3]})
	if len(small.Events) != 3 || small.Dropped != 0 || small.T != wire.TEvents {
		t.Fatalf("small batch %+v", small)
	}
}

// The reader cuts long values for a hub that did not announce that it takes them whole: it would refuse the message.
func TestEventsAskForWhatTheHubTakes(t *testing.T) {
	const short, script, long = detection.MaxFieldLen, detection.MaxScriptTextLen, detection.MaxLongFieldLen
	c, src := &Client{}, &fakeEventSource{}
	for _, h := range []struct {
		features []string
		want     detection.Limits
	}{
		{nil, detection.Limits{Script: short, Field: short}},
		{[]string{wire.FeatureDetection}, detection.Limits{Script: short, Field: short}},
		{[]string{wire.FeatureDetection, wire.FeatureScriptText}, detection.Limits{Script: script, Field: short}},
		{[]string{wire.FeatureDetection, wire.FeatureLongFields}, detection.Limits{Script: short, Field: long}},
		{[]string{wire.FeatureDetection, wire.FeatureScriptText, wire.FeatureLongFields}, detection.Limits{Script: script, Field: long}},
	} {
		c.setFeatures(h.features)
		if m := c.nextEvents(src); m.T != wire.TEvents || src.limits != h.want {
			t.Errorf("hub with %v: %+v, want %+v", h.features, src.limits, h.want)
		}
	}
}

// A hub without rules for the log of PowerShell 7 gets nothing of it: it would refuse the message for a long script.
func TestAnOlderHubGetsNothingOfPowerShell7(t *testing.T) {
	c, src := &Client{}, &fakeEventSource{batches: make(chan detection.Batch, 1)}
	older := []string{wire.FeatureDetection, wire.FeatureScriptText, wire.FeatureLongFields}
	for _, h := range []struct {
		features []string
		want     int
	}{{older, 1}, {append(slices.Clone(older), wire.FeaturePowerShell7), 2}} {
		c.setFeatures(h.features)
		src.batches <- detection.Batch{
			Events: []detection.Event{{Channel: detection.PowerShell7Channel, ID: 4104}, {Channel: detection.ScriptBlockChannel, ID: 4104}},
			Channels: []detection.Channel{{Name: detection.PowerShell7Channel, State: detection.ChannelOK},
				{Name: detection.ScriptBlockChannel, State: detection.ChannelOK}},
			Dropped: 3,
		}
		m := c.nextEvents(src)
		if len(m.Events) != h.want || len(m.Channels) != h.want || m.Dropped != 3 ||
			m.Events[h.want-1].Channel != detection.ScriptBlockChannel || m.Channels[h.want-1].Name != detection.ScriptBlockChannel {
			t.Errorf("hub with %v: %+v", h.features, m)
		}
	}
}

type fakeEventSource struct {
	batches chan detection.Batch
	limits  detection.Limits
}

func (f *fakeEventSource) Take(l detection.Limits) detection.Batch {
	f.limits = l
	select {
	case b := <-f.batches:
		return b
	default:
		return detection.Batch{}
	}
}

// Detection that is off starts no reader.
func TestDetectionOff(t *testing.T) {
	started := false
	if d := NewDetection(false, func(context.Context) EventSource { started = true; return &fakeEventSource{} }); d != nil || started {
		t.Fatal("started while off")
	}
}
