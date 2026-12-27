package hub

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// eventNames are the names of the events logged under node, oldest first.
func eventNames(t *testing.T, f *viewFixture, node string) []string {
	t.Helper()
	raw, _, err := f.srv.Events.Read(EventFilter{Node: node, Limit: MaxEventLimit})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, l := range raw {
		var e struct{ Event string }
		if err := json.Unmarshal(l, &e); err != nil {
			t.Fatal(err)
		}
		names = append(names, e.Event)
	}
	return names
}

// Over a real tunnel (ADR-0277): a host that waits for its approval is heard and nothing else. Whatever it sends - a
// final job status in bounds with a start of an install, its power state, a request to vouch for packages, a type the
// hub does not know - logs nothing under its name, changes nothing in the register and ends no connection. Its
// heartbeat is answered. Once it is approved, the same message counts on the same connection.
func TestAWaitingHostIsHeardAndNothingElse(t *testing.T) {
	f := newViewFixture(t)
	ts := httptest.NewServer(f.srv.Handler())
	t.Cleanup(ts.Close)
	waiting, fp := agentSession(t, f, ts, "waiting", false)
	before := eventNames(t, f, "waiting")
	saved, _ := f.srv.Reg.Get("waiting")

	started := f.now.Add(-time.Minute)
	status := wire.JobStatus{T: wire.TJobStatus, JobID: "j1", Code: protocol.CodeOK, InstallStarted: &started}
	for i := range 3 {
		at := started.Add(time.Duration(i) * time.Second) // each one would be a new line and a new save
		status.InstallStarted = &at
		for _, m := range []any{status,
			wire.Power{T: wire.TPower, State: wire.PowerSleeping},
			wire.Vet{T: wire.TVet, JobID: "j1", Ecosystem: "PyPI"},
			map[string]string{"t": "no_such_type"},
			wire.Heartbeat{T: wire.THeartbeat}} {
			if err := waiting.Send(m); err != nil {
				t.Fatal(err)
			}
		}
		// The hub reads in order: an answer to one of them would come before the heartbeat's.
		if typ, raw, err := waiting.Receive(5 * time.Second); err != nil || typ != wire.THeartbeat {
			t.Fatalf("a waiting host was answered with %q %s (%v), want its heartbeat alone", typ, raw, err)
		}
	}
	if after := eventNames(t, f, "waiting"); len(after) != len(before) {
		t.Errorf("events of a waiting host: %v, before %v", after, before)
	}
	if e, _ := f.srv.Reg.Get("waiting"); e.LastInstall != nil || e.Power != "" || e.State != wire.StatePendingApproval ||
		!e.FirstSeen.Equal(saved.FirstSeen) {
		t.Errorf("the register took something of a waiting host: %+v", e)
	}
	if online, _ := f.srv.Online("waiting"); !online {
		t.Error("the connection of the waiting host ended")
	}

	// Approved: the status is logged and its start of an install kept.
	if code := f.srv.Reg.Decide("waiting", wire.StateApproved, fp, f.now); code != AdminOK {
		t.Fatal(code)
	}
	sendHandled(t, waiting, status)
	if e, _ := f.srv.Reg.Get("waiting"); e.LastInstall == nil || !e.LastInstall.Equal(*status.InstallStarted) {
		t.Errorf("the approved host's start of an install was not kept: %+v", e.LastInstall)
	}
	if n := len(eventsOf(t, f, "job_status", "waiting")); n != 1 {
		t.Errorf("%d job_status events of the approved host", n)
	}
}

// The register keeps the start of an install only of an approved host (ADR-0277): for one that waits it writes nothing.
func TestTheRegisterKeepsNoInstallOfAWaitingHost(t *testing.T) {
	f := newViewFixture(t)
	fp := f.host(t, "waiting", nil, wire.PolicySummary{}, false)
	if err := f.srv.Reg.SetLastInstall("waiting", f.now, nil); err != nil {
		t.Fatal(err)
	}
	if e, _ := f.srv.Reg.Get("waiting"); e.LastInstall != nil {
		t.Errorf("kept for a waiting host: %v", e.LastInstall)
	}
	if code := f.srv.Reg.Decide("waiting", wire.StateApproved, fp, f.now); code != AdminOK {
		t.Fatal(code)
	}
	if err := f.srv.Reg.SetLastInstall("waiting", f.now, nil); err != nil {
		t.Fatal(err)
	}
	if e, _ := f.srv.Reg.Get("waiting"); e.LastInstall == nil {
		t.Error("not kept for an approved host")
	}
}

// A self-update that waits for the host's next agent is settled by that host alone (ADR-0277): another host that names
// the job's id in a final status settles nothing, also when it is approved.
func TestOnlyTheHostOfAJobSettlesItsWaitingSelfUpdate(t *testing.T) {
	f := newViewFixture(t)
	ts := httptest.NewServer(f.srv.Handler())
	t.Cleanup(ts.Close)
	alpha, _ := agentSession(t, f, ts, "alpha", true)
	other, _ := agentSession(t, f, ts, "other", true)
	waits := make(chan wire.JobStatus, 1)
	f.srv.mu.Lock()
	f.srv.successors[successor{"alpha", "j7"}] = waits
	f.srv.mu.Unlock()

	sendHandled(t, other, wire.JobStatus{T: wire.TJobStatus, JobID: "j7", Code: protocol.CodeOK})
	select {
	case st := <-waits:
		t.Fatalf("another host settled the job: %+v", st)
	default:
	}
	sendHandled(t, alpha, wire.JobStatus{T: wire.TJobStatus, JobID: "j7", Code: protocol.CodeFailedVerification})
	select {
	case st := <-waits:
		if st.Code != protocol.CodeFailedVerification {
			t.Errorf("settled with %q", st.Code)
		}
	default:
		t.Fatal("the job's own host did not settle it")
	}
}

// A field cannot take the place of an event's time, name or node (ADR-0277): a report names its sources itself, and a
// source called like one of them would otherwise leave a line no reader finds.
func TestAFieldTakesNoPlaceOfAnEventsTimeNameOrNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	at := time.Date(2026, 11, 4, 20, 0, 0, 0, time.UTC)
	e, err := OpenEvents(path, func() time.Time { return at }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	taken := map[string]any{"state": "ok"}
	e.Log("golf", "report", map[string]any{"time": taken, "event": taken, "node": taken, "apt": taken})
	e.Log("", "hub_started", map[string]any{"node": taken})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"apt":{"state":"ok"},"event":"report","node":"golf","time":"2026-11-04T20:00:00Z"}` + "\n" +
		`{"event":"hub_started","time":"2026-11-04T20:00:00Z"}` + "\n"
	if string(raw) != want {
		t.Errorf("got\n%swant\n%s", raw, want)
	}
	if lines, unreadable, err := e.Read(EventFilter{Node: "golf", Event: "report"}); err != nil || len(lines) != 1 ||
		unreadable != 0 {
		t.Errorf("the reader finds %d lines, %d unreadable, %v", len(lines), unreadable, err)
	}
}
