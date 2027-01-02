package agent

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hub"
	"github.com/psewar/vordr/internal/software"
	"github.com/psewar/vordr/internal/wire"
)

// fakeLooks stands in for the host: one container in the state set last.
type fakeLooks struct {
	mu    sync.Mutex
	n     int
	state software.State
}

func (f *fakeLooks) look(context.Context) software.Look {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return software.Look{software.KindContainer: {Entries: map[string]software.Entry{"web": {Kind: software.KindContainer,
		Name: "web", State: f.state, Start: software.StartAuto, Down: f.state != software.StateRunning}}}}
}

func (f *fakeLooks) set(s software.State) {
	f.mu.Lock()
	f.state = s
	f.mu.Unlock()
}

func (f *fakeLooks) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

func softwareClient(t *testing.T, h *testHub, node string) (*Client, *fakeLooks) {
	t.Helper()
	fake := &fakeLooks{state: software.StateRunning}
	c := h.client(t, node, &fakeChecker{})
	c.Software = newSoftware(software.Config{Containers: true, Problem: true}, fake.look, 20*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go c.Run(ctx)
	waitFor(t, "pending", func() bool { return state(h.reg, node) == wire.StatePendingApproval })
	return c, fake
}

// A change reaches the hub between two checks. While nothing changes, nothing is sent; before the approval nothing is
// even read.
func TestSoftwareReachesTheHub(t *testing.T) {
	h := startHub(t, 5)
	store, err := hub.NewHostSoftware(t.TempDir(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.Software = store
	c, fake := softwareClient(t, h, "echo")
	time.Sleep(100 * time.Millisecond)
	if n := fake.calls(); n != 0 {
		t.Fatalf("looked %d times before approval", n)
	}
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "echo", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "the first report", func() bool { return store.View("echo") != nil })
	first, looks := store.View("echo"), fake.calls()
	if first.Down() != 0 || len(first.Entries) != 1 {
		t.Fatalf("%+v", first)
	}
	waitFor(t, "more looks", func() bool { return fake.calls() > looks+5 })
	if store.View("echo") != first {
		t.Fatal("sent again although nothing changed")
	}
	fake.set(software.StateExited)
	waitFor(t, "the change", func() bool { return store.View("echo").Down() == 1 })
	e, _ := h.reg.Get("echo")
	if p := h.srv.HostView(e, time.Now()).Problem; p == nil || p.Reason != hub.ReasonSoftwareNotRunning {
		t.Fatalf("problem %+v", p)
	}
}

func TestNoSoftwareToAnOlderHub(t *testing.T) {
	h := startHub(t, 5)
	c, fake := softwareClient(t, h, "golf")
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "golf", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "first report", func() bool { e, _ := h.reg.Get("golf"); return e.LastReport != nil })
	time.Sleep(100 * time.Millisecond)
	if n := fake.calls(); n != 0 {
		t.Fatalf("looked %d times for a hub without the feature", n)
	}
	if online, _ := h.srv.Online("golf"); !online {
		t.Fatal("connection dropped")
	}
}

func TestSoftwareMessageFits(t *testing.T) {
	r := software.Report{Kinds: []software.Kind{software.KindContainer}}
	long := make([]byte, software.MaxTextLen)
	for i := range long {
		long[i] = 'x'
	}
	for i := range software.MaxEntries {
		r.Entries = append(r.Entries, software.Entry{Kind: software.KindContainer, Name: fmt.Sprintf("c%d", i), Image: string(long)})
	}
	msg := softwareMessage(r)
	if !msg.Cut || len(msg.Entries) == 0 || len(msg.Entries) >= wire.MaxSoftware/software.MaxTextLen || len(r.Entries) != software.MaxEntries {
		t.Fatalf("%d entries, cut %v", len(msg.Entries), msg.Cut)
	}
}
