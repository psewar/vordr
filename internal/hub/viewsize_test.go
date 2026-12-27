package hub

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/wire"
)

// loudReboot is a reboot signal at the bounds the hub takes it within (maxNames names of nearly maxNameLen): the view
// of a host that reports it is about a megabyte.
func loudReboot() *source.Reboot {
	names := make([]string, maxNames)
	for i := range names {
		names[i] = fmt.Sprintf("%04d-%s", i, strings.Repeat("n", maxNameLen-5))
	}
	return &source.Reboot{Required: true, Reason: "packages", Checked: []string{"reboot_required_file"}, Packages: names}
}

// snapshotOf logs name in on the real /v1/ha and returns the snapshot as the hub sent it, and its bytes.
func snapshotOf(t *testing.T, url, name string, priv ed25519.PrivateKey) (wire.Snapshot, int) {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(url, "http")+wire.HAPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.Close() })
	var ch wire.Challenge
	if err := ws.ReadJSON(&ch); err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if err := ws.WriteJSON(wire.HAHello{T: wire.THello, Role: wire.RoleHA, Name: name, PublicKey: pub,
		IntegrationVersion: "0.1", Protocol: wire.HAProtocol,
		Signature: ed25519.Sign(priv, wire.HAHelloSigned(ch.Nonce, name, pub))}); err != nil {
		t.Fatal(err)
	}
	for {
		ws.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, raw, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("no snapshot: %v", err)
		}
		var typ wire.Type
		if json.Unmarshal(raw, &typ) != nil || typ.T != wire.TSnapshot {
			continue
		}
		var snap wire.Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		return snap, len(raw)
	}
}

// Over the real endpoints (ADR-0278): hosts whose reports are within every bound of a message, and whose views
// together are larger than a client reads, cost no other host its view. The snapshot fits one message, each loud
// host's view says who the host is, what it may be asked to do and that it is too large, the quiet host's view is
// whole, and the event log names each cut once.
func TestHostsAtTheirBoundsCostNoOtherHostItsView(t *testing.T) {
	f := newViewFixture(t)
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())

	quiet, _ := agentSession(t, f, ts, "quiet", true)
	sendHandled(t, quiet, aptReport(f.now, 2, 1, nil))
	loud := []string{"loud-1", "loud-2", "loud-3", "loud-4", "loud-5"}
	for _, node := range loud {
		conn, _ := agentSession(t, f, ts, node, true)
		sendHandled(t, conn, aptReport(f.now, 1, 0, loudReboot()))
		if e, _ := f.srv.Reg.Get(node); e.LastReport == nil || len(e.LastReport.Reboot.Packages) != maxNames {
			t.Fatalf("%s: the report is within the bounds of a message and was not kept whole", node)
		}
	}

	snap, size := snapshotOf(t, ts.URL, "ha", adminClient(t, f, "ha", RoleOperate))
	if size > wire.MaxMessage {
		t.Fatalf("the snapshot has %d bytes, a client reads %d", size, wire.MaxMessage)
	}
	if len(snap.Hosts) != 1+len(loud) {
		t.Fatalf("hosts: %d", len(snap.Hosts))
	}
	for _, h := range snap.Hosts {
		raw, _ := json.Marshal(h)
		if len(raw) > wire.MaxHostView {
			t.Errorf("%s: a view of %d bytes", h.Node, len(raw))
		}
		if h.Node == "quiet" {
			if h.Problem != nil || h.LastReport == nil || h.Pending == nil || *h.Pending != 2 || h.System == nil {
				t.Errorf("the quiet host's view is not whole: %s", raw)
			}
			continue
		}
		if h.Problem == nil || h.Problem.Reason != ReasonViewTooLarge || h.LastReport != nil || h.Pending != nil ||
			h.Reboot.Required != nil || len(h.Reboot.Packages) != 0 || !h.Online || h.Device.Name != "Vördr "+h.Node {
			t.Errorf("%s: %s", h.Node, raw)
		}
	}
	for _, node := range loud {
		e := eventOf(t, f, "host_view_cut", node)
		if e["cut"] != cutReduced || e["limit"] != float64(wire.MaxHostView) || e["bytes"].(float64) < 1<<20 {
			t.Errorf("%s: %v", node, e)
		}
	}
	if cut := eventsOf(t, f, "host_view_cut", "quiet"); len(cut) != 0 {
		t.Errorf("quiet: %v", cut)
	}
	// What the host reports stays the hub's to judge by: the cut is of the view, not of the register.
	if v := f.view(t, "loud-1", f.now); v.Problem != nil || len(v.Reboot.Packages) != maxNames {
		t.Errorf("the hub's own view: %+v", v.Problem)
	}
}

func viewOf(node string, bytes int) wire.HostView {
	at := time.Unix(1_700_000_000, 0).UTC()
	return wire.HostView{Node: node, Device: wire.DeviceView{Name: "Vördr " + node, Model: "TestOS 1"}, Online: true,
		LastReport: &at, Reboot: wire.RebootView{Checked: []string{"kernel"}, Packages: []string{strings.Repeat("p", bytes)}},
		Capabilities: wire.Capabilities{Check: true, Reboot: true, Apps: []wire.AppInfo{{ID: "app", Name: "App"}}},
		Problem:      &wire.ProblemView{Reason: ReasonStale, Reasons: []string{ReasonStale}},
		LastRun: &wire.RunView{State: string(protocol.CodeOK), JobID: "j1", Verb: protocol.VerbInstall, Scope: "all",
			By: "admin", LogExcerpt: "excerpt", Started: at, Finished: &at}}
}

// fitViews: a view within its bound is sent as it is. One above it keeps who the host is, its capabilities and its
// run, and names the problem first, before the reasons it had. Views that are too large only together lose the
// largest first, as few as it takes, the same ones each time; and when even bare views are too many for a message,
// fitViews says so.
func TestViewsFitTheirBoundAndOneMessage(t *testing.T) {
	const perHost, message = 100 << 10, 1 << 20
	views := map[string]wire.HostView{"small": viewOf("small", 100), "large": viewOf("large", perHost)}
	sent, fits := fitViews(views, 1000, perHost, message)
	if !fits || sent["small"].cut != cutNone || sent["small"].json != mustJSON(views["small"]) {
		t.Fatalf("small: %+v", sent["small"])
	}
	large := sent["large"]
	if large.cut != cutReduced || large.full <= perHost || len(large.json) > perHost || large.json != mustJSON(large.view) {
		t.Fatalf("large: cut %q, %d of %d bytes", large.cut, len(large.json), large.full)
	}
	v := large.view
	if v.LastReport != nil || len(v.Reboot.Packages) != 0 || v.Reboot.Checked == nil || !v.Online ||
		v.Device != views["large"].Device || !v.Capabilities.Reboot || len(v.Capabilities.Apps) != 1 ||
		v.LastRun == nil || v.LastRun.JobID != "j1" || v.LastRun.State != string(protocol.CodeOK) ||
		v.LastRun.LogExcerpt != "" || v.Problem.Reason != ReasonViewTooLarge ||
		!slices.Equal(v.Problem.Reasons, []string{ReasonViewTooLarge, ReasonStale}) {
		t.Errorf("reduced: %s", large.json)
	}

	// Twenty views of 80 KiB are 1.6 MiB: nine have to go for a message of 1 MiB, the frame and the hub's view. The
	// larger ones go first, among equal ones the first by name.
	views = map[string]wire.HostView{"small": viewOf("small", 100)}
	for i := range 20 {
		views[fmt.Sprintf("host-%02d", i)] = viewOf(fmt.Sprintf("host-%02d", i), 80<<10+i%2)
	}
	var cut []string
	for range 3 {
		sent, fits = fitViews(views, 1000, perHost, message)
		total, now := 1000+snapshotFrame, []string{}
		for node, sv := range sent {
			total += len(sv.json) + 1
			if sv.cut != cutNone {
				now = append(now, node)
			}
		}
		slices.Sort(now)
		if !fits || total > message || sent["small"].cut != cutNone {
			t.Fatalf("fits %v with %d bytes, cut %v", fits, total, now)
		}
		if cut != nil && !slices.Equal(cut, now) {
			t.Fatalf("the same views, another cut: %v, then %v", cut, now)
		}
		cut = now
	}
	if want := []string{"host-01", "host-03", "host-05", "host-07", "host-09", "host-11", "host-13", "host-15",
		"host-17"}; !slices.Equal(cut, want) {
		t.Errorf("cut %v, want %v", cut, want)
	}

	// Capabilities alone above the bound: the bare view, which holds nothing but checked names.
	huge := viewOf("huge", 100)
	huge.Capabilities.PackageUpdates = []string{strings.Repeat("l", perHost)}
	sent, fits = fitViews(map[string]wire.HostView{"huge": huge}, 1000, perHost, message)
	if b := sent["huge"]; !fits || b.cut != cutBare || len(b.view.Capabilities.PackageUpdates) != 0 ||
		b.view.Device != (wire.DeviceView{Name: "Vördr huge"}) || b.view.LastRun.JobID != "j1" || b.view.LastRun.By != "" ||
		!slices.Equal(b.view.Problem.Reasons, []string{ReasonViewTooLarge}) {
		t.Errorf("bare: %+v", sent["huge"])
	}

	// More hosts than a message holds bare views of.
	sent, fits = fitViews(views, 1000, perHost, snapshotFrame+2000)
	if fits {
		t.Error("21 views in a message of 2000 bytes")
	}
	for node, sv := range sent {
		if sv.cut != cutBare {
			t.Errorf("%s: cut %q", node, sv.cut)
		}
	}
}
