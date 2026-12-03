package hub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// What the hub holds of a findings message and of a view, whoever sends what.

// A findings list is decoded only for a client that may hand one in, for an approved host, and never beyond
// MaxSecurityFindings findings: decoded whole, a message of 4 MiB of empty findings is some hundred MiB at the hub, and
// any client that holds a key reaches the loop while it waits for approval.
func TestAFindingsMessageIsNotHeldBeyondItsBound(t *testing.T) {
	f, _ := securityFixture(t)
	f.host(t, "win", nil, wire.PolicySummary{}, true)
	if err := f.srv.Security.SetInventory("win", winInventory()); err != nil {
		t.Fatal(err)
	}
	operate := adminClient(t, f, "cockpit", RoleOperate)
	observe := adminClient(t, f, "viewer", RoleObserve)
	_, pending, _ := ed25519.GenerateKey(rand.Reader)
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())

	var b bytes.Buffer
	b.WriteString(`{"t":"findings","request_id":"c3-1","node":"win","findings":[{}`)
	for b.Len() < wire.MaxMessage-16 {
		b.WriteString(`,{}`)
	}
	b.WriteString(`]}`)
	for _, c := range []struct {
		name string
		key  ed25519.PrivateKey
		want AdminCode
	}{
		{"pending", pending, AdminClientNotApproved},
		{"viewer", observe, AdminRoleForbids},
		{"cockpit", operate, AdminBadRequest},
	} {
		conn, _ := dialHA(t, ts.URL, c.name, c.key)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if err := conn.ws.WriteMessage(websocket.TextMessage, b.Bytes()); err != nil {
			t.Fatal(err)
		}
		var res wire.FindingsResult
		ok := conn.next(wire.TFindingsResult, &res)
		runtime.ReadMemStats(&after)
		// Reading the message and keeping it raw is about 3 times its size; decoded whole it was over 800 MiB.
		if alloc := after.TotalAlloc - before.TotalAlloc; !ok || res.Code != string(c.want) || alloc > 64<<20 {
			t.Errorf("%s: answered %v, %q, %d MiB allocated", c.name, ok, res.Code, alloc>>20)
		}
	}
	if v := f.srv.Security.View("win"); v != nil {
		t.Fatalf("a refused list was kept: %+v", v)
	}
}

// decodeFindings takes MaxSecurityFindings findings and stops at the next one; absent or null is the empty list, and
// anything but a list of findings is an error.
func TestDecodeFindingsStopsAtItsBound(t *testing.T) {
	list := func(n int) json.RawMessage {
		return json.RawMessage("[" + strings.TrimSuffix(strings.Repeat(`{"software":"tool","version":"1.0"},`, n), ",") + "]")
	}
	if got, tooMany, err := decodeFindings(list(wire.MaxSecurityFindings)); err != nil || tooMany ||
		len(got) != wire.MaxSecurityFindings || got[0].Software != "tool" {
		t.Fatalf("at the bound: %d, %v, %v", len(got), tooMany, err)
	}
	if got, tooMany, err := decodeFindings(list(wire.MaxSecurityFindings + 1)); err != nil || !tooMany || got != nil {
		t.Fatalf("beyond the bound: %d, %v, %v", len(got), tooMany, err)
	}
	for _, empty := range []string{"", "null", "[]"} {
		if got, tooMany, err := decodeFindings(json.RawMessage(empty)); err != nil || tooMany || len(got) != 0 {
			t.Fatalf("%q: %d, %v, %v", empty, len(got), tooMany, err)
		}
	}
	for _, bad := range []string{`"not a list"`, `{}`, `[1]`, `[{"paths":"x"}]`} {
		if _, _, err := decodeFindings(json.RawMessage(bad)); err == nil {
			t.Fatalf("%s: decoded", bad)
		}
	}
}

// A check of a list against an inventory takes seconds at the bounds (500 findings of 32 paths each through thousands of
// products); meanwhile the views of the other hosts do not wait, and a check that ends after a newer one is dropped.
func TestALongCheckHoldsNoOtherView(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	sec, err := NewSecurityFindings(dir, func() time.Time { return now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"win", "other"} {
		if err := sec.SetInventory(node, winInventory()); err != nil {
			t.Fatal(err)
		}
		if err := sec.SetList(node, winList()); err != nil {
			t.Fatal(err)
		}
	}
	started, release := make(chan struct{}), make(chan struct{})
	match := matchFindings
	t.Cleanup(func() { matchFindings = match })
	matchFindings = func(in secinv.Inventory, list []secinv.Finding, at time.Time) []secinv.FindingCheck {
		if len(list) == 1 { // the slow one
			close(started)
			<-release
		}
		return match(in, list, at)
	}
	slow := make(chan error)
	go func() { slow <- sec.SetList("win", winList()[:1]) }()
	<-started
	seen := make(chan *wire.SecurityFindingsView)
	go func() { seen <- sec.View("other") }()
	select {
	case v := <-seen:
		if v == nil || len(v.Findings) != len(winList()) {
			t.Fatalf("other: %+v", v)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the view of another host waited for the check")
	}
	// A newer list while the slow check runs: its view stays, the slow one's is dropped.
	if err := sec.SetList("win", winList()[:2]); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-slow; err != nil {
		t.Fatal(err)
	}
	if v := sec.View("win"); v == nil || len(v.Findings) != 2 {
		t.Fatalf("win: %+v", v)
	}
}

// The runtimes come from the agent and can alone be larger than a view may be: they go last, after the findings.
func TestASecurityViewWithLargeRuntimesStaysWithinItsSize(t *testing.T) {
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	in := winInventory()
	in.Dotnet.Runtimes = nil
	for i := range wire.MaxSecurityRuntimes {
		users := make([]string, wire.MaxSecurityRuntimeUsers)
		for k := range users {
			users[k] = fmt.Sprintf("%d %s", k, strings.Repeat("u", maxPathLen-8))
		}
		in.Dotnet.Runtimes = append(in.Dotnet.Runtimes, secinv.Runtime{Name: "Microsoft.NETCore.App",
			Version: fmt.Sprintf("8.0.%d", i), Architecture: "x64", Path: fmt.Sprintf("%s8.0.%d", dotnetShared, i),
			UsedBy: users, LoadedBy: users, Assessment: secinv.AssessInUse, Support: secinv.SupportEnded})
	}
	if o := boundSystemInventory(&in); !o.taken() {
		t.Fatalf("the inventory is within its bounds: %v", o.notTaken())
	}
	h := &securityHost{Inventory: &in, InventoryAt: &now, List: winList(), ListAt: &now}
	v := securityView(h, now)
	raw, _ := json.Marshal(v)
	if len(raw) > wire.MaxSecurityFindingsBytes || !v.Cut || len(v.Runtimes) == wire.MaxSecurityRuntimes {
		t.Fatalf("%d bytes, cut %v, %d runtimes", len(raw), v.Cut, len(v.Runtimes))
	}
	if c := v.Counts; c.Present+c.Fixed+c.NotFound+c.Unknown != len(winList()) {
		t.Fatalf("counts %+v", c)
	}
}
