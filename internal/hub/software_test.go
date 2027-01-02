package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/software"
	"github.com/psewar/vordr/internal/wire"
)

// hostSoftware: a container that runs and a service that does not.
func hostSoftware(at time.Time, problem bool) software.Report {
	return software.Report{ReadAt: at, Kinds: []software.Kind{software.KindContainer, software.KindService}, Problem: problem,
		Entries: []software.Entry{
			{Kind: software.KindService, Name: "worker", State: software.StateFailed, Start: software.StartAuto, Down: true},
			{Kind: software.KindContainer, Name: "shop-web-1", Project: "shop", Service: "web", Image: "app:1",
				State: software.StateRunning, Health: software.HealthHealthy, Since: at, Start: software.StartAuto}}}
}

func softwareFixture(t *testing.T) (*viewFixture, string) {
	t.Helper()
	f := newViewFixture(t)
	dir := t.TempDir()
	s, err := NewHostSoftware(dir, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Software = s
	return f, dir
}

func TestBoundSoftware(t *testing.T) {
	long := strings.Repeat("x", software.MaxTextLen+1)
	for name, change := range map[string]func(*software.Report){
		"entries":               func(r *software.Report) { r.Entries = make([]software.Entry, software.MaxEntries+1) },
		"kinds":                 func(r *software.Report) { r.Kinds = append(r.Kinds, "Not A Key") },
		"unread[].reason":       func(r *software.Report) { r.Unread = []software.Unread{{Kind: "container", Reason: "Error: x"}} },
		"entries[].name":        func(r *software.Report) { r.Entries[0].Name = "" },
		"entries[].description": func(r *software.Report) { r.Entries[0].Description = "a\x1b[2J" },
		"entries[].image":       func(r *software.Report) { r.Entries[1].Image = long },
		"entries[].project":     func(r *software.Report) { r.Entries[1].Project = long },
		"entries[].service":     func(r *software.Report) { r.Entries[1].Service = long },
		"entries[].kind":        func(r *software.Report) { r.Entries[0].Kind = "" },
		"entries[].state":       func(r *software.Report) { r.Entries[0].State = "<b>" },
		"entries[].health":      func(r *software.Report) { r.Entries[0].Health = "a b" },
		"entries[].start":       func(r *software.Report) { r.Entries[0].Start = "" },
	} {
		r := hostSoftware(time.Now(), false)
		change(&r)
		if o := boundSoftware(&r); o.taken() || o.notTaken()[name] == "" {
			t.Errorf("%s: %v", name, o.notTaken())
		}
	}
	newer := hostSoftware(time.Now(), false)
	newer.Entries[0].State = "hibernating"
	if o := boundSoftware(&newer); !o.taken() {
		t.Errorf("a state of a newer agent: %v", o.notTaken())
	}
}

// Over the tunnel: an approved host's report reaches its view and survives a restart of the hub; one out of a bound is
// refused whole and the last one stays. The event log names no software. Forgetting the host drops it.
func TestSoftwareThroughTheHub(t *testing.T) {
	f, dir := softwareFixture(t)
	if !slices.Contains(f.srv.features(), wire.FeatureSoftware) {
		t.Fatalf("features %v", f.srv.features())
	}
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())
	conn, fp := agentSession(t, f, ts, "web", false)
	sent := wire.Software{T: wire.TSoftware, Report: hostSoftware(f.now, false)}
	sendHandled(t, conn, sent)
	if f.srv.Software.View("web") != nil {
		t.Fatal("kept for a host nobody approved")
	}
	if code := f.srv.Reg.Decide("web", wire.StateApproved, fp, f.now); code != AdminOK {
		t.Fatal(code)
	}
	sendHandled(t, conn, sent)
	if v := f.view(t, "web", f.now); v.Software == nil || v.Software.Down() != 1 || v.Problem != nil {
		t.Fatalf("view %+v, problem %+v", v.Software, v.Problem)
	}
	event := eventOf(t, f, "software", "web")
	if fmt.Sprint(event["down"]) != "1" || strings.Contains(fmt.Sprint(event), "worker") {
		t.Fatalf("event: %v", event)
	}

	big, bad := hostSoftware(f.now, false), hostSoftware(f.now, false)
	big.Entries[0].Description = strings.Repeat("x", wire.MaxSoftware)
	bad.Entries = append(bad.Entries, software.Entry{Kind: "container"})
	sendHandled(t, conn, wire.Software{T: wire.TSoftware, Report: big}, wire.Software{T: wire.TSoftware, Report: bad})
	if got := eventOf(t, f, "software_refused", "web"); fmt.Sprint(got["fields"]) != "map[software:too_long]" {
		t.Fatalf("refused: %v", got)
	}
	if got := f.srv.Software.View("web"); len(got.Entries) != 2 {
		t.Fatalf("after the refusals: %+v", got)
	}

	sent.Problem = true
	sendHandled(t, conn, sent)
	if v := f.view(t, "web", f.now); v.Problem == nil || !slices.Equal(v.Problem.Reasons, []string{ReasonSoftwareNotRunning}) {
		t.Fatalf("problem where agent.yaml asks for it: %+v", v.Problem)
	}

	again, err := NewHostSoftware(dir, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(f.srv.Software.View("web"))
	after, _ := json.Marshal(again.View("web"))
	if string(before) != string(after) || string(before) == "null" {
		t.Fatalf("after a restart:\n%s\n%s", before, after)
	}
	if r := f.srv.Admin(AdminRequest{Cmd: "forget", Node: "web"}); r.Code != AdminOK {
		t.Fatal(r.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "software", "web.json")); !os.IsNotExist(err) || f.srv.Software.View("web") != nil {
		t.Fatalf("kept after forget: %v", err)
	}
}

// Of a host that is not connected nobody knows what runs: the last report stays in view and makes no problem.
func TestSoftwareOfAHostThatIsAway(t *testing.T) {
	f, _ := softwareFixture(t)
	if err := f.srv.Software.Set("echo", hostSoftware(f.now, true)); err != nil {
		t.Fatal(err)
	}
	e, ok := f.srv.Reg.Get("echo")
	if !ok {
		e = Entry{Node: "echo", State: wire.StateApproved}
	}
	v := f.srv.HostView(e, f.now)
	if v.Software == nil || v.Online {
		t.Fatalf("%+v", v.Software)
	}
	if v.Problem != nil && slices.Contains(v.Problem.Reasons, ReasonSoftwareNotRunning) {
		t.Fatalf("problem %+v", v.Problem)
	}
}

func TestStoredSoftwareIsBounded(t *testing.T) {
	dir := t.TempDir()
	bad := hostSoftware(time.Now(), false)
	bad.Entries[0].Name = ""
	good, _ := json.Marshal(hostSoftware(time.Now(), false))
	outOf, _ := json.Marshal(bad)
	if err := os.MkdirAll(filepath.Join(dir, "software"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"good": good, "bad": outOf, "broken": []byte("{"), "Not A Node": good} {
		if err := os.WriteFile(filepath.Join(dir, "software", name+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var logged strings.Builder
	s, err := NewHostSoftware(dir, log.New(&logged, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if s.View("good") == nil || len(s.hosts) != 1 || strings.Count(logged.String(), "left out") != 3 {
		t.Fatalf("loaded %v: %s", s.hosts, logged.String())
	}
}

func TestSoftwareWithoutTheFeature(t *testing.T) {
	f := newViewFixture(t)
	if slices.Contains(f.srv.features(), wire.FeatureSoftware) {
		t.Fatal("announced without a store")
	}
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())
	conn, _ := agentSession(t, f, ts, "web", true)
	if err := conn.Send(wire.Software{T: wire.TSoftware, Report: hostSoftware(f.now, false)}); err != nil {
		t.Fatal(err)
	}
	for {
		if _, _, err := conn.Receive(5 * time.Second); err != nil {
			break // the hub ended the connection
		}
	}
	if got := eventOf(t, f, "protocol_violation", "web"); got["type"] != wire.TSoftware {
		t.Fatalf("event: %v", got)
	}
}
