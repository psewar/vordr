package hub

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// A command that waits for the host's running run is decided again when its turn comes (ADR-0281): a client that lost
// its role or its approval while the command waited starts nothing, and the event says why. A client that kept both
// gets as far as before - here to a host that is not connected.
func TestAWaitingCommandStartsOnlyWhileItsClientMayStartIt(t *testing.T) {
	old := queueSettle
	queueSettle = 0
	defer func() { queueSettle = old }()
	for _, c := range []struct {
		name string
		lose func(f *viewFixture) AdminCode
		want AdminCode
	}{
		{"role", func(f *viewFixture) AdminCode { return f.srv.Clients.SetRole("bravo", RoleObserve) }, AdminRoleForbids},
		{"forgotten", func(f *viewFixture) AdminCode { return f.srv.Clients.Forget("bravo") }, AdminClientNotApproved},
		{"kept", func(*viewFixture) AdminCode { return AdminOK }, AdminNotConnected},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, sess := queueFixture(t)
			defer f.srv.Close(context.Background())
			res := f.srv.haCommand(sess, wire.Command{T: wire.TCommand, RequestID: "r1", Node: "h", Command: "install"})
			if res.Code != string(AdminOK) || len(f.srv.Queued("h")) != 1 {
				t.Fatalf("not waiting: %+v, queued %v", res, f.srv.Queued("h"))
			}
			if code := c.lose(f); code != AdminOK {
				t.Fatal(code)
			}
			fin := f.now
			if err := f.srv.Reg.SetRun("h", Run{JobID: "j1", Verb: protocol.VerbAgentUpdate, Code: protocol.CodeOK,
				Started: f.now, Finished: &fin}); err != nil {
				t.Fatal(err)
			}
			f.srv.dispatchNext("h")
			deadline := time.Now().Add(5 * time.Second)
			for len(eventsOf(t, f, "queued_job_started", "h")) == 0 {
				if time.Now().After(deadline) {
					t.Fatal("the waiting command was never decided")
				}
				time.Sleep(5 * time.Millisecond)
			}
			if e := eventOf(t, f, "queued_job_started", "h"); e["code"] != string(c.want) || e["by"] != ByHA("bravo") {
				t.Errorf("decided as %v, want %s", e, c.want)
			}
			if e, _ := f.srv.Reg.Get("h"); e.LastRun == nil || e.LastRun.JobID != "j1" {
				t.Errorf("a run was started: %+v", e.LastRun)
			}
		})
	}
}

// The longest command each scope takes is within maxCommandLen and is answered with a code over the real /v1/ha: the
// hub knows no such package, copy or service, and says so. Only a command no scope could take ends the connection.
func TestTheLongestCommandsAreAnswered(t *testing.T) {
	f := newViewFixture(t)
	f.host(t, "h", []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall, protocol.VerbRemove}, wire.PolicySummary{}, true)
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())
	c, _ := dialHA(t, ts.URL, "ha", adminClient(t, f, "ha", RoleAdmin))

	long := func(n int) string { return strings.Repeat("a", n) }
	for command, scope := range map[string]string{
		"install_pkg:" + long(32) + "/@" + long(100) + "/" + long(214): "pkg:" + long(32) + "/@" + long(100) + "/" + long(214),
		"remove_older:" + long(128) + "/" + long(64):                   "older:" + long(128) + "/" + long(64),
		"install_image:" + long(56) + "/" + long(56):                   "image:" + long(56) + "/" + long(56),
		"refresh_deps:" + long(32):                                     "deps:" + long(32),
		"install_app:" + long(32):                                      "app:" + long(32),
	} {
		if _, ok := protocol.ParseScope(scope); !ok || len(command) > maxCommandLen {
			t.Fatalf("%.20s…: %d bytes, a scope %v", command, len(command), ok)
		}
		// One byte more is no scope any more: these are the longest.
		if _, ok := protocol.ParseScope(scope + "a"); ok {
			t.Fatalf("%.20s…: not the longest", command)
		}
		c.send(wire.Command{T: wire.TCommand, RequestID: "r1", Node: "h", Command: command})
		var res wire.CommandResult
		if !c.next(wire.TCommandResult, &res) {
			t.Fatalf("%.20s… (%d bytes) ended the connection", command, len(command))
		}
		if res.Code == "" || res.Code == string(AdminOK) || res.Code == string(AdminBadRequest) {
			t.Errorf("%.20s…: %+v", command, res)
		}
	}
	if violations := eventLines(t, f, "ha_protocol_violation"); len(violations) != 0 {
		t.Fatalf("violations: %v", violations)
	}

	c.send(wire.Command{T: wire.TCommand, RequestID: "r2", Node: "h", Command: "install_pkg:" + long(maxCommandLen)})
	var res wire.CommandResult
	if c.next(wire.TCommandResult, &res) {
		t.Fatalf("a command above the bound was answered: %+v", res)
	}
}
