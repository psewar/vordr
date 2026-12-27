package winget

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/source"
)

// fakeSession answers in a user's session: the list script with the next of its lists, the upgrade script with lines.
type fakeSession struct {
	lists    []runner.Result
	lines    []string
	upgrades []string // the upgrade scripts it was given
	closed   int
}

func (f *fakeSession) Lines(_ context.Context, onLine func(string), _ string, args ...string) runner.Result {
	script := args[len(args)-1]
	if strings.HasPrefix(script, "$VordrIds") {
		f.upgrades = append(f.upgrades, strings.SplitN(script, "\n", 2)[0])
		for _, l := range f.lines {
			onLine(l)
		}
		return runner.Result{Stdout: []byte(strings.Join(f.lines, "\n"))}
	}
	if len(f.lists) == 0 {
		return runner.Result{ExitCode: 1}
	}
	r := f.lists[0]
	f.lists = f.lists[1:]
	return r
}

func withSessions(w *Winget, sessions ...*fakeSession) {
	asService(w)
	w.Sessions = func() []Session {
		var out []Session
		for _, f := range sessions {
			out = append(out, Session{Lines: f, Close: func() { f.closed++ }})
		}
		return out
	}
}

func msix(id, installed, available string) string {
	return fmt.Sprintf(`{"id":%q,"installed":%q,"available":%q,"source":"winget","msix":true}`, id, installed, available)
}

func userList(packages ...string) runner.Result {
	return out(`{"status":"ok","packages":[` + strings.Join(packages, ",") + `]}`)
}

func names(rep source.Report) []string {
	var ids []string
	for _, p := range rep.Packages {
		ids = append(ids, p.Name)
	}
	return ids
}

const nodeOnly = `{"status":"ok","packages":[{"id":"OpenJS.NodeJS.LTS","installed":"20.11.1","available":"22.2.0","source":"winget"}]}`

// What the signed-in user can update is pending, and the service no longer names it as out of reach (ADR-0276).
func TestCheckAsksTheUsersSessions(t *testing.T) {
	a := &fakeSession{lists: []runner.Result{userList(msix("jqlang.jq", "1.7.0", "1.7.1"), msix("Example.Terminal", "1.0", "2.0"))}}
	b := &fakeSession{lists: []runner.Result{userList(msix("example.terminal", "1.1", "2.0"))}}
	w, _, _ := newWinget(true, out(withMSIX))
	withSessions(w, a, b)
	w.Held = map[string]string{"example.terminal": "stays"}
	rep := w.Check(context.Background())
	if want := []string{"OpenJS.NodeJS.LTS", "jqlang.jq", "Example.Terminal"}; !slices.Equal(names(rep), want) || rep.Pending != 3 {
		t.Fatalf("pending %v, want %v", names(rep), want)
	}
	if rep.Facts[FactUserSession] != SessionAnswered || rep.Facts[FactMSIXNotByService] != "" {
		t.Errorf("facts: %v", rep.Facts)
	}
	if p := rep.Packages[2]; !p.KeptBack || p.Hold != "stays" || rep.KeptBack != 1 {
		t.Errorf("the hold does not count in a session: %+v", p)
	}
	if a.closed != 1 || b.closed != 1 {
		t.Errorf("sessions closed %d and %d times", a.closed, b.closed)
	}
}

// Whether somebody was there and answered is a fact of its own, and no answer fails nothing the service does itself.
func TestTheStateOfTheSessionsIsAFact(t *testing.T) {
	for name, c := range map[string]struct {
		sessions []*fakeSession
		want     string
	}{
		"nobody signed in": {nil, SessionNone},
		"exit code":        {[]*fakeSession{{}}, SessionNoAnswer},
		"not started":      {[]*fakeSession{{lists: []runner.Result{{Err: os.ErrPermission}}}}, SessionNoAnswer},
		"no json":          {[]*fakeSession{{lists: []runner.Result{out("hello")}}}, SessionNoAnswer},
		"client missing":   {[]*fakeSession{{lists: []runner.Result{out(`{"status":"client_missing"}`)}}}, SessionNoAnswer},
		"one of two":       {[]*fakeSession{{lists: []runner.Result{userList()}}, {}}, SessionNoAnswer},
	} {
		w, _, _ := newWinget(true, out(withMSIX))
		withSessions(w, c.sessions...)
		rep := w.Check(context.Background())
		if rep.Facts[FactUserSession] != c.want || rep.Pending != 1 || rep.State != protocol.SourceUpdatesAvailable ||
			rep.Facts[FactMSIXNotByService] != "jqlang.jq" {
			t.Errorf("%s: %+v", name, rep)
		}
	}
}

// Without the permission of agent.yaml, and outside the service, nobody's session is asked.
func TestTheSessionsAreAskedOnlyByAServiceThatMay(t *testing.T) {
	w, _, _ := newWinget(true, out(withMSIX))
	asService(w)
	if _, ok := w.Check(context.Background()).Facts[FactUserSession]; ok {
		t.Error("the fact is there without the permission")
	}
	s := &fakeSession{lists: []runner.Result{userList()}}
	w, _, _ = newWinget(true, out(withMSIX))
	withSessions(w, s)
	w.System = false
	if _, ok := w.Check(context.Background()).Facts[FactUserSession]; ok || len(s.lists) != 1 {
		t.Error("an agent in the foreground asked a session")
	}
}

// The user controls the answer. Only MSIX updates in the form of a package count, at most maxSessionPackages, and none
// the service installs itself.
func TestASessionsAnswerIsNotTrusted(t *testing.T) {
	forged := []string{
		msix("OpenJS.NodeJS.LTS", "20.11.1", "99.0"), // the service's own
		`{"id":"Example.NoMSIX","installed":"1","available":"2","source":"winget"}`,
		msix("bad id'; rm", "1", "2"),
		msix("Example.Version", "1", "<b>2</b>"),
		msix("Example.Long", "1", strings.Repeat("2", 65)),
		msix("Example.Unknown", "Unknown", "2"),
		msix("Example.Twice", "1", "2"), msix("EXAMPLE.TWICE", "1", "3"),
		`{"id":"Example.Source","installed":"1","available":"2","source":"<i>x</i>","msix":true}`,
	}
	w, _, _ := newWinget(true, out(nodeOnly))
	withSessions(w, &fakeSession{lists: []runner.Result{userList(forged...)}})
	rep := w.Check(context.Background())
	if want := []string{"OpenJS.NodeJS.LTS", "Example.Twice", "Example.Source"}; !slices.Equal(names(rep), want) {
		t.Fatalf("pending %v, want %v", names(rep), want)
	}
	if rep.Packages[0].To != "22.2.0" || rep.Packages[1].To != "2" || len(rep.Packages[2].Origins) != 0 {
		t.Errorf("packages: %+v", rep.Packages)
	}
	var many []string
	for i := range maxSessionPackages + 5 {
		many = append(many, msix(fmt.Sprintf("Example.P%d", i), "1", "2"))
	}
	w, _, _ = newWinget(true, out(listNone))
	withSessions(w, &fakeSession{lists: []runner.Result{userList(many...)}})
	if rep := w.Check(context.Background()); rep.Pending != maxSessionPackages {
		t.Errorf("%d packages taken from one session", rep.Pending)
	}
}

// The service upgrades its own packages first and each user's MSIX packages in that user's session. An id from a
// session never reaches the service's script.
func TestInstallRunsMSIXUpdatesInTheirSession(t *testing.T) {
	a := &fakeSession{lists: []runner.Result{userList(msix("jqlang.jq", "1.7.0", "1.7.1"), msix("Example.Held", "1", "2")), userList()},
		lines: []string{`{"event":"start","id":"jqlang.jq"}`, `{"event":"result","id":"jqlang.jq","status":"Ok","reboot_required":true}`}}
	b := &fakeSession{lists: []runner.Result{userList(msix("Example.Terminal", "1", "2")), userList()},
		lines: []string{`{"event":"start","id":"Not.Asked"}`, `{"event":"result","id":"Example.Terminal","status":"Ok"}`}}
	w, _, l := newWinget(true, out(withMSIX), out(onlyMSIX))
	withSessions(w, a, b)
	w.Held = map[string]string{"example.held": "stays"}
	l.lines = []string{`{"event":"result","id":"OpenJS.NodeJS.LTS","status":"Ok"}`}
	res, said, journaled := install(w, all, "")
	if res.Code != protocol.CodeOK || !journaled || res.Planned != 3 ||
		!slices.Equal(res.Packages, []string{"OpenJS.NodeJS.LTS", "jqlang.jq", "Example.Terminal"}) {
		t.Fatalf("result: %+v", res)
	}
	if own := strings.SplitN(l.script, "\n", 2)[0]; own != "$VordrIds = @('OpenJS.NodeJS.LTS')" {
		t.Errorf("the service ran %q", own)
	}
	if !slices.Equal(a.upgrades, []string{"$VordrIds = @('jqlang.jq')"}) || !slices.Equal(b.upgrades, []string{"$VordrIds = @('Example.Terminal')"}) {
		t.Errorf("in the sessions: %q and %q", a.upgrades, b.upgrades)
	}
	if slices.ContainsFunc(said, func(p source.Progress) bool { return p.Item == "Not.Asked" }) {
		t.Error("the progress names a package that is not in the plan")
	}
	if a.closed != 1 || b.closed != 1 {
		t.Errorf("sessions closed %d and %d times", a.closed, b.closed)
	}
}

// The scopes hold in a session as well; without anybody signed in there is nothing to do, and nothing fails.
func TestTheScopeHoldsInASession(t *testing.T) {
	for name, c := range map[string]struct {
		scope    protocol.Scope
		pkg      string
		upgrades int
	}{"the app": {jq, "jqlang.jq", 1}, "another app": {jq, "Example.Other", 0}, "programs": {programs, "", 1},
		"security": {protocol.Scope{Kind: protocol.ScopeSecurity}, "", 0}} {
		s := &fakeSession{lists: []runner.Result{userList(msix("jqlang.jq", "1.7.0", "1.7.1")), userList()},
			lines: []string{`{"event":"result","id":"jqlang.jq","status":"Ok"}`}}
		w, _, l := newWinget(true, out(onlyMSIX))
		withSessions(w, s)
		if res, _, _ := install(w, c.scope, c.pkg); res.Code != protocol.CodeOK || len(s.upgrades) != c.upgrades || l.script != "" {
			t.Errorf("%s: %+v, %d upgrades in the session", name, res, len(s.upgrades))
		}
		if c.scope.Kind == protocol.ScopeSecurity && len(s.lists) != 2 {
			t.Error("a security run asked the session, which has nothing for it")
		}
	}
	w, _, _ := newWinget(true, out(onlyMSIX))
	withSessions(w)
	if res, _, journaled := install(w, all, ""); res.Code != protocol.CodeOK || journaled {
		t.Errorf("nobody signed in: %+v", res)
	}
}

// A session that breaks off, reports a failure or changes nothing fails the run, and says that it was the session.
func TestAFailureInASessionIsReported(t *testing.T) {
	list := userList(msix("jqlang.jq", "1.7.0", "1.7.1"))
	ok := `{"event":"result","id":"jqlang.jq","status":"Ok"}`
	for name, c := range map[string]struct {
		lists []runner.Result
		line  string
		code  protocol.Code
		say   string
	}{
		"signed out":     {[]runner.Result{list}, `{"event":"start","id":"jqlang.jq"}`, protocol.CodeFailedPackageManager, "no result"},
		"client missing": {[]runner.Result{list}, `{"event":"client_missing"}`, protocol.CodeFailedPackageManager, "no result"},
		"failed": {[]runner.Result{list}, `{"event":"result","id":"jqlang.jq","status":"InstallError"}`,
			protocol.CodeFailedPackageManager, "InstallError"},
		"still pending":   {[]runner.Result{list, list}, ok, protocol.CodeFailedVerification, "still pending"},
		"no answer after": {[]runner.Result{list}, ok, protocol.CodeFailedVerification, "no answer"},
	} {
		w, _, _ := newWinget(true, out(listNone))
		withSessions(w, &fakeSession{lists: c.lists, lines: []string{c.line}})
		res, _, _ := install(w, all, "")
		if res.Code != c.code || !strings.Contains(res.Detail, c.say) || !strings.Contains(res.Detail, "in the user's session") {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// TestSessionChild is no test of its own: it is the user's process of TestAProcessInASessionIsBounded.
func TestSessionChild(t *testing.T) {
	switch os.Getenv("VORDR_SESSION_CHILD") {
	case "lines":
		fmt.Print("one\r\ntwo\nrest")
		os.Exit(3)
	case "flood":
		for {
			if _, err := fmt.Println(strings.Repeat("x", 4096)); err != nil {
				os.Exit(1)
			}
		}
	case "hang":
		time.Sleep(time.Minute)
	case "leave": // ends, and leaves a process behind that holds the output
		c := exec.Command(os.Args[0], "-test.run=^TestSessionChild$")
		c.Env = append(os.Environ(), "VORDR_SESSION_CHILD=hold")
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		if c.Start() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case "hold": // until the test takes the file away
		for range 300 {
			if _, err := os.Stat(os.Getenv("VORDR_SESSION_HOLD")); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func TestAProcessInASessionIsBounded(t *testing.T) {
	for mode, c := range map[string]struct{ limit, atMost time.Duration }{
		"lines": {time.Minute, 30 * time.Second}, "flood": {time.Minute, 30 * time.Second},
		"hang": {2 * time.Second, 15 * time.Second}, "leave": {time.Minute, 15 * time.Second},
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), c.limit)
			defer cancel()
			hold := filepath.Join(t.TempDir(), "hold")
			if err := os.WriteFile(hold, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			var got []string
			start := time.Now()
			res := sessionLines{prepare: func(cmd *exec.Cmd) {
				cmd.Env = append(os.Environ(), "VORDR_SESSION_CHILD="+mode, "VORDR_SESSION_HOLD="+hold)
			}}.
				Lines(ctx, func(l string) { got = append(got, l) }, os.Args[0], "-test.run=^TestSessionChild$")
			if took := time.Since(start); took > c.atMost {
				t.Errorf("took %s", took)
			}
			if err := os.Remove(hold); err != nil {
				t.Error(err)
			}
			if mode == "leave" {
				time.Sleep(500 * time.Millisecond) // for the process left behind to end
			}
			if len(res.Stdout) > maxSessionOutput {
				t.Errorf("kept %d bytes", len(res.Stdout))
			}
			if mode == "lines" {
				if res.Err != nil || res.ExitCode != 3 || !slices.Equal(got, []string{"one", "two"}) || string(res.Stdout) != "one\r\ntwo\nrest" {
					t.Errorf("%+v, lines %q", res, got)
				}
			} else if res.Ran() {
				t.Errorf("counts as an answer: exit code %d, %d bytes", res.ExitCode, len(res.Stdout))
			}
		})
	}
}
