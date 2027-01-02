package software

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/images"
	"github.com/psewar/vordr/internal/live"
	"github.com/psewar/vordr/internal/runner"
)

var t0 = time.Date(2026, 10, 1, 6, 0, 0, 0, time.UTC)

func TestContainerEntries(t *testing.T) {
	ran := images.ContainerState{Inspected: true, State: "running", Restart: "always", StartedAt: t0, FinishedAt: t0.Add(time.Hour)}
	with := func(change func(*images.ContainerState)) images.ContainerState {
		c := ran
		change(&c)
		return c
	}
	for name, c := range map[string]struct {
		in   images.ContainerState
		want Entry
		down bool
	}{
		"running":   {ran, Entry{State: StateRunning, Start: StartAuto, Since: t0}, false},
		"healthy":   {with(func(c *images.ContainerState) { c.Health = "healthy" }), Entry{State: StateRunning, Start: StartAuto, Since: t0, Health: HealthHealthy}, false},
		"unhealthy": {with(func(c *images.ContainerState) { c.Health, c.Restart = "unhealthy", "no" }), Entry{State: StateRunning, Start: StartManual, Since: t0, Health: HealthUnhealthy}, true},
		"ended although it starts by itself, its last health forgotten": {with(func(c *images.ContainerState) { c.State, c.Health = "exited", "unhealthy" }),
			Entry{State: StateExited, Start: StartAuto, Since: t0.Add(time.Hour)}, true},
		"ended, nothing starts it": {with(func(c *images.ContainerState) { c.State, c.Restart = "exited", "" }), Entry{State: StateExited, Start: StartManual, Since: t0.Add(time.Hour)}, false},
		"done":                     {with(func(c *images.ContainerState) { c.State, c.Restart = "exited", "on-failure" }), Entry{State: StateCompleted, Start: StartAuto, Since: t0.Add(time.Hour)}, false},
		"failed for good":          {with(func(c *images.ContainerState) { c.State, c.Restart, c.ExitCode = "exited", "on-failure", 3 }), Entry{State: StateExited, Start: StartAuto, Since: t0.Add(time.Hour)}, true},
		"restarting has no since":  {with(func(c *images.ContainerState) { c.State = "restarting" }), Entry{State: StateRestarting, Start: StartAuto}, true},
		"a word of a newer engine": {with(func(c *images.ContainerState) { c.State = "hibernating" }), Entry{State: StateUnknown, Start: StartAuto}, false},
		"through the proxy":        {images.ContainerState{State: "running"}, Entry{State: StateRunning, Start: StartUnknown, Health: HealthUnread}, false},
	} {
		if got := container(c.in); got != c.want || got.down() != c.down {
			t.Errorf("%s: %+v, down %v", name, got, got.down())
		}
	}
}

type fakeSystemctl struct {
	out  string
	exit int
	err  error
	env  []string
	args []string
}

func (f *fakeSystemctl) Run(_ context.Context, env []string, name string, args ...string) runner.Result {
	f.env, f.args = env, append([]string{name}, args...)
	return runner.Result{Stdout: []byte(f.out), ExitCode: f.exit, Err: f.err}
}

func unitBlock(id, active, sub, file string, more ...string) string {
	return strings.Join(append([]string{"Id=" + id, "Description=The " + id, "LoadState=loaded", "ActiveState=" + active,
		"SubState=" + sub, "UnitFileState=" + file, "Type=simple", "Result=success",
		"ActiveEnterTimestamp=Thu 2026-10-01 06:00:00 UTC", "InactiveEnterTimestamp=Thu 2026-10-01 05:00:00 UTC"}, more...), "\n")
}

func TestSystemdServices(t *testing.T) {
	f := &fakeSystemctl{out: strings.Join([]string{
		unitBlock("shop.service", "active", "running", "enabled"),
		unitBlock("worker.service", "failed", "failed", "enabled"),
		unitBlock("crash.service", "activating", "auto-restart", "enabled"),
		unitBlock("boot.service", "activating", "start", "enabled"),
		unitBlock("off.service", "inactive", "dead", "disabled"),
		unitBlock("nightly.service", "inactive", "dead", "enabled", "Type=oneshot"),
		unitBlock("never.service", "inactive", "dead", "enabled", "Type=oneshot", "InactiveEnterTimestamp="),
		unitBlock("cond.service", "inactive", "dead", "enabled", "Type=oneshot", "InactiveEnterTimestamp=", "ConditionResult=no",
			"ConditionTimestamp=Thu 2026-10-01 05:00:00 UTC"),
		unitBlock("unasked.service", "inactive", "dead", "enabled", "InactiveEnterTimestamp=", "ConditionResult=no",
			"ConditionTimestamp="),
		// known to systemd from another unit's reference alone, found by the pattern
		"Id=shop-ref.service\nDescription=shop-ref.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=",
		"Id=typo.service\nDescription=typo.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=",
	}, "\n\n") + "\n"}
	got, ok := systemdServices(f)(context.Background(), []string{"shop*", "typo.service"})
	if !ok {
		t.Fatal("not read")
	}
	var lines []string
	for _, e := range got {
		lines = append(lines, fmt.Sprintf("%s %s %s %v", e.Name, e.State, e.Start, e.down()))
	}
	want := []string{"shop running auto false", "worker failed auto true", "crash restarting auto true", "boot starting auto false",
		"off stopped disabled false", "nightly completed auto false", "never stopped auto true", "cond skipped auto false",
		"unasked stopped auto true", "typo missing unknown true"}
	if !slices.Equal(lines, want) {
		t.Fatalf("got\n%s", strings.Join(lines, "\n"))
	}
	if !got[0].Since.Equal(t0) || !got[1].Since.Equal(t0.Add(-time.Hour)) || !got[2].Since.IsZero() || !got[6].Since.IsZero() ||
		got[0].Description != "The shop.service" {
		t.Fatalf("%+v", got)
	}
	// One call; the names stand behind "--", and neither the command line nor the environment is asked for.
	line := strings.Join(f.args, " ")
	if !strings.HasSuffix(line, " -- shop*.service typo.service") || strings.Contains(line, "Exec") || strings.Contains(line, "Environment") ||
		!slices.Contains(f.env, "TZ=UTC") {
		t.Fatalf("%v %s", f.env, line)
	}
	for _, bad := range []*fakeSystemctl{{exit: 1}, {err: errors.New("no systemctl")}} {
		if got, ok := systemdServices(bad)(context.Background(), []string{"shop"}); ok || got != nil {
			t.Fatalf("%+v", got)
		}
	}
}

type fakeList struct{ err error }

func (f fakeList) Services() ([]live.Service, error) {
	return []live.Service{{Name: "ShopWeb", Display: "Example Shop", State: live.StateStopped},
		{Name: "Spooler", Display: "Spooler", State: live.StateRunning}}, f.err
}
func (fakeList) ServiceStart(string) (live.Start, bool) { return live.StartAuto, false }

func TestListedServices(t *testing.T) {
	got, ok := listedServices(fakeList{}, []string{"example shop", "gone*", "Typo"})
	want := []Entry{{Name: "ShopWeb", Description: "Example Shop", State: StateStopped, Start: StartAuto},
		{Name: "Typo", State: StateMissing, Start: StartUnknown}}
	if !ok || !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
	if got, ok := listedServices(fakeList{err: errors.New("denied")}, []string{"Typo"}); ok || got != nil {
		t.Fatalf("a list that cannot be read: %+v", got)
	}
}

func containers(entries ...Entry) Look {
	f := Found{Entries: map[string]Entry{}}
	for _, e := range entries {
		e.Kind = KindContainer
		e.Down = e.down()
		f.Entries[e.Name] = e
	}
	return Look{KindContainer: f}
}

func names(r Report) string {
	var out []string
	for _, e := range r.Entries {
		out = append(out, e.Name+":"+string(e.State))
	}
	return strings.Join(out, " ")
}

// A change counts once two looks in a row agree, each entry for itself.
func TestTwoLooksAgree(t *testing.T) {
	web := Entry{Name: "web", State: StateRunning, Start: StartAuto, Since: t0}
	ended := Entry{Name: "web", State: StateExited, Start: StartAuto, Since: t0.Add(time.Hour)}
	db := Entry{Name: "db", State: StateRunning, Start: StartAuto, Since: t0}
	s := &Settler{Config: Config{Containers: true}}
	step := func(what string, look Look, want string) {
		t.Helper()
		s.Add(look, t0)
		r, ok := s.Report()
		if got := names(r); ok != (want != "-") || ok && got != want {
			t.Fatalf("%s: %q, known %v", what, got, ok)
		}
	}
	step("one look says nothing", containers(web), "-")
	step("the second does", containers(web), "web:running")
	step("gone for one look", containers(), "web:running")
	step("back again: nothing happened", containers(web), "web:running")
	step("ended, and a new one", containers(ended, db), "web:running")
	step("confirmed", containers(ended, db), "web:exited db:running")
	step("removed", containers(db), "web:exited db:running")
	step("confirmed", containers(db), "db:running")
	unreachable := Look{KindContainer: {Unread: ReasonEngineUnreachable}}
	step("no answer once", unreachable, "db:running")
	step("the same twice", unreachable, "")
	if r, _ := s.Report(); len(r.Unread) != 1 || r.Unread[0].Reason != ReasonEngineUnreachable {
		t.Fatalf("an empty list without a word: %+v", r)
	}
	step("answers again", containers(db), "")
	step("confirmed", containers(db), "db:running")
	if r, _ := s.Report(); len(r.Unread) != 0 {
		t.Fatalf("%+v", r)
	}
}

// A container that crashes and starts again at every look never has two equal ones. It shows after a while, as down, and
// holds back no other.
func TestARestlessContainerShows(t *testing.T) {
	s := &Settler{Config: Config{Containers: true}}
	var seen []string
	for i := range 8 {
		loop := Entry{Name: "loop", State: StateRunning, Start: StartAuto, Since: t0.Add(time.Duration(i) * time.Minute)}
		if i%2 == 1 {
			loop = Entry{Name: "loop", State: StateRestarting, Start: StartAuto}
		}
		s.Add(containers(loop, Entry{Name: "db", State: StateRunning, Start: StartAuto}), t0)
		r, _ := s.Report()
		seen = append(seen, names(r))
	}
	if seen[1] != "db:running" || seen[7] != "loop:restarting db:running" {
		t.Fatalf("%q", seen)
	}
}

func TestReportBounds(t *testing.T) {
	look := containers()
	for i := range MaxEntries + 20 {
		n := fmt.Sprintf("c%04d", i)
		look[KindContainer].Entries[n] = Entry{Kind: KindContainer, Name: n, State: StateRunning, Start: StartAuto}
	}
	look[KindContainer].Entries["zz"] = Entry{Kind: KindContainer, Name: "zz", State: StateExited, Start: StartAuto, Down: true}
	r := report(Config{Containers: true}, look, t0)
	if len(r.Entries) != MaxEntries || !r.Cut || r.Entries[0].Name != "zz" || r.Down() != 1 {
		t.Fatalf("%d entries, cut %v, first %s", len(r.Entries), r.Cut, r.Entries[0].Name)
	}
	if _, ok := clean(Entry{Name: "a\x1bb"}); ok {
		t.Fatal("a name with a control character")
	}
	if e, ok := clean(Entry{Name: "a", Description: strings.Repeat("x", MaxTextLen+1), Image: "app:1"}); !ok || e.Description != "" || e.Image != "app:1" {
		t.Fatalf("%+v", e)
	}
}

// The names of the message: a field that is not among them may not be added without a decision (ADR-0288).
func TestNothingElseIsSent(t *testing.T) {
	raw, err := json.Marshal(Entry{Kind: KindContainer, Name: "n", Description: "d", Project: "p", Service: "s", Image: "i",
		State: StateRunning, Health: HealthUnhealthy, Since: t0, Start: StartAuto, Down: true})
	var fields map[string]any
	if err != nil || json.Unmarshal(raw, &fields) != nil {
		t.Fatal(err)
	}
	allowed := []string{"kind", "name", "description", "project", "service", "image", "state", "health", "since", "start", "down"}
	if len(fields) != len(allowed) {
		t.Fatalf("%s", raw)
	}
	for k := range fields {
		if !slices.Contains(allowed, k) {
			t.Errorf("sends %s", k)
		}
	}
	if raw, _ := json.Marshal(Entry{Name: "n"}); strings.Contains(string(raw), "since") {
		t.Fatalf("a time nobody knows: %s", raw)
	}
}

func TestConfig(t *testing.T) {
	for _, c := range []struct {
		cfg   Config
		goos  string
		field string
	}{
		{Config{Containers: true, Services: []string{"shop", "worker@*.service"}, Problem: true}, "linux", ""},
		{Config{Services: []string{"Example Shop*"}}, "windows", ""},
		{Config{}, "windows", ""},
		{Config{Containers: true}, "windows", "containers"},
		{Config{Services: []string{"shop"}}, "darwin", "services"},
		{Config{Problem: true}, "linux", "problem"},
		{Config{Services: []string{"*"}}, "linux", "services[0]"},
		{Config{Services: []string{"shop", "*.service"}}, "linux", "services[1]"},
		{Config{Services: []string{""}}, "windows", "services[0]"},
		{Config{Services: []string{"Example Shop"}}, "linux", "services[0]"},
		{Config{Services: []string{"backup.timer"}}, "linux", "services[0]"},
		{Config{Services: slices.Repeat([]string{"a"}, maxPatterns+1)}, "linux", "services"},
	} {
		issues := c.cfg.Validate(c.goos)
		if c.field == "" && len(issues) == 0 {
			continue
		}
		if len(issues) != 1 || issues[0].Field != c.field {
			t.Errorf("%+v on %s: %v", c.cfg, c.goos, issues)
		}
	}
}
