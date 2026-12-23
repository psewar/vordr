//go:build windows

package winevents

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/psewar/vordr/internal/detection"
)

// An unregistered source still writes to Application, so the tests need no administrator to create one.
const testSource = "Vordr-Winevents-Test"

func writeEvents(t *testing.T, id uint32, messages ...string) {
	t.Helper()
	log, err := eventlog.Open(testSource)
	if err != nil {
		t.Skipf("cannot write to the Application log: %v", err)
	}
	defer log.Close()
	for _, m := range messages {
		if err := log.Info(id, m); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
}

func waitFor(t *testing.T, w *Watcher, done func(detection.Batch) bool) detection.Batch {
	t.Helper()
	var all detection.Batch
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		b := w.Take(newHub)
		all.Events = append(all.Events, b.Events...)
		all.Dropped += b.Dropped
		all.Channels = b.Channels
		if done(all) {
			return all
		}
	}
	t.Fatalf("timed out with %d events, %d dropped", len(all.Events), all.Dropped)
	return all
}

func states(b detection.Batch) map[string]detection.ChannelState {
	m := map[string]detection.ChannelState{}
	for _, c := range b.Channels {
		m[c.Name] = c.State
	}
	return m
}

func TestSupported(t *testing.T) {
	if !Supported() {
		t.Fatal("wevtapi.dll not loadable")
	}
}

func TestStartReadsANewEvent(t *testing.T) {
	const id = 4242
	marker := "vordr-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := Start(ctx, []detection.Query{{Channel: "Application", IDs: []int{id}}}, 0, nil)
	if got := states(w.Take(newHub))["Application"]; got != detection.ChannelOK {
		t.Fatalf("Application: %s", got)
	}
	writeEvents(t, id, marker)
	b := waitFor(t, w, func(b detection.Batch) bool {
		return slices.ContainsFunc(b.Events, func(e detection.Event) bool { return e.Fields["Data1"] == marker })
	})
	i := slices.IndexFunc(b.Events, func(e detection.Event) bool { return e.Fields["Data1"] == marker })
	ev := b.Events[i]
	if ev.Channel != "Application" || ev.ID != id || ev.Provider != testSource || ev.Record == 0 ||
		ev.Time.Location() != time.UTC || time.Since(ev.Time) > time.Minute {
		t.Fatalf("event %+v", ev)
	}
	cancel()
	select {
	case <-w.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("subscriptions not closed after the context ended")
	}
}

func TestStartSkipsTheBacklog(t *testing.T) {
	const id = 4243
	marker := "vordr-backlog-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	writeEvents(t, id, marker)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := Start(ctx, []detection.Query{{Channel: "Application", IDs: []int{id}}}, 0, nil)
	writeEvents(t, id, marker+"-new")
	b := waitFor(t, w, func(b detection.Batch) bool { return len(b.Events) > 0 })
	for _, e := range b.Events {
		if e.Fields["Data1"] == marker {
			t.Fatal("read an event logged before the start")
		}
	}
}

func TestStartRendersNoMoreThanTheBudget(t *testing.T) {
	const id = 4244
	marker := "vordr-budget-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := Start(ctx, []detection.Query{{Channel: "Application", IDs: []int{id}}}, 2, nil)
	writeEvents(t, id, marker+"-1", marker+"-2", marker+"-3", marker+"-4", marker+"-5")
	b := waitFor(t, w, func(b detection.Batch) bool { return len(b.Events)+b.Dropped >= 5 })
	if len(b.Events) != 2 || b.Dropped != 3 {
		t.Fatalf("%d events, %d dropped", len(b.Events), b.Dropped)
	}
}

func TestStartReportsAMissingChannel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := Start(ctx, []detection.Query{
		{Channel: "Vordr-Test-Not-There/Operational", IDs: []int{1}},
		{Channel: "Application", IDs: []int{1}},
	}, 0, nil)
	got := states(w.Take(newHub))
	if got["Vordr-Test-Not-There/Operational"] != detection.ChannelMissing || got["Application"] != detection.ChannelOK {
		t.Fatalf("states %v", got)
	}
}

func TestStartWithTheCatalog(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := Start(ctx, detection.Catalog, 0, nil)
	b := w.Take(newHub)
	if len(b.Channels) != len(detection.Catalog) {
		t.Fatalf("channels %v", b.Channels)
	}
	for _, c := range b.Channels {
		t.Logf("%s: %s", c.Name, c.State)
		if c.State == detection.ChannelFailed {
			t.Errorf("%s failed", c.Name)
		}
	}
	if got := states(b)["System"]; got != detection.ChannelOK {
		t.Errorf("System: %s", got)
	}
	cancel()
	<-w.Done()
}

func TestSubscribeAcceptsQueriesUpToTheLimit(t *testing.T) {
	var ids []int
	for i := range 3*maxTerms + 5 {
		ids = append(ids, 1000+2*i)
	}
	subs, state := subscribeChannel(detection.Query{Channel: "Application", IDs: ids}, maxTerms)
	for _, s := range subs {
		s.close()
	}
	if state != detection.ChannelOK || len(subs) != 4 {
		t.Fatalf("state %s with %d subscriptions", state, len(subs))
	}
	var ranges []int
	for i := range maxTerms {
		ranges = append(ranges, 2000+3*i, 2001+3*i)
	}
	subs, state = subscribeChannel(detection.Query{Channel: "Application", IDs: ranges}, maxTerms)
	for _, s := range subs {
		s.close()
	}
	if state != detection.ChannelOK || len(subs) != 1 {
		t.Fatalf("ranges: state %s with %d subscriptions", state, len(subs))
	}
}

func TestSubscribeRefusesAQueryOverTheEventLogLimit(t *testing.T) {
	var parts []string
	for i := range 40 {
		parts = append(parts, fmt.Sprintf("EventID=%d", 1000+2*i))
	}
	s, state := subscribe("Application", "*[System[("+strings.Join(parts, " or ")+")]]")
	if s != nil {
		s.close()
	}
	if state != detection.ChannelFailed {
		t.Fatalf("state %s: the event log took 40 terms in one query", state)
	}
}

// PowerShell splits the same script at another length with each run; the agent sends it as one event with the same text
// and name each time, whichever PowerShell ran it.
func TestARealScriptHasOneName(t *testing.T) {
	marker := "vordr-script-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	var text strings.Builder
	for i := range 1200 {
		fmt.Fprintf(&text, "$v%d = '%s < & > \u00e4 %d'\r\n", i, marker, i)
	}
	file := filepath.Join(t.TempDir(), "long.ps1")
	if err := os.WriteFile(file, []byte("\ufeff"+text.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	// PowerShell 7 takes its policy from a file; what is set on this host stays as it is.
	settings := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(settings, []byte(`{"PowerShellPolicies":{"ScriptBlockLogging":{"EnableScriptBlockLogging":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	seven := filepath.Join(os.Getenv("ProgramFiles"), "PowerShell", "7", "pwsh.exe")
	names := map[string]bool{}
	t.Run("Windows PowerShell", func(t *testing.T) {
		names[realScript(t, detection.ScriptBlockChannel, marker, file, "powershell.exe")] = true
	})
	t.Run("PowerShell 7", func(t *testing.T) {
		names[realScript(t, detection.PowerShell7Channel, marker, file, seven, "-SettingsFile", settings)] = true
	})
	if len(names) > 1 {
		t.Errorf("one script, the names %v", names)
	}
}

// realScript runs file with a PowerShell that logs to channel and returns the name of the script.
func realScript(t *testing.T, channel, marker, file, exe string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := Start(ctx, []detection.Query{{Channel: channel, IDs: []int{detection.ScriptBlockID}}}, 0, nil)
	if got := states(w.Take(newHub))[channel]; got != detection.ChannelOK {
		t.Skipf("%s: %s", channel, got)
	}
	args = append(args, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", file)
	const runs = 3
	for range runs {
		if out, err := exec.Command(exe, args...).CombinedOutput(); err != nil {
			t.Skipf("PowerShell: %v: %s", err, out)
		}
	}
	time.Sleep(2 * time.Second) // the log writes with a delay
	blocks, names, texts := map[string]int{}, map[string]int{}, map[string]int{}
	for b := w.Take(newHub); len(b.Events) > 0; b = w.Take(newHub) {
		for _, ev := range b.Events {
			if strings.Contains(ev.Fields["ScriptBlockText"], marker) {
				blocks[ev.Fields["ScriptBlockId"]]++
				names[ev.Script]++
				texts[ev.Fields["ScriptBlockText"]]++
				if !strings.Contains(ev.Fields["ScriptBlockText"], marker+" < & > \u00e4 1199'") {
					t.Errorf("the end is missing: %d bytes", len(ev.Fields["ScriptBlockText"]))
				}
			}
		}
	}
	if len(blocks) == 0 {
		t.Skip("this host does not log script blocks")
	}
	t.Logf("events per run %v, names %v", blocks, names)
	if len(blocks) != runs || len(names) != 1 || names[""] > 0 || len(texts) != 1 {
		t.Fatalf("%d runs with the names %v and %d texts", len(blocks), names, len(texts))
	}
	for id, n := range blocks {
		if n != 1 {
			t.Errorf("run %s: %d events", id, n)
		}
	}
	for name := range names {
		return name
	}
	return ""
}

// The classic PowerShell log holds the whole command line of a start, and so does the event the agent sends.
func TestARealCommandLineIsWhole(t *testing.T) {
	const channel, end = "Windows PowerShell", " the-end"
	marker := "vordr-line-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := Start(ctx, []detection.Query{{Channel: channel, IDs: []int{400}}}, 0, nil)
	if got := states(w.Take(newHub))[channel]; got != detection.ChannelOK {
		t.Skipf("%s: %s", channel, got)
	}
	comment := marker + strings.Repeat("\u20ac", 30000) + end
	if out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "exit 0 # "+comment).CombinedOutput(); err != nil {
		t.Skipf("PowerShell: %v: %s", err, out)
	}
	b := waitFor(t, w, func(b detection.Batch) bool {
		return slices.ContainsFunc(b.Events, func(e detection.Event) bool { return strings.Contains(e.Fields["Data3"], marker) })
	})
	i := slices.IndexFunc(b.Events, func(e detection.Event) bool { return strings.Contains(e.Fields["Data3"], marker) })
	if v := b.Events[i].Fields["Data3"]; !strings.Contains(v, comment) {
		t.Fatalf("the end is missing: %d bytes", len(v))
	}
}
