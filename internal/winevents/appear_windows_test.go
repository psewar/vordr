//go:build windows

package winevents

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

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/psewar/vordr/internal/detection"
)

// asksForChannels skips a test that adds a channel to the event log of this machine and removes it again, unless
// VORDR_TEST_CHANNELS=1 asks for it. Then missing administrator rights are a failure.
func asksForChannels(t *testing.T) {
	t.Helper()
	if os.Getenv("VORDR_TEST_CHANNELS") != "1" {
		t.Skip("adds a channel to this machine: set VORDR_TEST_CHANNELS=1 and run as administrator")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("VORDR_TEST_CHANNELS=1 needs administrator rights")
	}
}

func startWithRetry(ctx context.Context, channel string, ids []int, retry time.Duration) *Watcher {
	qs := usableQueries([]detection.Query{{Channel: channel, IDs: ids}})
	w := newWatcher(qs, 0, nil)
	w.retry = retry
	w.start(ctx, qs)
	return w
}

func waitForState(t *testing.T, w *Watcher, channel string, want detection.ChannelState) {
	t.Helper()
	waitFor(t, w, func(b detection.Batch) bool { return states(b)[channel] == want })
}

// A log that is made while the agent runs is read without a new start, each event once. Windows keeps the empty file of the
// removed log open until it restarts.
func TestALogThatAppearsIsRead(t *testing.T) {
	asksForChannels(t)
	const log, id = "Vordr-Winevents-Appears", 4245
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := startWithRetry(ctx, log, []int{id}, 200*time.Millisecond)
	if got := states(w.Take(newHub))[log]; got != detection.ChannelMissing {
		t.Fatalf("%s before it was made: %s", log, got)
	}
	const logs = `SYSTEM\CurrentControlSet\Services\EventLog\`
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, logs+log+`\`+log, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	t.Cleanup(func() {
		cancel()
		<-w.Done()
		for _, key := range []string{logs + log + `\` + log, logs + log} {
			if err := registry.DeleteKey(registry.LOCAL_MACHINE, key); err != nil {
				t.Errorf("remove %s: %v", key, err)
			}
		}
		removeLogFile(t, log)
	})
	waitForState(t, w, log, detection.ChannelOK)
	src, err := eventlog.Open(log)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	var want []string
	for i := range 3 {
		want = append(want, fmt.Sprintf("event %d", i))
		if err := src.Info(id, want[i]); err != nil {
			t.Fatal(err)
		}
	}
	b := waitFor(t, w, func(b detection.Batch) bool { return len(b.Events) >= len(want) })
	time.Sleep(time.Second) // several attempts later nothing has come twice
	b.Events = append(b.Events, w.Take(newHub).Events...)
	var got []string
	for _, e := range b.Events {
		got = append(got, e.Fields["Data1"])
	}
	if !slices.Equal(got, want) {
		t.Fatalf("read %q, want %q", got, want)
	}
}

const testManifest = `<?xml version="1.0" encoding="UTF-8"?>
<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events"
    xmlns:win="http://manifests.microsoft.com/win/2004/08/windows/events">
  <instrumentation><events>
    <provider name="Vordr-Winevents-Test-Manifest" guid="{0b6a7a0c-52a5-4b3e-8f5b-3d1c7f0e9a64}" symbol="TEST"
        resourceFileName="none.dll" messageFileName="none.dll">
      <channels>
        <channel name="Vordr-Winevents-Test-Manifest/Operational" chid="Op" symbol="OP" type="Operational" enabled="true"/>
      </channels>
      <events><event value="1" version="0" level="win:Informational" channel="Op" symbol="E1"/></events>
    </provider>
  </events></instrumentation>
</instrumentationManifest>
`

// An update of a program such as PowerShell 7 removes its channel and registers it again: Windows ends the subscription,
// and the agent subscribes anew.
func TestAChannelRegisteredAnewIsReadAgain(t *testing.T) {
	asksForChannels(t)
	const channel = "Vordr-Winevents-Test-Manifest/Operational"
	file := filepath.Join(t.TempDir(), "test.man")
	if err := os.WriteFile(file, []byte(testManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	wevtutil := func(do string) error {
		out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "wevtutil.exe"), do, file).CombinedOutput()
		if err != nil {
			return fmt.Errorf("wevtutil %s: %w: %s", do, err, out)
		}
		return nil
	}
	registered := false
	t.Cleanup(func() {
		if registered {
			if err := wevtutil("um"); err != nil {
				t.Error(err)
			}
		}
		removeLogFile(t, channel)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := startWithRetry(ctx, channel, []int{1}, time.Second)
	if got := states(w.Take(newHub))[channel]; got != detection.ChannelMissing {
		t.Fatalf("%s before it was registered: %s", channel, got)
	}
	for range 2 {
		if err := wevtutil("im"); err != nil {
			t.Fatal(err)
		}
		registered = true
		waitForState(t, w, channel, detection.ChannelOK)
		if err := wevtutil("um"); err != nil {
			t.Fatal(err)
		}
		registered = false
		waitForState(t, w, channel, detection.ChannelMissing)
	}
	cancel()
	<-w.Done()
}

// removeLogFile removes the file Windows leaves behind when a channel goes; the event log may hold it for a moment.
func removeLogFile(t *testing.T, channel string) {
	t.Helper()
	name := strings.ReplaceAll(channel, "/", "%4")
	file := filepath.Join(os.Getenv("SystemRoot"), "System32", "winevt", "Logs", name+".evtx")
	var err error
	for range 20 {
		if err = os.Remove(file); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Logf("the event log still holds %s: delete it after the next restart of Windows (%v)", file, err)
}
