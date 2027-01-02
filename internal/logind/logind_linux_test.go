package logind

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// startBus runs a message bus of its own, so that the subscription, the file descriptor of the lock and the senders are
// the bus's, not a stand-in's.
func startBus(t *testing.T) (address string) {
	t.Helper()
	path, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("no dbus-daemon here")
	}
	cmd := exec.Command(path, "--session", "--nofork", "--nopidfile", "--print-address",
		"--address=unix:path="+t.TempDir()+"/bus")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("address of the bus: %v", err)
	}
	return strings.TrimSpace(line)
}

func connect(t *testing.T, address string) *dbus.Conn {
	t.Helper()
	conn, err := dbus.Connect(address, dbus.WithSignalHandler(dbus.NewSequentialSignalHandler()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// replyTime: after this the fake logind has sent its reply and closes its own copy of the lock.
const replyTime = 300 * time.Millisecond

type inhibited struct {
	what, mode string
	end        *os.File // reads EOF once the agent gave the lock back
}

// fakeLogind owns logind's and hostnamed's names on the test's bus.
type fakeLogind struct {
	conn  *dbus.Conn
	locks chan inhibited
}

func (f *fakeLogind) Inhibit(what, _, _, mode string) (dbus.UnixFD, *dbus.Error) {
	r, w, err := os.Pipe()
	if err != nil {
		return 0, dbus.MakeFailedError(err)
	}
	f.locks <- inhibited{what, mode, r}
	fd := dbus.UnixFD(w.Fd())
	time.AfterFunc(replyTime, func() { _ = w.Close() }) // the reply has gone out; the agent has its own copy
	return fd, nil
}

type chassis string

func (c chassis) Get(_, _ string) (dbus.Variant, *dbus.Error) {
	return dbus.MakeVariant(string(c)), nil
}

func startLogind(t *testing.T, address, kind string) *fakeLogind {
	t.Helper()
	f := &fakeLogind{conn: connect(t, address), locks: make(chan inhibited, 8)}
	names := []string{loginName}
	if err := f.conn.Export(f, loginPath, loginManager); err != nil {
		t.Fatal(err)
	}
	if kind != "" {
		if err := f.conn.Export(chassis(kind), hostPath, "org.freedesktop.DBus.Properties"); err != nil {
			t.Fatal(err)
		}
		names = append(names, hostName)
	}
	for _, n := range names {
		if r, err := f.conn.RequestName(n, dbus.NameFlagDoNotQueue); err != nil || r != dbus.RequestNameReplyPrimaryOwner {
			t.Fatalf("name %s: %v %v", n, r, err)
		}
	}
	return f
}

func (f *fakeLogind) emit(t *testing.T, member string, body ...any) {
	t.Helper()
	if err := f.conn.Emit(loginPath, loginManager+"."+member, body...); err != nil {
		t.Fatal(err)
	}
}

func shutdown(kind string) map[string]dbus.Variant {
	return map[string]dbus.Variant{"type": dbus.MakeVariant(kind)}
}

func (f *fakeLogind) lock(t *testing.T, what string) inhibited {
	t.Helper()
	select {
	case l := <-f.locks:
		if l.what != what || l.mode != "delay" {
			t.Fatalf("lock %q %q, want %q delay", l.what, l.mode, what)
		}
		return l
	case <-time.After(5 * time.Second):
		t.Fatal("no lock taken")
		return inhibited{}
	}
}

// released waits until the agent gave the lock back; held says that it has not.
func (l inhibited) released(within time.Duration) bool {
	_ = l.end.SetReadDeadline(time.Now().Add(within))
	_, err := l.end.Read(make([]byte, 1))
	return err != nil && !os.IsTimeout(err)
}

// watch opens a Watcher on the test's bus and runs it; on blocks until the test takes the event.
func watch(t *testing.T, address string) (*Watcher, <-chan Event, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	w, err := open(ctx, connect(t, address))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	events, ended, done := make(chan Event), make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		ended <- w.Run(ctx, func(e Event) {
			select {
			case events <- e:
			case <-ctx.Done():
			}
		})
	}()
	t.Cleanup(func() { cancel(); <-done; w.Close() })
	return w, events, ended
}

func expect(t *testing.T, events <-chan Event, want Event) {
	t.Helper()
	select {
	case e := <-events:
		if e != want {
			t.Fatalf("event %q, want %q", e, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no event, want %q", want)
	}
}

func expectNone(t *testing.T, events <-chan Event) {
	t.Helper()
	select {
	case e := <-events:
		t.Fatalf("event %q, want none", e)
	case <-time.After(300 * time.Millisecond):
	}
}

// The host sleeps only after the event was taken, and the next sleep is announced as the first was.
func TestSleepWaitsForTheEventEveryTime(t *testing.T) {
	bus := startBus(t)
	f := startLogind(t, bus, "laptop")
	_, events, _ := watch(t, bus)
	for range 2 {
		l := f.lock(t, "sleep:shutdown")
		f.emit(t, signalSleep, true)
		if l.released(2 * replyTime) {
			t.Fatal("the lock was given back before the event was taken")
		}
		expect(t, events, Sleep)
		if !l.released(5 * time.Second) {
			t.Fatal("the lock is held after the event: the sleep waits for logind's limit")
		}
		f.emit(t, signalSleep, false)
	}
	f.lock(t, "sleep:shutdown")
}

func TestPowerOffOfAPersonalDeviceIsAnEvent(t *testing.T) {
	bus := startBus(t)
	f := startLogind(t, bus, "desktop")
	_, events, _ := watch(t, bus)
	l := f.lock(t, "sleep:shutdown")
	f.emit(t, signalShutdown, true, shutdown("power-off"))
	expect(t, events, PowerOff)
	if !l.released(5 * time.Second) {
		t.Fatal("the lock is held after the event")
	}
}

// A reboot is expected to end: a host that does not come back from it stays an outage. It is not held up either.
func TestRebootIsNoEvent(t *testing.T) {
	bus := startBus(t)
	f := startLogind(t, bus, "laptop")
	_, events, _ := watch(t, bus)
	for _, kind := range []string{"reboot", "kexec", "soft-reboot", ""} {
		l := f.lock(t, "sleep:shutdown")
		f.emit(t, signalShutdown, true, shutdown(kind))
		expectNone(t, events)
		if !l.released(5 * time.Second) {
			t.Fatalf("%q: the lock holds up the shutdown", kind)
		}
		f.emit(t, signalShutdown, false, shutdown(kind))
	}
}

// A server, a virtual machine and a host that does not say what it is are expected to run: their power-off is no event,
// their sleep is.
func TestOnlyAPersonalDeviceAnnouncesItsPowerOff(t *testing.T) {
	for _, kind := range []string{"server", "vm", "container", "embedded", ""} {
		t.Run("chassis "+kind, func(t *testing.T) {
			bus := startBus(t)
			f := startLogind(t, bus, kind)
			w, events, _ := watch(t, bus)
			if w.Chassis != kind || w.PowersOff() {
				t.Fatalf("chassis %q, power-off %v", w.Chassis, w.PowersOff())
			}
			f.lock(t, "sleep")
			f.emit(t, signalShutdown, true, shutdown("power-off"))
			expectNone(t, events)
			f.emit(t, signalSleep, true)
			expect(t, events, Sleep)
		})
	}
}

// Any account on the host can send a signal straight to the agent's connection. Only logind's count.
func TestSignalOfAnotherSenderIsNoEvent(t *testing.T) {
	bus := startBus(t)
	f := startLogind(t, bus, "laptop")
	w, events, _ := watch(t, bus)
	f.lock(t, "sleep:shutdown")
	forge := func(from *dbus.Conn) {
		from.Send(&dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldDestination: dbus.MakeVariant(w.conn.Names()[0]),
			dbus.FieldPath:        dbus.MakeVariant(loginPath),
			dbus.FieldInterface:   dbus.MakeVariant(loginManager),
			dbus.FieldMember:      dbus.MakeVariant(signalSleep),
			dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf(true)),
		}, Body: []any{true}}, nil)
	}
	forge(connect(t, bus))
	expectNone(t, events)
	forge(f.conn) // the same message from logind arrives: the test forges what it means to
	expect(t, events, Sleep)
}

func TestNoLogindIsAnError(t *testing.T) {
	bus := startBus(t)
	if w, err := open(context.Background(), connect(t, bus)); err == nil {
		w.Close()
		t.Fatal("opened without logind")
	}
}

func TestRunEndsWithTheBus(t *testing.T) {
	bus := startBus(t)
	f := startLogind(t, bus, "laptop")
	w, _, ended := watch(t, bus)
	f.lock(t, "sleep:shutdown")
	_ = w.conn.Close()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("no error: the agent would never ask again")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still running without a bus")
	}
}
