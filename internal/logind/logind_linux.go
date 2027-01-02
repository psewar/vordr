// Package logind hears from systemd-logind that this host is about to sleep or power off, in time to say so (ADR-0286).
package logind

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// Event is what logind announced.
type Event string

const (
	Sleep    Event = "sleep"     // suspend, hibernation or both
	PowerOff Event = "power-off" // the host goes down and stays down; a reboot is no event
)

const (
	loginName    = "org.freedesktop.login1"
	loginPath    = dbus.ObjectPath("/org/freedesktop/login1")
	loginManager = "org.freedesktop.login1.Manager"
	hostName     = "org.freedesktop.hostname1"
	hostPath     = dbus.ObjectPath("/org/freedesktop/hostname1")

	signalSleep = "PrepareForSleep"
	// signalShutdown carries the kind of shutdown (systemd 255 and later). The older PrepareForShutdown does not tell a
	// reboot from a power-off, so it is not used: a host with an older systemd announces its sleep only.
	signalShutdown = "PrepareForShutdownWithMetadata"
)

// personal: the kinds of device (hostnamed's Chassis) people switch off when they are done with them. Any other - server,
// vm, container, embedded, unknown - is expected to run, and its power-off stays an outage.
var personal = []string{"desktop", "laptop", "convertible", "tablet", "handset"}

// Watcher follows logind over one connection to the system bus.
type Watcher struct {
	conn    *dbus.Conn
	signals chan *dbus.Signal
	lock    *os.File // logind waits with the sleep or the power-off until this is closed
	// Chassis: the kind of this device as hostnamed gives it, "" when it does not answer.
	Chassis string
}

// Open connects to the system bus, subscribes and takes the delay lock. An error: no system bus or no logind here.
func Open(ctx context.Context) (*Watcher, error) {
	conn, err := dbus.ConnectSystemBus(dbus.WithSignalHandler(dbus.NewSequentialSignalHandler()))
	if err != nil {
		return nil, fmt.Errorf("system bus: %w", err)
	}
	return open(ctx, conn)
}

func open(ctx context.Context, conn *dbus.Conn) (*Watcher, error) {
	w := &Watcher{conn: conn, signals: make(chan *dbus.Signal, 16)}
	conn.Signal(w.signals)
	// No error: a host without hostnamed announces its sleep all the same.
	if v, err := conn.Object(hostName, hostPath).GetProperty(hostName + ".Chassis"); err == nil {
		w.Chassis, _ = v.Value().(string)
	}
	members := []string{signalSleep}
	if w.PowersOff() {
		members = append(members, signalShutdown)
	}
	for _, m := range members {
		if err := conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(loginName), dbus.WithMatchObjectPath(loginPath),
			dbus.WithMatchInterface(loginManager), dbus.WithMatchMember(m)); err != nil {
			w.Close()
			return nil, fmt.Errorf("subscribe to %s: %w", m, err)
		}
	}
	if err := w.hold(ctx); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

// PowersOff: this is a device people switch off, so its power-off is an event.
func (w *Watcher) PowersOff() bool { return slices.Contains(personal, w.Chassis) }

// Close gives the lock back and ends the connection.
func (w *Watcher) Close() {
	w.release()
	_ = w.conn.Close()
}

// hold takes the delay lock: logind then waits before it sleeps or powers off, at most InhibitDelayMaxSec.
func (w *Watcher) hold(ctx context.Context) error {
	if w.lock != nil {
		return nil
	}
	what := "sleep"
	if w.PowersOff() {
		what = "sleep:shutdown"
	}
	var fd dbus.UnixFD
	err := w.conn.Object(loginName, loginPath).CallWithContext(ctx, loginManager+".Inhibit", 0, what, "Vördr agent",
		"Tells the hub that this host goes away", "delay").Store(&fd)
	if err != nil {
		return fmt.Errorf("delay lock: %w", err)
	}
	// A program the agent starts must not inherit the lock: it would hold up every sleep while it runs.
	unix.CloseOnExec(int(fd))
	w.lock = os.NewFile(uintptr(fd), "logind-delay-lock")
	return nil
}

func (w *Watcher) release() {
	if w.lock != nil {
		_ = w.lock.Close()
		w.lock = nil
	}
}

// errBusClosed: the connection to the system bus ended.
var errBusClosed = errors.New("the connection to the system bus ended")

// Run calls on for every event and lets the host go on once it returned. It ends with ctx (nil) or with an error, after
// which only a new Watcher hears anything.
func (w *Watcher) Run(ctx context.Context, on func(Event)) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case s, ok := <-w.signals:
			if !ok {
				return errBusClosed
			}
			event, begins, known := read(s)
			if !known || !w.fromLogind(ctx, s.Sender) {
				continue
			}
			if !begins { // awake again, or the shutdown was called off
				if err := w.hold(ctx); err != nil && ctx.Err() == nil {
					return err
				}
				continue
			}
			if event != "" {
				on(event)
			}
			w.release()
		}
	}
}

// read says what a signal means; event "" with known: a shutdown that is no event (a reboot).
func read(s *dbus.Signal) (event Event, begins, known bool) {
	if s.Path != loginPath || len(s.Body) == 0 {
		return "", false, false
	}
	begins, ok := s.Body[0].(bool)
	if !ok {
		return "", false, false
	}
	switch s.Name {
	case loginManager + "." + signalSleep:
		return Sleep, begins, true
	case loginManager + "." + signalShutdown:
		if len(s.Body) < 2 {
			return "", false, false
		}
		meta, _ := s.Body[1].(map[string]dbus.Variant)
		if kind, _ := meta["type"].Value().(string); kind == "power-off" || kind == "halt" {
			return PowerOff, begins, true
		}
		return "", begins, true
	}
	return "", false, false
}

// fromLogind: the bus lets any local account send a signal straight to this connection, past the subscription. Only one
// from whoever owns logind's name counts: otherwise any account could make a missing host look asleep.
func (w *Watcher) fromLogind(ctx context.Context, sender string) bool {
	var owner string
	err := w.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, loginName).Store(&owner)
	return err == nil && sender != "" && owner == sender
}
