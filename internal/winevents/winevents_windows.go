//go:build windows

package winevents

import (
	"context"
	"errors"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/psewar/vordr/internal/detection"
)

var (
	wevtapi      = windows.NewLazySystemDLL("wevtapi.dll")
	evtSubscribe = wevtapi.NewProc("EvtSubscribe")
	evtNext      = wevtapi.NewProc("EvtNext")
	evtRender    = wevtapi.NewProc("EvtRender")
	evtClose     = wevtapi.NewProc("EvtClose")
)

const (
	evtSubscribeToFutureEvents = 1
	evtRenderEventXML          = 1
	errEvtChannelNotFound      = windows.Errno(15007)
	readBatch                  = 64
	// An event larger than this is counted as dropped instead of growing the render buffer further.
	maxRenderChars = 1 << 20
)

// Supported reports whether this platform can read events: Windows with the event log API.
func Supported() bool {
	return wevtapi.Load() == nil
}

// Start subscribes to the ids of every query's channel from now on, without the events already logged, and reads them
// in the background until ctx ends. A channel that cannot be subscribed keeps its state in every Take.
func Start(ctx context.Context, queries []detection.Query, perMinute int, now func() time.Time) *Watcher {
	qs := usableQueries(queries)
	w := newWatcher(qs, perMinute, now)
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if !Supported() || err != nil {
		for _, q := range qs {
			w.setState(q.Channel, detection.ChannelFailed)
		}
		go func() {
			<-ctx.Done()
			if err == nil {
				windows.CloseHandle(stop)
			}
			close(w.done)
		}()
		return w
	}
	var subs []*subscription
	for _, q := range qs {
		got, state := subscribeChannel(q, maxTerms)
		w.setState(q.Channel, state)
		subs = append(subs, got...)
	}
	var wg sync.WaitGroup
	for _, s := range subs {
		wg.Go(func() { s.run(w, stop) })
	}
	go func() {
		<-ctx.Done()
		windows.SetEvent(stop)
		wg.Wait()
		windows.CloseHandle(stop)
		close(w.done)
	}()
	return w
}

// subscribeChannel subscribes to every XPath query of the channel's ids. If one of them fails, the others are closed
// again: a channel is read completely or not at all.
func subscribeChannel(q detection.Query, limit int) ([]*subscription, detection.ChannelState) {
	var subs []*subscription
	for _, x := range xpathQueries(q.IDs, limit) {
		s, state := subscribe(q.Channel, x)
		if state != detection.ChannelOK {
			for _, done := range subs {
				done.close()
			}
			return nil, state
		}
		subs = append(subs, s)
	}
	return subs, detection.ChannelOK
}

type subscription struct {
	channel string
	handle  uintptr
	signal  windows.Handle
}

func subscribe(channel, query string) (*subscription, detection.ChannelState) {
	ch, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return nil, detection.ChannelFailed
	}
	q, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return nil, detection.ChannelFailed
	}
	signal, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, detection.ChannelFailed
	}
	h, _, callErr := evtSubscribe.Call(0, uintptr(signal), uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)),
		0, 0, 0, evtSubscribeToFutureEvents)
	if h == 0 {
		windows.CloseHandle(signal)
		return nil, stateOf(callErr)
	}
	return &subscription{channel: channel, handle: h, signal: signal}, detection.ChannelOK
}

func stateOf(err error) detection.ChannelState {
	var errno windows.Errno
	if !errors.As(err, &errno) {
		return detection.ChannelFailed
	}
	switch errno {
	case errEvtChannelNotFound:
		return detection.ChannelMissing
	case windows.ERROR_ACCESS_DENIED:
		return detection.ChannelDenied
	}
	return detection.ChannelFailed
}

func (s *subscription) close() {
	evtClose.Call(s.handle)
	windows.CloseHandle(s.signal)
}

// run reads what arrived and waits for the subscription's signal until stop is set. A read that fails marks the
// channel failed and ends the subscription.
func (s *subscription) run(w *Watcher, stop windows.Handle) {
	defer s.close()
	handles := make([]uintptr, readBatch)
	buf := make([]uint16, 8192)
	for {
		// Reset before reading: an event that arrives while reading sets the signal again. The subscription sets its
		// signal only after a read has returned ERROR_NO_MORE_ITEMS, so the first read comes before the first wait.
		windows.ResetEvent(s.signal)
		if !s.drain(w, stop, handles, &buf) {
			w.setState(s.channel, detection.ChannelFailed)
			return
		}
		got, err := windows.WaitForMultipleObjects([]windows.Handle{stop, s.signal}, false, windows.INFINITE)
		if err != nil || got != windows.WAIT_OBJECT_0+1 {
			return
		}
	}
}

func (s *subscription) drain(w *Watcher, stop windows.Handle, handles []uintptr, buf *[]uint16) bool {
	for {
		if got, _ := windows.WaitForSingleObject(stop, 0); got == windows.WAIT_OBJECT_0 {
			return true
		}
		var n uint32
		ok, _, err := evtNext.Call(s.handle, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 0, 0,
			uintptr(unsafe.Pointer(&n)))
		if ok == 0 {
			var errno windows.Errno
			return errors.As(err, &errno) && (errno == windows.ERROR_NO_MORE_ITEMS || errno == windows.ERROR_TIMEOUT)
		}
		admitted := w.admit(int(n))
		for i, h := range handles[:n] {
			if i < admitted {
				s.forward(w, h, buf)
			}
			evtClose.Call(h)
		}
	}
}

func (s *subscription) forward(w *Watcher, h uintptr, buf *[]uint16) {
	text, ok := render(h, buf)
	if !ok {
		w.drop(1)
		return
	}
	ev, part, ok := parseEvent(s.channel, []byte(text))
	if !ok {
		w.drop(1)
		return
	}
	w.add(ev, part)
}

func render(h uintptr, buf *[]uint16) (string, bool) {
	for {
		var used, props uint32
		ok, _, err := evtRender.Call(0, h, evtRenderEventXML, uintptr(len(*buf)*2), uintptr(unsafe.Pointer(&(*buf)[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if ok != 0 {
			return windows.UTF16ToString((*buf)[:used/2]), true
		}
		var errno windows.Errno
		if !errors.As(err, &errno) || errno != windows.ERROR_INSUFFICIENT_BUFFER || int(used/2) > maxRenderChars {
			return "", false
		}
		*buf = make([]uint16, used/2+1)
	}
}
