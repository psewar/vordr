package live

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/psewar/vordr/internal/protocol"
)

type fakeHost struct {
	busy, total uint64
	services    []Service
	start       map[string]Start
	protected   map[string]bool
	pools       []Unit
	sites       []Unit
	poolsErr    error
	noIIS       bool
	reads       atomic.Int32
	done        []string
	doErr       error
	hold        chan struct{}
}

func (f *fakeHost) CPU() (uint64, uint64, bool) {
	f.busy, f.total = f.busy+25, f.total+100
	return f.busy, f.total, true
}
func (*fakeHost) Memory() (Memory, bool) { return Memory{Total: 100, Used: 40}, true }
func (*fakeHost) Volumes() []Volume      { return []Volume{{Path: `C:\`, Size: 10, Free: 5}} }
func (f *fakeHost) Services() ([]Service, error) {
	f.reads.Add(1)
	return f.services, nil
}
func (f *fakeHost) ServiceStart(name string) (Start, bool)   { return f.start[name], f.protected[name] }
func (f *fakeHost) HasWebServer() bool                       { return !f.noIIS }
func (f *fakeHost) AppPools(context.Context) ([]Unit, error) { return f.pools, f.poolsErr }
func (f *fakeHost) Sites(context.Context) ([]Unit, error)    { return f.sites, nil }
func (f *fakeHost) Do(_ context.Context, a Action, k Kind, n string) error {
	if f.hold != nil {
		<-f.hold
	}
	f.done = append(f.done, fmt.Sprintf("%s %s %s", a, k, n))
	return f.doErr
}

func fixture() (*fakeHost, *Reader) {
	h := &fakeHost{
		services: []Service{{"ShopWorker", "Shop: Worker", StateRunning}, {"ShopOld", "ShopOld", StateStopped},
			{"Agent", "Shop: Agent", StateRunning}, {"Spooler", "Print Spooler", StateRunning}, {"Shop\x07", "x", StateRunning}},
		start:     map[string]Start{"ShopWorker": StartAuto, "ShopOld": StartDisabled, "Agent": StartAuto},
		protected: map[string]bool{"Agent": true},
		pools:     []Unit{{Name: "Shop", State: StateRunning, Start: StartAuto}, {Name: "Cockpit", State: StateRunning, Start: StartAuto}},
		sites:     []Unit{{Name: "shop.example", State: StateRunning, Start: StartAuto, Uses: []string{"SHOP"}}},
	}
	return h, &Reader{Host: h, Config: Config{Enabled: true, Control: true, Services: []string{"shop*"},
		AppPools: []string{"*"}, Sites: []string{"*.example"}, Protect: []string{"cockpit"}}}
}

func TestUnitsAreThoseOfTheLists(t *testing.T) {
	h, r := fixture()
	units, unread, cut := r.Units(context.Background())
	var got []string
	for _, u := range units {
		got = append(got, fmt.Sprintf("%s %s control=%v", u.Kind, u.Name, u.Control))
		if u.Key != Key(u.Kind, strings.ToUpper(u.Name)) || !ValidKey(u.Key) {
			t.Errorf("%s: key %q", u.Name, u.Key)
		}
	}
	want := []string{"service Agent control=false", "service ShopOld control=true", "service ShopWorker control=true",
		"app_pool Cockpit control=false", "app_pool Shop control=true", "site shop.example control=true"}
	if !slices.Equal(got, want) || len(unread) > 0 || cut {
		t.Fatalf("got %v\nwant %v (%v %v)", got, want, unread, cut)
	}
	if !slices.Equal(units[4].UsedBy, []string{"shop.example"}) || units[1].Display != "" || units[2].Display != "Shop: Worker" {
		t.Errorf("%+v", units)
	}

	h.poolsErr = errors.New("denied")
	if units, unread, _ := r.Units(context.Background()); !slices.Equal(unread, []Kind{KindAppPool}) || len(units) != 4 {
		t.Errorf("unreadable pools: %v %v", units, unread)
	}
	h.noIIS = true
	if k := r.Kinds(); !slices.Equal(k, []Kind{KindService}) {
		t.Errorf("without IIS: %v", k)
	}
	h.services = nil
	for i := range MaxUnits + 1 {
		h.services = append(h.services, Service{Name: fmt.Sprintf("shop%d", i)})
	}
	if units, _, cut := r.Units(context.Background()); len(units) != MaxUnits || !cut {
		t.Errorf("%d units, cut %v", len(units), cut)
	}
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		pattern, s string
		want       bool
	}{{"Shop", "shop", true}, {"Shop", "shops", false}, {"shop*", "Shop.Web", true}, {"*web", "Shop.Web", true},
		{"s*p*b", "Shop.Web", true}, {"ab*ba", "aba", false}, {"*x*", "Shop", false}, {"*", "", true}} {
		if got := Match(c.pattern, c.s); got != c.want {
			t.Errorf("%q %q: %v", c.pattern, c.s, got)
		}
	}
}

func TestScopesAgreeWithTheProtocol(t *testing.T) {
	key := Key(KindSite, "a")
	for _, a := range append([]Action{"delete", ""}, Actions...) {
		for _, k := range append([]Kind{"task", ""}, Kinds...) {
			for _, key := range []string{key, key[1:], strings.ToUpper(key) + "Z", "", key + ":"} {
				s := Scope{a, k, key}.String()
				got, ok := ParseScope(s)
				if ok != protocol.ValidControlScope(s) || ok && got.String() != s {
					t.Errorf("%q: %v here, %v in the protocol", s, ok, !ok)
				}
			}
		}
	}
	if !protocol.ValidControlScope(Scope{ActionEnable, KindSite, key}.String()) {
		t.Error("a valid scope is refused")
	}
}

func TestControl(t *testing.T) {
	key := func(k Kind, n string) string { return Key(k, n) }
	for name, c := range map[string]struct {
		scope  Scope
		change func(*fakeHost, *Reader)
		want   protocol.Code
		done   string
	}{
		"stop":                {scope: Scope{ActionStop, KindService, key(KindService, "ShopWorker")}, want: protocol.CodeOK, done: "stop service ShopWorker"},
		"disable a site":      {scope: Scope{ActionDisable, KindSite, key(KindSite, "shop.example")}, want: protocol.CodeOK, done: "disable site shop.example"},
		"enable a disabled":   {scope: Scope{ActionEnable, KindService, key(KindService, "ShopOld")}, want: protocol.CodeOK, done: "enable service ShopOld"},
		"start a disabled":    {scope: Scope{ActionStart, KindService, key(KindService, "ShopOld")}, want: protocol.CodeRejectedNotAllowed},
		"protected":           {scope: Scope{ActionStop, KindService, key(KindService, "Agent")}, want: protocol.CodeRejectedNotAllowed},
		"in protect":          {scope: Scope{ActionStop, KindAppPool, key(KindAppPool, "Cockpit")}, want: protocol.CodeRejectedNotAllowed},
		"not in the lists":    {scope: Scope{ActionStop, KindService, key(KindService, "Spooler")}, want: protocol.CodeRejectedChanged},
		"key of another kind": {scope: Scope{ActionStop, KindSite, key(KindAppPool, "Shop")}, want: protocol.CodeRejectedChanged},
		"control off": {scope: Scope{ActionStop, KindService, key(KindService, "ShopWorker")},
			change: func(_ *fakeHost, r *Reader) { r.Config.Control = false }, want: protocol.CodeRejectedNotAllowed},
		"no web server": {scope: Scope{ActionStop, KindSite, key(KindSite, "shop.example")},
			change: func(h *fakeHost, _ *Reader) { h.noIIS = true }, want: protocol.CodeRejectedChanged},
		"needed": {scope: Scope{ActionStop, KindService, key(KindService, "ShopWorker")},
			change: func(h *fakeHost, _ *Reader) { h.doErr = &NeededError{By: []string{"B"}} }, want: protocol.CodeRejectedInUse, done: "stop service ShopWorker"},
		"tool": {scope: Scope{ActionStop, KindAppPool, key(KindAppPool, "Shop")},
			change: func(h *fakeHost, _ *Reader) { h.doErr = fmt.Errorf("%w: x", ErrTool) }, want: protocol.CodeFailedTool, done: "stop app_pool Shop"},
		"not in the state": {scope: Scope{ActionStop, KindAppPool, key(KindAppPool, "Shop")},
			change: func(h *fakeHost, _ *Reader) { h.doErr = errors.New("still running") }, want: protocol.CodeFailedVerification, done: "stop app_pool Shop"},
	} {
		h, r := fixture()
		if c.change != nil {
			c.change(h, r)
		}
		code, detail := (&Controller{Reader: r}).Run(context.Background(), c.scope)
		if code != c.want || strings.Join(h.done, ",") != c.done {
			t.Errorf("%s: %s %q, did %v", name, code, detail, h.done)
		}
	}
}

func TestOneControlAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, r := fixture()
		h.hold = make(chan struct{})
		c := &Controller{Reader: r}
		scope := Scope{ActionStop, KindService, Key(KindService, "ShopWorker")}
		go c.Run(context.Background(), scope)
		synctest.Wait()
		if code, _ := c.Run(context.Background(), scope); code != protocol.CodeRejectedBusy {
			t.Error(code)
		}
		close(h.hold)
	})
}

func TestWatchEndsByItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, r := fixture()
		var got []Snapshot
		w := NewWatcher(r, func(s Snapshot) error { got = append(got, s); return nil })
		time.Sleep(time.Hour)
		if h.reads.Load() > 0 || h.total > 0 {
			t.Fatal("read while nobody watched")
		}
		w.Watch(t.Context(), true)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		w.Watch(t.Context(), true) // looks on: until 50 s
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(got) != 10 || h.reads.Load() != 4 {
			t.Fatalf("%d snapshots, %d reads of the services", len(got), h.reads.Load())
		}
		if s := got[0]; s.CPU == nil || *s.CPU != 25 || s.Memory == nil || len(s.Volumes) != 1 || len(s.Units) != 6 {
			t.Errorf("%+v", s)
		}
		w.Watch(t.Context(), true)
		time.Sleep(2 * time.Second)
		w.Changed()
		synctest.Wait()
		if h.reads.Load() != 6 {
			t.Errorf("%d reads after a change", h.reads.Load())
		}
		time.Sleep(time.Minute)
	})
}

func TestAnOverviewReadsLess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, r := fixture()
		sent := 0
		w := NewWatcher(r, func(Snapshot) error { sent++; return nil })
		for range 6 {
			w.Watch(t.Context(), false)
			time.Sleep(20 * time.Second)
		}
		synctest.Wait()
		if sent > 9 || h.reads.Load() != 2 {
			t.Fatalf("two minutes: %d snapshots, %d reads of the services", sent, h.reads.Load())
		}
		w.Watch(t.Context(), true)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if h.reads.Load() != 3 {
			t.Errorf("opened: %d reads", h.reads.Load())
		}
		time.Sleep(time.Minute)
	})
}

func TestWatchEndsWithTheSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, r := fixture()
		n := 0
		w := NewWatcher(r, func(Snapshot) error { n++; return errors.New("closed") })
		w.Watch(t.Context(), true)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if n != 1 || w.running {
			t.Fatalf("%d sent, running %v", n, w.running)
		}
	})
}

func TestShare(t *testing.T) {
	if p := share(1, 3); p == nil || *p != 33 {
		t.Error(p)
	}
	if share(0, 0) != nil || share(5, 4) != nil {
		t.Error("a share of nothing")
	}
}

func TestIISStates(t *testing.T) {
	states, names, err := parseStates([]byte("APPPOOL \"Shop & Co (old)\" (MgdVersion:v4.0,MgdMode:Integrated,state:Started)\r\n" +
		"APPPOOL \"Old\" (MgdVersion:,MgdMode:Integrated,state:Stopped)\r\n"))
	if err != nil || !slices.Equal(names, []string{"Shop & Co (old)", "Old"}) || states["Shop & Co (old)"] != StateRunning ||
		states["Old"] != StateStopped {
		t.Errorf("%v %v %v", states, names, err)
	}
	states, names, err = parseStates([]byte("SITE \"a (state:Started)\" (id:7,bindings:http/*:81:a,https/*:444:b,state:Stopping)\r\n" +
		"SITE \"b\" (id:1,bindings:,state:Unknown)\r\n"))
	if err != nil || !slices.Equal(names, []string{"a (state:Started)", "b"}) || states["a (state:Started)"] != StateStopping ||
		states["b"] != StateUnknown {
		t.Errorf("%v %v %v", states, names, err)
	}
	if _, names, err := parseStates(nil); err != nil || len(names) > 0 {
		t.Errorf("none: %v %v", names, err)
	}
	for raw, want := range map[string]string{
		"ERROR ( message:Configuration error \r\r\nDescription: Access denied\r\r\n. )\r\n": "Access denied",
		"SITE \"a\" (id:1,bindings:,state:Started)\r\nSITE \"b\" (id:2,bin":                 "bin",
	} {
		if _, _, err := parseStates([]byte(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

// Rules for attacks take a call of appcmd that could show the passwords of IIS as one: its XML, its configuration, or
// single attributes. The agent asks for nothing of it.
func TestIISIsNotAskedForItsConfiguration(t *testing.T) {
	for _, object := range []string{"site", "apppool"} {
		for _, a := range listArgs(object) {
			if strings.HasPrefix(a, "/") || strings.HasPrefix(a, "-") {
				t.Errorf("%s: argument %q", object, a)
			}
		}
	}
}

func TestIISConfig(t *testing.T) {
	c, err := parseIISConfig([]byte("\xef\xbb\xbf" + `<?xml version="1.0" encoding="UTF-8"?>
<configuration><system.applicationHost>
  <applicationPools><add name="Shop" /><add name="Old" autoStart="false" />
    <applicationPoolDefaults autoStart="true" /></applicationPools>
  <sites>
    <site name="shop" id="1"><application path="/" applicationPool="Shop" /><application path="/api" applicationPool="Api" />
      <application path="/b" applicationPool="Shop" /></site>
    <site name="plain" id="2" serverAutoStart="false"><application path="/" /></site>
    <siteDefaults serverAutoStart="true" /><applicationDefaults applicationPool="Common" />
  </sites>
</system.applicationHost></configuration>`))
	if err != nil || c.poolStart["Shop"] != StartAuto || c.poolStart["Old"] != StartManual || c.siteStart["shop"] != StartAuto ||
		c.siteStart["plain"] != StartManual || !slices.Equal(c.sitePools["shop"], []string{"Shop", "Api"}) ||
		!slices.Equal(c.sitePools["plain"], []string{"Common"}) {
		t.Errorf("%+v %v", c, err)
	}
}
