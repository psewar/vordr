package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/images"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/software"
	"github.com/psewar/vordr/internal/target"
	"github.com/psewar/vordr/internal/wire"
)

// SoftwareReader looks at the containers and services agent.yaml names under software (ADR-0288). logf gets why an
// appliance's services could not be read (ADR-0290).
func SoftwareReader(cfg policy.Config, logf func(string, ...any)) *software.Reader {
	engine := images.NewEngine(containerSocket)
	if e := cfg.Packages.ContainerEngine; e != "" { // through the allowlist proxy, list only (ADR-0272)
		engine = images.NewProxiedEngine(e)
	}
	r := software.NewReader(cfg.Software, engine)
	if cfg.Target != nil { // never the services of the host the instance runs on
		r.Services = targetServices(cfg.Target, logf)
	}
	return r
}

// targetServices reads the services of the appliance an instance speaks for (ADR-0290). logf gets a reason once, until it
// changes or a look works again.
func targetServices(t *policy.Target, logf func(string, ...any)) software.Services {
	last := ""
	return func(ctx context.Context, patterns []string) ([]software.Entry, bool) {
		all, res := listTargetServices(ctx, t)
		if res.OK() {
			last = ""
			return software.Named(all, patterns), true
		}
		if reason := string(res.Code) + " " + res.Detail; reason != last {
			logf("services of the appliance not read: %s", reason)
			last = reason
		}
		return nil, false
	}
}

func listTargetServices(ctx context.Context, t *policy.Target) ([]software.Entry, target.Result) {
	d, res := target.Open(t)
	if !res.OK() {
		return nil, res
	}
	lister, ok := d.(target.ServiceLister)
	if !ok {
		return nil, target.Result{Code: protocol.CodeRejectedUnsupported, Detail: "driver " + d.Name() + " lists no services"}
	}
	return lister.Services(ctx)
}

// Software looks at the host once a minute and sends what two looks agreed on, when that changed and with each check.
type Software struct {
	look    func(ctx context.Context) software.Look
	every   time.Duration
	mu      sync.Mutex
	settler software.Settler
	sent    *software.Report // the last one a session took
}

// NewSoftware: nil when agent.yaml asks for nothing.
func NewSoftware(cfg policy.Config, logf func(string, ...any)) *Software {
	if !cfg.Software.On() {
		return nil
	}
	every := software.Interval
	if cfg.Target != nil && len(cfg.Software.Services) > 0 {
		every = software.TargetInterval
	}
	return newSoftware(cfg.Software, SoftwareReader(cfg, logf).Look, every)
}

func newSoftware(cfg software.Config, look func(ctx context.Context) software.Look, every time.Duration) *Software {
	return &Software{look: look, every: every, settler: software.Settler{Config: cfg}}
}

// watchSoftware looks while an approved session's hub takes the reports; nothing is read for another one.
func (c *Client) watchSoftware(ctx context.Context) {
	tick := time.NewTicker(c.Software.every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if !c.hasSession() || !c.hubAccepts(wire.FeatureSoftware) {
			continue
		}
		lookCtx, cancel := context.WithTimeout(ctx, software.LookTimeout)
		look := c.Software.look(lookCtx)
		cancel()
		if ctx.Err() != nil {
			return
		}
		c.Software.mu.Lock()
		c.Software.settler.Add(look, c.Now())
		c.Software.mu.Unlock()
		c.sendSoftware(false)
	}
}

// sendSoftware sends what two looks agreed on, if it changed since the last time or always is set: with each check it
// goes along, so that a message the hub lost is made good.
func (c *Client) sendSoftware(always bool) {
	s := c.Software
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.settler.Report()
	if !ok || !always && s.sent != nil && sameSoftware(*s.sent, r) {
		return
	}
	if err := c.sendNow(softwareMessage(r)); err != nil {
		c.Log.Printf("software not sent: %v", err)
		return
	}
	s.sent = &r
}

func sameSoftware(a, b software.Report) bool {
	a.ReadAt = b.ReadAt
	return reflect.DeepEqual(a, b)
}

// softwareMessage fits a report into wire.MaxSoftware: entries that do not fit are left out, and Cut says so.
func softwareMessage(r software.Report) wire.Software {
	msg := wire.Software{T: wire.TSoftware, Report: r}
	for len(msg.Entries) > 0 {
		raw, err := json.Marshal(msg)
		if err == nil && len(raw) <= wire.MaxSoftware {
			break
		}
		msg.Entries, msg.Cut = msg.Entries[:len(msg.Entries)*3/4], true
	}
	return msg
}
