package agent

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// SecurityInventoryTimeout bounds one search of the security inventory, as for `vordr-agent inventory`; a search that
// ran out of time says so (scan_incomplete).
const SecurityInventoryTimeout = 15 * time.Minute

// SecurityInventory returns what reads the security inventory of this Windows host (design/security-findings.md 3.1,
// ADR-0215) with the roots of agent.yaml security_inventory, and nil on any other system. The client sends it after
// each check to a hub that announced wire.FeatureSystemInventory; the hub checks findings lists against it and reads
// nothing on the host (ADR-0216).
func SecurityInventory(cfg policy.Config, version string) func(ctx context.Context) secinv.Inventory {
	sys, ok := secinv.Local()
	if !ok {
		return nil
	}
	opt := secinv.Options{Node: cfg.Node, AgentVersion: version, Roots: cfg.SecurityInventory.Roots,
		Scopes: SecurityScopes(cfg)}
	return func(ctx context.Context) secinv.Inventory {
		ctx, cancel := context.WithTimeout(ctx, SecurityInventoryTimeout)
		defer cancel()
		return secinv.Collect(ctx, sys, opt)
	}
}

// SecurityScopes: what agent.yaml lets an install job do, so that a remedy says whether Vördr can fix a finding by a
// button - the allowed scopes, and the apps that name a winget package.
func SecurityScopes(cfg policy.Config) secinv.Scopes {
	s := secinv.Scopes{Allowed: append([]string{}, cfg.Install.AllowedScopes...), Apps: map[string]string{}}
	for _, a := range cfg.Apps {
		if a.Source == "winget-package" && protocol.ValidAppID(a.ID) {
			s.Apps[strings.ToLower(a.Package)] = a.ID
		}
	}
	return s
}

// systemInventoryMessage is the message for an inventory, within wire.MaxSystemInventory: without the applications
// when it would be larger (the hub matches without them), and none (false) when it still is - the log says so, the hub
// keeps the last one.
func systemInventoryMessage(in secinv.Inventory, logger *log.Logger) (wire.SystemInventory, bool) {
	msg := wire.SystemInventory{T: wire.TSystemInventory, Inventory: in}
	if fits(msg) {
		return msg, true
	}
	n := len(msg.Dotnet.Applications)
	msg.Dotnet.Applications = []secinv.Application{}
	if fits(msg) {
		logger.Printf("system inventory: sent without its %d applications - larger than the hub takes", n)
		return msg, true
	}
	logger.Printf("system inventory: not sent - larger than the hub takes (%d bytes) even without the applications",
		wire.MaxSystemInventory)
	return msg, false
}

func fits(msg wire.SystemInventory) bool {
	raw, err := json.Marshal(msg)
	return err == nil && len(raw) <= wire.MaxSystemInventory
}

// startSecurityInventory reads the security inventory in the background and sends it over the approved session of
// that moment, if its hub takes it. In the background because the search takes up to SecurityInventoryTimeout, and
// neither the check nor an install waits for it; one at a time, so a check while one runs starts none. A session that
// ends cancels nothing: the next one gets the result.
func (c *Client) startSecurityInventory() {
	c.stateMu.Lock()
	if c.secinvRunning {
		c.stateMu.Unlock()
		return
	}
	c.secinvRunning = true
	c.stateMu.Unlock()
	ctx := c.root()
	go func() {
		defer func() {
			c.stateMu.Lock()
			c.secinvRunning = false
			c.stateMu.Unlock()
		}()
		msg, ok := systemInventoryMessage(c.SecurityInventory(ctx), c.Log)
		if !ok || ctx.Err() != nil || !c.hubAccepts(wire.FeatureSystemInventory) {
			return
		}
		if err := c.sendNow(msg); err != nil {
			c.Log.Printf("system inventory not sent: %v", err)
		}
	}()
}
