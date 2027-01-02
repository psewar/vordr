package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/hybrid"
	"github.com/psewar/vordr/internal/identity"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/versions"
	"github.com/psewar/vordr/internal/wire"
)

// Installer carries out install jobs on this host. A client without one cannot install and does not announce it.
type Installer interface {
	Install(ctx context.Context, req source.InstallRequest, installTimeout time.Duration,
		progress func(source.Progress)) source.InstallResult
	RebootRequired(ctx context.Context) bool
}

// progressGap: at most one progress message per gap within a phase; a new phase is sent at once.
const progressGap = time.Second

const (
	DefaultCheckInterval    = 6 * time.Hour
	DefaultCheckMinInterval = 5 * time.Minute // design 6.1: check at most every 5 minutes
	backoffMin              = time.Second
	backoffMax              = 30 * time.Second
	// refusedRetry: after a refusal (rejected, key mismatch, hub full) the agent asks again rarely; the operator
	// decides at the hub, hammering it changes nothing.
	refusedRetry = 10 * time.Minute
)

type Client struct {
	Cfg     policy.Config
	ID      *identity.Identity
	Version string
	Facts   facts.Host
	Checker Checker
	// Installer: nil when this host cannot install (no apt, not root); then install is not announced.
	Installer Installer
	// Updater: nil when this agent cannot replace itself (NewSelfUpdate says why); then agent_update is not announced.
	Updater *SelfUpdate
	// Health: the checks of agent.yaml health, run after an install run that changed packages; nil when none.
	Health *Health
	// Containers: starts containers again that ran before an install run and do not after it (a Docker upgrade
	// restarts the daemon); nil on a host without Docker.
	Containers *Containers
	// Rebooter: nil when this agent may not reboot its host (NewRebooter); then reboot is not announced.
	Rebooter *Rebooter
	// Inventory reads the packages of pip, pipx and npm; sent after each check to a hub that accepts it. nil: off
	// (packages.inventory: false). containers: the hub keeps container images (wire.FeatureContainers, ADR-0113).
	Inventory func(ctx context.Context, w Wants) wire.Inventory
	// SecurityInventory reads the security inventory of this Windows host; sent after each check that reached the
	// hub, to a hub that announced wire.FeatureSystemInventory (ADR-0216). nil: not Windows.
	SecurityInventory func(ctx context.Context) secinv.Inventory
	// Readings measures free space and the folders of agent.yaml; sent after each check that reached the hub, to a hub
	// that announced wire.FeatureReadings (ADR-0237). nil: a proxy instance, or a system that is not read.
	Readings func(ctx context.Context) readings.Readings
	// Software: which containers and named services run; sent when that changed and after each check, to a hub that
	// announced wire.FeatureSoftware (ADR-0288). nil: agent.yaml asks for none.
	Software *Software
	// Packages: pip/npm updates by button (packages.update); nil when agent.yaml allows none.
	Packages *PackageUpdates
	// Images: Compose services moved to the rebuild of their tag by button (image:<project>/<service> in
	// install.allowed_scopes, ADR-0119); nil when agent.yaml allows none.
	Images ImageUpdater
	// Backups: backups of this hypervisor's guests before they install (guest_backup, ADR-0096); nil elsewhere, then
	// backup is not announced.
	Backups *GuestBackups
	// Remover: takes away a .NET package nothing needs (remove.unused_dotnet, ADR-0228). OlderRemover: uninstalls an older
	// copy beside the newest version (remove.older_copies, ADR-0236). RunnerRemover: takes away a version a runner's update
	// left (remove.older_runner_versions, ADR-0238). OldFiles: deletes the old files of a watched folder (remove_old,
	// ADR-0248). nil elsewhere; without any, remove is not announced.
	Remover       *DotnetRemover
	OlderRemover  *OlderRemover
	RunnerRemover *RunnerRemover
	OldFiles      *OldFilesRemover
	// Investigations: investigate jobs (ADR-0252); nil without an investigate section, then investigate is not
	// announced. Detection: the forwarding of Windows events (ADR-0251); nil when off.
	Investigations *Investigations
	Detection      *Detection
	// Live: what the host shows while someone watches it, and its control jobs (ADR-0256, ADR-0257); nil when off.
	Live *Live
	Log  *log.Logger
	Now  func() time.Time

	CheckInterval time.Duration

	guard       *protocol.ReplayGuard
	checkMu     sync.Mutex // one apt operation at a time: a check or an install
	stateMu     sync.Mutex
	lastCheck   time.Time
	minGap      time.Duration
	lastInstall time.Time       // start of the last install run that changed packages (journal)
	send        func(any) error // the current approved session, for runs that outlive a session
	rootCtx     context.Context
	runs        sync.WaitGroup // install runs in progress; WaitRuns waits for them
	journalMu   sync.Mutex
	update      *updateMarker    // a self-update to confirm or report (settleUpdate)
	confirmed   chan struct{}    // closed when this agent, freshly installed, reached an approved session
	features    []string         // what the hub of the current session announced (wire.Feature*)
	hubKey      wire.HubKeyCheck // what the last challenge said about hub.public_key (ADR-0170)
	// verifyKey: the hub key jobs and vet answers of the current session must be signed with - the hybrid key the
	// challenge proved (ADR-0223, ADR-0225), else hub.public_key as agent.yaml pins it; under stateMu.
	verifyKey []byte
	running   map[string]bool           // jobs being carried out now, named in the hello (ADR-0114)
	rebooting bool                      // this agent asked for the host's reboot; it reports the reboot after the boot
	unsent    map[string]wire.JobStatus // final statuses without a journal that no session took (answer)
	// quietUntil: no heartbeat before this, the host said it goes away (Power); under stateMu.
	quietUntil time.Time
	// secinvRunning: a search of the security inventory runs (startSecurityInventory); under stateMu.
	secinvRunning bool
	// readingsRunning: a reading runs (startReadings); under stateMu.
	readingsRunning bool
	// installsUsed: the runs of install.burst in use right after lastInstall (journal, allowance); under stateMu.
	installsUsed float64
}

// startEvents forwards events on an approved session whose hub evaluates them (ADR-0251).
func (c *Client) startEvents(ctx context.Context, send func(any) error) {
	if c.Detection != nil && c.hubAccepts(wire.FeatureDetection) {
		go c.forwardEvents(ctx, send)
	}
}

// setFeatures keeps what the hub announced in its status; a hub that announces nothing gets no newer messages.
func (c *Client) setFeatures(f []string) {
	c.stateMu.Lock()
	c.features = f
	c.stateMu.Unlock()
}

// hubVerifyKey is the key jobs and vet answers must be signed with: the one the last login settled, or hub.public_key
// before any.
func (c *Client) hubVerifyKey() []byte {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.verifyKey != nil {
		return c.verifyKey
	}
	return c.Cfg.HubKey()
}

// hubAccepts reports whether the current hub announced a feature.
func (c *Client) hubAccepts(feature string) bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return slices.Contains(c.features, feature)
}

// extraEcosystems: the ecosystems beyond PyPI and npm whose locations the hub asked for (ADR-0243).
func (c *Client) extraEcosystems() []versions.Ecosystem {
	var out []versions.Ecosystem
	for _, e := range versions.Extras {
		if c.hubAccepts(wire.FeatureEcosystem(string(e))) {
			out = append(out, e)
		}
	}
	return out
}

func NewClient(cfg policy.Config, id *identity.Identity, version string, host facts.Host, checker Checker, logger *log.Logger) *Client {
	return &Client{Cfg: cfg, ID: id, Version: version, Facts: host, Checker: checker, Log: logger, Now: time.Now,
		CheckInterval: DefaultCheckInterval, guard: protocol.NewReplayGuard(), minGap: DefaultCheckMinInterval,
		confirmed: make(chan struct{}), running: map[string]bool{}}
}

// SetCheckMinInterval changes the minimum gap between two checks (tests).
func (c *Client) SetCheckMinInterval(d time.Duration) {
	c.stateMu.Lock()
	c.minGap = d
	c.stateMu.Unlock()
}

// Run keeps the tunnel up until ctx ends. An install run still in progress then is not stopped: WaitRuns waits for it.
func (c *Client) Run(ctx context.Context) {
	c.stateMu.Lock()
	c.rootCtx = ctx
	c.stateMu.Unlock()
	c.settleJournal()
	c.settleUpdate()
	if c.Software != nil {
		go c.watchSoftware(ctx)
	}
	backoff := backoffMin
	for ctx.Err() == nil {
		end := c.session(ctx)
		wait := backoff
		switch {
		case end.hubKey == wire.HubKeyMismatch:
			// Not the hub whose key agent.yaml pins: nothing about this host goes to it (ADR-0170). Its jobs would be
			// refused anyway; a changed hub key needs agent.yaml changed, so asking often changes nothing.
			c.Log.Printf("hub_key %s: the hub at %s does not sign its challenge with hub.public_key - not logging in, "+
				"asking again in %s", end.hubKey, c.Cfg.Hub.URL, refusedRetry)
			wait = refusedRetry
		case end.hubKey == wire.HubKeyDowngrade:
			// The hub at this URL signed before and does not now: whoever answers may have left the signature out.
			c.Log.Printf("hub_key %s: the hub at %s does not sign its challenge, but did before - not logging in, "+
				"asking again in %s: %s", end.hubKey, c.Cfg.Hub.URL, refusedRetry,
				hubSignedNote(c.Cfg, readHubSigned(c.Cfg)))
			wait = refusedRetry
		case end.hubKey == wire.HubKeyNotHybrid:
			// This agent knows the hub's hybrid key, and the challenge lacks its signature (ADR-0223).
			c.Log.Printf("hub_key %s: the hub at %s does not sign its challenge with its hybrid key, which this agent "+
				"knows - not logging in, asking again in %s: %s", end.hubKey, c.Cfg.Hub.URL, refusedRetry,
				hybridNote(c.Cfg))
			wait = refusedRetry
		case end.refused != wire.ReasonNone:
			c.Log.Printf("hub refused this agent: %s - asking again in %s", end.refused, refusedRetry)
			wait = refusedRetry
		case end.established:
			backoff, wait = backoffMin, backoffMin
		default:
			backoff = min(backoff*2, backoffMax)
		}
		if end.err != nil && ctx.Err() == nil {
			c.Log.Printf("tunnel: %v - reconnecting in %s", end.err, wait)
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

type sessionEnd struct {
	established bool              // the hub accepted the hello (pending or approved)
	refused     wire.StatusReason // the hub refused the hello
	hubKey      wire.HubKeyCheck  // HubKeyMismatch or HubKeyDowngrade: the agent did not log in (ADR-0170)
	err         error
}

func (c *Client) session(ctx context.Context) sessionEnd {
	tlsCfg, err := TLSConfig(c.Cfg.Hub.CAFile)
	if err != nil {
		return sessionEnd{err: err}
	}
	// The agent's own nonce, which the hub signs with its challenge (ADR-0170).
	nonce, header := wire.NewChallengeNonce()
	dialer := websocket.Dialer{TLSClientConfig: tlsCfg, HandshakeTimeout: 15 * time.Second}
	ws, _, err := dialer.DialContext(ctx, c.Cfg.Hub.URL, header)
	if err != nil {
		return sessionEnd{err: err}
	}
	conn := wire.NewConn(ws)
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-sctx.Done(); conn.Close() }()

	status, hubKey, err := c.login(conn, nonce)
	switch {
	case err != nil:
		return sessionEnd{err: err}
	case hubKey.Refused():
		return sessionEnd{hubKey: hubKey}
	case status.State == wire.StateRejected:
		return sessionEnd{refused: status.Reason}
	}
	// unsigned: a hub before ADR-0170, which the agent works with as before; its jobs are checked as always.
	c.Log.Printf("hub: %s (fingerprint %s, hub_key %s)", status.State, status.Fingerprint, hubKey)
	c.setFeatures(status.Features)
	approved := status.State == wire.StateApproved
	defer c.setSender(nil)
	defer c.Live.session(conn.Send)()

	go c.heartbeats(sctx, conn)
	if approved {
		c.approvedSession(conn.Send)
		go c.checkAndReport(sctx, conn)
		c.startEvents(sctx, conn.Send)
	}
	ticker := time.NewTicker(c.CheckInterval)
	defer ticker.Stop()
	msgs := make(chan received)
	go receive(sctx, conn, msgs)
	for {
		select {
		case <-ctx.Done():
			return sessionEnd{established: true}
		case <-ticker.C:
			if approved {
				go c.checkAndReport(sctx, conn)
			}
		case m := <-msgs:
			if m.err != nil {
				return sessionEnd{established: true, err: m.err}
			}
			switch m.t {
			case wire.THeartbeat:
			case wire.TStatus:
				var st wire.Status
				if json.Unmarshal(m.raw, &st) != nil {
					return sessionEnd{established: true, err: errors.New("bad status message")}
				}
				c.Log.Printf("hub: %s", st.State)
				c.setFeatures(st.Features)
				if st.State == wire.StateRejected {
					return sessionEnd{refused: st.Reason}
				}
				if st.State == wire.StateApproved && !approved {
					approved = true
					c.approvedSession(conn.Send)
					go c.checkAndReport(sctx, conn)
					c.startEvents(sctx, conn.Send)
				}
			case wire.TJob:
				var jm wire.JobMsg
				if json.Unmarshal(m.raw, &jm) != nil {
					return sessionEnd{established: true, err: errors.New("bad job message")}
				}
				c.runs.Add(1) // here, before Run can return and WaitRuns start
				go func() {
					defer c.runs.Done()
					c.handleJob(sctx, jm.Job, conn.Send)
				}()
			case wire.TWatch:
				var w wire.Watch
				if json.Unmarshal(m.raw, &w) != nil {
					return sessionEnd{established: true, err: errors.New("bad watch message")}
				}
				c.Live.watch(sctx, w.Detail)
			case wire.TAck:
				var a wire.Ack
				if json.Unmarshal(m.raw, &a) != nil || a.JobID == "" {
					return sessionEnd{established: true, err: errors.New("bad ack")}
				}
				c.acknowledged(a.JobID)
			case wire.TVetResult:
				var vr wire.VetResult
				if json.Unmarshal(m.raw, &vr) != nil {
					return sessionEnd{established: true, err: errors.New("bad vet result")}
				}
				if c.Packages != nil {
					c.Packages.deliver(vr) // the waiting run checks signature, job and node itself
				}
			default:
				return sessionEnd{established: true, err: errors.New("unexpected message " + m.t)}
			}
		}
	}
}

type received struct {
	t   string
	raw []byte
	err error
}

// receive forwards messages until the connection fails. The hub answers every heartbeat, so silence for
// IdleTimeout means the connection is dead.
func receive(ctx context.Context, conn *wire.Conn, out chan<- received) {
	for {
		t, raw, err := conn.Receive(wire.IdleTimeout)
		select {
		case out <- received{t, raw, err}:
		case <-ctx.Done():
			return // the session ended; nobody reads any more
		}
		if err != nil {
			return
		}
	}
}

// login answers the challenge with the hello and returns the hub's status. Before anything about this host goes out it
// checks the challenge's signature against hub.public_key and what state_dir remembers of this hub (ADR-0170): with
// HubKeyMismatch or HubKeyDowngrade it sends nothing but the close code of the refusal and returns no status. The first
// matches is remembered.
func (c *Client) login(conn *wire.Conn, agentNonce []byte) (wire.Status, wire.HubKeyCheck, error) {
	t, raw, err := conn.Receive(wire.HelloTimeout)
	if err != nil {
		return wire.Status{}, "", err
	}
	var ch wire.Challenge
	if t != wire.TChallenge || json.Unmarshal(raw, &ch) != nil || len(ch.Nonce) != wire.NonceSize {
		return wire.Status{}, "", errors.New("no valid challenge from the hub")
	}
	rec := readHubRecord(c.Cfg)
	pinned := c.Cfg.HubKey()
	check, proven := ch.CheckHubKey(agentNonce, pinned, rec.expected(pinned))
	hubKey := rec.judge(check, proven)
	verifyKey := pinned
	if proven != nil {
		verifyKey = proven // jobs and vet answers of this session come hybrid, signed by the key the challenge proved
	}
	c.stateMu.Lock()
	c.hubKey, c.verifyKey = hubKey, verifyKey
	c.stateMu.Unlock()
	if hubKey.Refused() {
		// Said as a fixed close code, so that the hub logs the refusal instead of a connection that just ended.
		_ = conn.CloseWith(hubKey.CloseCode())
		return wire.Status{}, hubKey, nil
	}
	if hubKey == wire.HubKeyMatches && rec.needsWrite(pinned, proven) {
		// From now on an unsigned challenge from this hub is a downgrade, and once the hub proved its hybrid key, an
		// Ed25519 signature alone is too (ADR-0225). Not kept: the next login tries again.
		if err := rememberHubSigned(c.Cfg, c.Now(), rec, proven); err != nil {
			c.Log.Printf("hub_key: the hub signs, but %s could not be written: %v", hubSignedPath(c.Cfg.StateDir), err)
		} else if proven != nil && !hybrid.IsHybrid(pinned) && rec.hybrid == nil {
			c.Log.Printf("hub_key: the hub at %s signs with its hybrid key (fingerprint %s); kept in %s, from now on "+
				"it must sign every job with it", c.Cfg.Hub.URL, hybrid.Fingerprint(proven), hubSignedPath(c.Cfg.StateDir))
		}
	}
	// The hello proves the key the hub takes: the hybrid key to a hub that offered hybrid signatures, the Ed25519
	// key alone to an older one, which refuses any other (ADR-0223).
	pub, sign := c.ID.Classical(), c.ID.SignClassical
	if slices.Contains(ch.Features, wire.FeatureHybrid) {
		pub, sign = c.ID.Public(), c.ID.Sign
	}
	verbs := c.Verbs()
	if !slices.Contains(ch.Features, wire.FeatureLive) {
		verbs = slices.DeleteFunc(verbs, func(v protocol.Verb) bool { return v == protocol.VerbControl })
	}
	host := c.Facts
	if !slices.Contains(ch.Features, wire.FeatureHardware) {
		host.Hardware = facts.Hardware{} // an older hub refuses a hello with it (ADR-0289)
	}
	hello := wire.Hello{T: wire.THello, Node: c.Cfg.Node, PublicKey: pub,
		Signature: sign(wire.HelloSigned(ch.Nonce, c.Cfg.Node, pub)), AgentVersion: c.Version,
		Facts: host, Verbs: verbs, Policy: Summary(c.Cfg, ch.Features...),
		LastInstall: c.lastInstallAt()}
	if hello.Policy.InstallBurst > 0 {
		hello.NextInstall = c.nextInstallAt()
	}
	if slices.Contains(ch.Features, wire.FeatureAck) {
		// Only to a hub that said so: an older one refuses a hello with a field it does not know.
		runs := c.runState()
		hello.Runs = &runs
	}
	if err := conn.Send(hello); err != nil {
		return wire.Status{}, hubKey, err
	}
	t, raw, err = conn.Receive(wire.HelloTimeout)
	if err != nil {
		return wire.Status{}, hubKey, err
	}
	var st wire.Status
	if t != wire.TStatus || json.Unmarshal(raw, &st) != nil {
		return wire.Status{}, hubKey, errors.New("no status after hello")
	}
	return st, hubKey, nil
}

// hubKeyState: what the challenge of the last connection said about hub.public_key; "" before the first.
func (c *Client) hubKeyState() wire.HubKeyCheck {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.hubKey
}

func (c *Client) heartbeats(ctx context.Context, conn *wire.Conn) {
	t := time.NewTicker(wire.HeartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if c.quiet() {
				continue
			}
			if conn.Send(wire.Heartbeat{T: wire.THeartbeat}) != nil {
				return
			}
		}
	}
}

// messageSender is the tunnel connection, or a stand-in in tests.
type messageSender interface {
	Send(v any) error
}

// checkAndReport runs one check and sends the report. The result code says whether the check ran; what it found
// (including a failed source) is in the report. Rate-limited also after a reconnect right after a check: the hub
// keeps the last report.
func (c *Client) checkAndReport(ctx context.Context, out messageSender) protocol.Code {
	if !c.checkMu.TryLock() {
		return protocol.CodeRejectedBusy
	}
	defer c.checkMu.Unlock()
	c.stateMu.Lock()
	recent := !c.lastCheck.IsZero() && c.Now().Sub(c.lastCheck) < c.minGap
	c.stateMu.Unlock()
	if recent {
		return protocol.CodeRejectedRateLimited
	}
	c.checkLocked(ctx, out)
	return protocol.CodeOK
}

// checkLocked checks and reports; the caller holds checkMu.
func (c *Client) checkLocked(ctx context.Context, out messageSender) {
	rep := c.Checker.Check(ctx)
	c.stateMu.Lock()
	c.lastCheck = c.Now()
	c.stateMu.Unlock()
	if err := out.Send(rep); err != nil {
		c.Log.Printf("report not sent: %v", err)
		return
	}
	if c.Inventory != nil && c.hubAccepts(wire.FeatureInventory) {
		if err := out.Send(c.Inventory(ctx, Wants{Containers: c.hubAccepts(wire.FeatureContainers),
			ImageContents: c.hubAccepts(wire.FeatureImageContents), Ecosystems: c.extraEcosystems()})); err != nil {
			c.Log.Printf("inventory not sent: %v", err)
		}
	}
	if c.SecurityInventory != nil && c.hubAccepts(wire.FeatureSystemInventory) {
		c.startSecurityInventory()
	}
	if c.Readings != nil && c.hubAccepts(wire.FeatureReadings) {
		c.startReadings()
	}
	if c.Software != nil && c.hubAccepts(wire.FeatureSoftware) {
		c.sendSoftware(true)
	}
}

// handleJob verifies a job against the pinned hub key and carries it out within the local policy.
func (c *Client) handleJob(ctx context.Context, sj protocol.SignedJob, send func(any) error) {
	j, reason := protocol.VerifyJob(sj, c.hubVerifyKey(), c.Cfg.Node, c.Now(), c.guard)
	if reason != protocol.InvalidNone {
		c.Log.Printf("job rejected: %s", reason)
		_ = send(wire.JobStatus{T: wire.TJobStatus, JobID: protocol.UntrustedJobID(sj.Payload),
			Code: protocol.CodeRejectedInvalidJob, Reason: reason})
		return
	}
	// From here until its final status is sent the job is running, and a hello says so (ADR-0114).
	c.setRunning(j.ID, true)
	defer c.setRunning(j.ID, false)
	switch j.Verb {
	case protocol.VerbCheck:
		code := c.checkAndReport(ctx, sender(send))
		c.Log.Printf("job %s check: %s", j.ID, code)
		st := wire.JobStatus{T: wire.TJobStatus, JobID: j.ID, Code: code}
		c.answer(send, st) // over a newer session, or kept for the next one
	case protocol.VerbInstall:
		c.install(j, send)
	case protocol.VerbRemove:
		c.change(j, send, c.removeRun)
	case protocol.VerbAgentUpdate:
		c.agentUpdate(j, send)
	case protocol.VerbReboot:
		c.rebootHost(j, send)
	case protocol.VerbBackup:
		c.backupGuest(j, send)
	case protocol.VerbInvestigate:
		c.investigateJob(j, send)
	case protocol.VerbControl:
		c.controlJob(j, send)
	default:
		c.Log.Printf("job %s %s: %s", j.ID, j.Verb, protocol.CodeRejectedUnsupported)
		_ = send(wire.JobStatus{T: wire.TJobStatus, JobID: j.ID, Code: protocol.CodeRejectedUnsupported})
	}
}

// Verbs this agent can carry out on this host; announced in the hello.
func (c *Client) Verbs() []protocol.Verb {
	verbs := []protocol.Verb{protocol.VerbCheck}
	if c.Installer != nil || c.Packages != nil || c.Images != nil {
		verbs = append(verbs, protocol.VerbInstall)
	}
	if c.Rebooter != nil {
		verbs = append(verbs, protocol.VerbReboot)
	}
	if c.Updater != nil {
		verbs = append(verbs, protocol.VerbAgentUpdate)
	}
	if c.Backups != nil {
		verbs = append(verbs, protocol.VerbBackup)
	}
	if c.Remover != nil || c.OlderRemover != nil || c.RunnerRemover != nil || c.OldFiles != nil {
		verbs = append(verbs, protocol.VerbRemove)
	}
	if c.Investigations != nil {
		verbs = append(verbs, protocol.VerbInvestigate)
	}
	if c.Live.controls() {
		verbs = append(verbs, protocol.VerbControl)
	}
	return verbs
}

// WaitRuns waits for install runs still in progress - after Run ended, before the process exits: dpkg is never
// left half way (the unit stops only the agent itself, KillMode=mixed).
func (c *Client) WaitRuns() { c.runs.Wait() }

func (c *Client) install(j protocol.Job, send func(any) error) { c.change(j, send, c.installRun) }

// change carries out a job that changes packages - an install or a removal - within the local policy (design 6.1 and
// 10.2). Once it changes packages it no longer belongs to the session that brought it: a broken tunnel must not stop a
// package manager half way. Progress and result then go out over whatever session is current, and a result that found
// none goes out from the run journal later. A job refused before that is answered where it came from.
func (c *Client) change(j protocol.Job, send func(any) error,
	run func(protocol.Job) (protocol.Code, string, *wire.RunSummary, bool)) {
	code, detail, summary, journaled := run(j)
	c.Log.Printf("job %s %s %s: %s", j.ID, j.Verb, j.Scope, code)
	if journaled {
		c.finishJournal(code, detail, summary)
		return
	}
	st := wire.JobStatus{T: wire.TJobStatus, JobID: j.ID, Code: code, Detail: detail}
	c.answer(send, st) // over a newer session, or kept for the next one
}

// tooSoon: the runs of install.burst are used up, and install.min_interval_h has not brought one back yet. With a burst
// of 1: the last run that changed packages started less than the interval ago.
func (c *Client) tooSoon() bool {
	next := c.nextInstallAt()
	return next != nil && c.Now().Before(*next)
}

// windowClosed reports whether w keeps job j out now. A job with a reason (a person asked for it outside the window,
// ADR-0087) is let through, and its reason goes into the log.
func (c *Client) windowClosed(w *policy.Window, j protocol.Job) bool {
	if w == nil || w.Contains(c.Now().In(time.Local)) {
		return false
	}
	if j.OutsideWindow == "" {
		return true
	}
	c.Log.Printf("job %s %s outside the window, reason: %q", j.ID, j.Verb, j.OutsideWindow)
	return false
}

// installRun checks the policy, runs the installer and reports what it found afterwards. journaled: the run got as
// far as the journal, so its result goes through it.
func (c *Client) installRun(j protocol.Job) (code protocol.Code, detail string, summary *wire.RunSummary,
	journaled bool) {
	in := c.Cfg.Install
	scope, _ := protocol.ParseScope(j.Scope) // VerifyJob accepts install only with a valid scope
	if scope.Kind == protocol.ScopePkg || scope.Kind == protocol.ScopeDeps {
		return c.packageRun(j, scope) // pip/npm: its own policy (packages.update) and its own checks
	}
	if scope.Images() {
		return c.imageRun(j, scope) // container images: the policy's image entries and their own checks (ADR-0119)
	}
	switch {
	case c.Installer == nil:
		return protocol.CodeRejectedUnsupported, "", nil, false
	case len(in.AllowedScopes) == 0:
		return protocol.CodeRejectedNotAllowed, "", nil, false
	case !slices.Contains(in.AllowedScopes, j.Scope):
		return protocol.CodeRejectedScopeNotAllowed, "", nil, false
	case c.windowClosed(in.Window, j):
		return protocol.CodeRejectedOutsideWindow, "", nil, false
	case c.tooSoon():
		return protocol.CodeRejectedRateLimited, "", nil, false
	}
	if !c.checkMu.TryLock() {
		return protocol.CodeRejectedBusy, "", nil, false
	}
	defer c.checkMu.Unlock()

	timeout := time.Duration(in.TimeoutMin) * time.Minute
	root := c.root()
	ctx, cancel := context.WithTimeout(root, timeout)
	defer cancel()
	var running []string // containers to bring back if the run stops them
	if c.Containers != nil {
		running = c.Containers.Running(ctx)
	}
	req := source.InstallRequest{Scope: scope, Package: c.appPackage(scope), Mode: in.Mode}
	req.BeforeChange = func() error {
		err := c.startJournal(j, running) // kept for the next start, should this run be cut short (ADR-0125)
		journaled = err == nil
		return err
	}
	start := c.Now()
	res := c.Installer.Install(ctx, req, 2*timeout, c.progressSender(j.ID))
	code, detail = res.Code, res.Detail
	after := context.WithoutCancel(root)
	switch {
	case root.Err() != nil && code != protocol.CodeOK:
		code = protocol.CodeInterrupted // the agent is stopping; whatever the run hit, it was cut short
	case code == protocol.CodeOK && c.Installer.RebootRequired(after):
		code = protocol.CodeOKRebootRequired
	}
	// Packages changed: containers that ran before run again, even if the run itself failed half way.
	var restarted []string
	if journaled && c.Containers != nil && root.Err() == nil {
		var failed []string
		restarted, failed = c.Containers.Restore(after, running)
		if len(restarted) > 0 {
			c.Log.Printf("job %s: containers that did not come back by themselves, started again: %v", j.ID, restarted)
		}
		if len(failed) > 0 {
			c.Log.Printf("job %s: containers that ran before and could not be started again: %v", j.ID, failed)
		}
	}
	// Packages changed and the run went through: does the host still do its job (agent.yaml health)?
	if journaled && c.Health != nil && (code == protocol.CodeOK || code == protocol.CodeOKRebootRequired) {
		c.progressSender(j.ID)(phaseAt(protocol.PhaseVerifying, 97))
		if failed := c.Health.Settle(after); failed != "" {
			c.Log.Printf("job %s: health after the run: %s", j.ID, failed)
			code, detail = protocol.CodeFailedHealth, "health: "+failed
		}
	}
	if journaled {
		summary = &wire.RunSummary{PackageCount: len(res.Packages), Seconds: int(c.Now().Sub(start).Seconds()),
			Packages: res.Packages[:min(len(res.Packages), wire.MaxSummaryPackages)], OutdatedServices: res.OutdatedServices,
			Replaced: res.Replaced, Restarted: restarted}
		summary.LogFile = c.writeRunLog(j.ID, res.Log)
		if len(res.Replaced) > 0 {
			c.Log.Printf("job %s: packages replaced by the run: %v", j.ID, res.Replaced)
		}
		c.Log.Printf("job %s install %s: %d packages in %s, log %s", j.ID, j.Scope, summary.PackageCount,
			time.Duration(summary.Seconds)*time.Second, summary.LogFile)
		if len(res.OutdatedServices) > 0 {
			c.Log.Printf("job %s: services still on replaced libraries: %v", j.ID, res.OutdatedServices)
		}
	}
	// What is pending now, so that Home Assistant's counts follow the run before its result arrives.
	c.checkLocked(after, sender(c.sendNow))
	return code, detail, summary, journaled
}

// runLogsKept: run logs on the host beyond these, oldest first, are removed.
const runLogsKept = 10

// writeRunLog keeps the package manager's output of a run in <state_dir>/runs/<job>.log; "" when there is none or it
// could not be written (the run's result does not depend on it).
func (c *Client) writeRunLog(jobID string, log []byte) string {
	if len(log) == 0 {
		return ""
	}
	dir := filepath.Join(c.Cfg.StateDir, "runs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		c.Log.Printf("run log: %v", err)
		return ""
	}
	path := filepath.Join(dir, jobID+".log")
	if err := os.WriteFile(path, log, 0o600); err != nil {
		c.Log.Printf("run log: %v", err)
		return ""
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) > runLogsKept {
		slices.SortFunc(entries, func(a, b os.DirEntry) int {
			ia, _ := a.Info()
			ib, _ := b.Info()
			return ia.ModTime().Compare(ib.ModTime())
		})
		for _, e := range entries[:len(entries)-runLogsKept] {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return path
}

func (c *Client) appPackage(scope protocol.Scope) string {
	for _, a := range c.Cfg.Apps {
		if scope.Kind == protocol.ScopeApp && a.ID == scope.App {
			return a.Package
		}
	}
	return ""
}

// progressSender forwards install progress: a new phase at once, otherwise at most once per progressGap.
func (c *Client) progressSender(jobID string) func(source.Progress) {
	var last source.Progress
	var sentAt time.Time
	return func(p source.Progress) {
		now := c.Now()
		if p == last || (p.Phase == last.Phase && now.Sub(sentAt) < progressGap) {
			return
		}
		if p.Phase != last.Phase {
			c.Log.Printf("job %s: %s", jobID, p.Phase) // the host's own record of where a run got to
		}
		last, sentAt = p, now
		pct := p.Percent
		_ = c.sendNow(wire.JobStatus{T: wire.TJobStatus, JobID: jobID, Phase: p.Phase, Progress: &pct, Item: p.Item})
	}
}

// approvedSession makes an approved session the way out for runs and sends a run result the hub has not had yet.
func (c *Client) approvedSession(send func(any) error) {
	c.setSender(send)
	c.flushUnsent()
	c.reportJournal()
	c.reportUpdate(send)
	c.reportReboot(send)
}

func (c *Client) setSender(send func(any) error) {
	c.stateMu.Lock()
	c.send = send
	c.stateMu.Unlock()
}

// errNoSession: no approved session right now; the run journal keeps the result.
var errNoSession = errors.New("no approved session")

func (c *Client) sendNow(v any) error {
	c.stateMu.Lock()
	send := c.send
	c.stateMu.Unlock()
	if send == nil {
		return errNoSession
	}
	return send(v)
}

// hasSession: there is an approved session now.
func (c *Client) hasSession() bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.send != nil
}

// Power tells the hub that this host is about to sleep or shut down (wire.PowerSleeping, wire.PowerShutdown), over
// the current approved session. false: there is none, the hub will see the host go offline instead.
//
// The heartbeats pause for powerQuiet: the hub takes any other message as "awake again", so one sent between the notice
// and the sleep would take the notice back. If the host stays up after all, the next heartbeat does just that.
func (c *Client) Power(state string) bool {
	c.stateMu.Lock()
	c.quietUntil = time.Now().Add(powerQuiet)
	c.stateMu.Unlock()
	return c.sendNow(wire.Power{T: wire.TPower, State: state}) == nil
}

// powerQuiet: longer than a host takes from the notice to its sleep, shorter than the hub's patience (wire.IdleTimeout).
const powerQuiet = 30 * time.Second

func (c *Client) quiet() bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return time.Now().Before(c.quietUntil)
}

func (c *Client) root() context.Context {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.rootCtx == nil {
		return context.Background()
	}
	return c.rootCtx
}

// sender adapts a send function to messageSender.
type sender func(any) error

func (s sender) Send(v any) error { return s(v) }

// Summary is what the local policy allows, as announced to the hub. features: what the hub takes in the hello beyond
// the base - the reboot window (wire.FeatureRebootWindow, ADR-0187), install.burst (wire.FeatureInstallBurst,
// ADR-0230). An older hub refuses a hello with a field it does not know, so it gets none, as from an agent before it.
func Summary(cfg policy.Config, features ...string) wire.PolicySummary {
	s := wire.PolicySummary{AllowedScopes: append([]string{}, cfg.Install.AllowedScopes...),
		DefaultScope: cfg.Install.DefaultScope, Auto: cfg.Install.Auto, AutoScope: cfg.Install.AutoScope,
		RebootAllowed: cfg.Reboot.Allowed,
		AgentUpdate:   cfg.AgentUpdate.Enabled, OutsideWindow: true, MinIntervalH: cfg.Install.MinIntervalH}
	if n := cfg.Install.Burst; n > 1 && slices.Contains(features, wire.FeatureInstallBurst) {
		s.InstallBurst = n // without it, the hub counts the plain interval
	}
	for _, a := range cfg.Apps {
		s.Apps = append(s.Apps, wire.AppInfo{ID: a.ID, Name: a.Name})
	}
	if w := cfg.Install.Window; w != nil {
		s.Window = &wire.WindowInfo{Days: append([]string{}, w.Days...), Start: w.Start, End: w.End}
	}
	// Only where a reboot may go through Vördr at all: without reboot.allowed the window says nothing.
	if rb := cfg.Reboot; slices.Contains(features, wire.FeatureRebootWindow) && rb.Allowed && rb.Window != nil {
		s.RebootWindow = &wire.WindowInfo{Days: append([]string{}, rb.Window.Days...), Start: rb.Window.Start,
			End: rb.Window.End}
		s.RebootWindowOnly = rb.WindowOnly
	}
	if s.Window != nil || s.RebootWindow != nil {
		s.TZ = zoneName()
	}
	if slices.Contains(features, wire.FeatureInvestigate) {
		s.Investigate = cfg.Investigate.Allowed()
	}
	s.Live = cfg.Live.Enabled && slices.Contains(features, wire.FeatureLive)
	return s
}

// zoneName is the host's time zone as an IANA name ("America/New_York"), the zone install.window is meant in; "" when
// the host does not say. hostZone reads it per platform (zone_windows.go, zone_other.go).
var zoneName = hostZone

// TLSConfig trusts the system roots, or only the CAs in caFile when it is set (internal PKI).
func TLSConfig(caFile string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile == "" {
		return cfg, nil
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("hub.ca_file holds no PEM certificate")
	}
	cfg.RootCAs = pool
	return cfg, nil
}
