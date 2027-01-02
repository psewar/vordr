package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/hybrid"
	"github.com/psewar/vordr/internal/identity"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// The Home Assistant endpoint /v1/ha (design/ha-integration.md, section 5). A client proves its key like an agent
// and is admitted only by the operator at the hub. Until then it gets its status and nothing else. Once approved it
// gets a snapshot, then every change, and may ask for commands, which take the same way as MQTT's: Resolve, a job
// signed by the hub, the agent's own checks. A client with role admin may also ask for the agent release to install a
// new host (agentdownload.go) and, where hub.yaml allows it, approve a waiting host (approvehost.go).

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// maxCommandLen bounds the command string, above the longest one a scope takes: install_pkg:<location>/<name> with a
// scoped name has 361 bytes (protocol.PackageNamePattern). A longer one is no command of any client; one within the
// bound that names nothing is answered with its code (TestTheLongestCommandsAreAnswered).
const maxCommandLen = 512

// A command with a reason to run outside the window (ADR-0087): AdminBadReason, the reason is blank, too long or
// holds control characters; AdminOutsideWindowUnsupported, the host's agent does not take such jobs yet (older than
// the ADR, it would refuse the job as invalid).
const (
	AdminBadReason                AdminCode = "bad_reason"
	AdminOutsideWindowUnsupported AdminCode = "outside_window_unsupported"
)

// haPushInterval: changes that happen without an event (offline grace, stale age) reach a client within this time.
const haPushInterval = 30 * time.Second

type haSession struct {
	name        string
	fingerprint string
	conn        *wire.Conn
	dirty       chan struct{}
	done        chan struct{}

	mu       sync.Mutex // held while sending views, so that they leave in order
	approved bool
	synced   bool              // the snapshot went out; from then on only changes
	hosts    map[string]string // node -> HostView last sent, as JSON
	hub      string            // HubView last sent, as JSON

	live    chan wire.LiveView // to pushHA; full: the snapshot is left out
	watchMu sync.Mutex
	watches map[string]time.Time // node -> until when the client watches it (live.go)
}

func (hs *haSession) markDirty() {
	select {
	case hs.dirty <- struct{}{}:
	default:
	}
}

func (s *Server) serveHA(w http.ResponseWriter, r *http.Request) {
	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return // the upgrader has answered the request already
	}
	conn := wire.NewConn(ws)
	defer conn.Close()
	if !s.open(conn) {
		return // the hub is stopping; the client connects again later
	}
	defer s.release(conn)

	sess, ok := s.loginHA(conn, r.RemoteAddr, keyExchange(r))
	if !ok {
		return
	}
	defer s.dropHA(sess)
	if !s.spawn(func() { s.pushHA(sess) }) {
		return
	}
	s.loopHA(sess)
}

// loginHA runs challenge and hello. Pending and approved clients stay connected; only approved ones see anything.
//
// keyExchangeName is the TLS key exchange of the connection (keyExchange, ADR-0226), for the event log.
func (s *Server) loginHA(conn *wire.Conn, remote, keyExchangeName string) (*haSession, bool) {
	nonce := make([]byte, wire.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, false
	}
	// Home Assistant proves its hybrid key when the challenge offers it (ADR-0223); an integration before it ignores
	// the feature and proves its Ed25519 key, which an upgraded client may no longer do (key_downgrade, ADR-0225).
	if conn.Send(wire.Challenge{T: wire.TChallenge, Nonce: nonce, Features: []string{wire.FeatureHybrid}}) != nil {
		return nil, false
	}
	t, raw, err := conn.Receive(wire.HelloTimeout)
	if err != nil {
		return nil, false
	}
	var h wire.HAHello
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	refuse := func(reason wire.StatusReason) (*haSession, bool) {
		s.Events.Log("", "ha_hello_refused", map[string]any{"reason": reason, "remote": remote})
		_ = conn.Send(wire.Status{T: wire.TStatus, State: wire.StateRejected, Reason: reason})
		return nil, false
	}
	if t != wire.THello || dec.Decode(&h) != nil || !haHelloIdentityHolds(h, nonce) {
		return refuse(wire.ReasonBadHello)
	}
	if h.Protocol != wire.HAProtocol {
		// Before the register: a client that cannot speak this protocol is not one to approve.
		return refuse(wire.ReasonProtocolMismatch)
	}
	dropped := boundHAHello(&h) // bounded before anything of it is kept (ADR-0195)
	fp := identity.Fingerprint(h.PublicKey)
	before, known := s.Clients.Get(h.Name)
	state, reason, err := s.Clients.Admit(h, fp, s.Now())
	if err != nil {
		s.Log.Printf("client register: %v", err)
		return nil, false
	}
	if state != wire.StateRejected && known && before.Fingerprint != fp {
		// The register took the hybrid key around the Ed25519 key it had (ADR-0225).
		s.Events.Log("", "ha_key_upgraded", map[string]any{"client": h.Name, "from": before.Fingerprint,
			"fingerprint": fp})
	}
	if state == wire.StateApproved && len(dropped) > 0 {
		// Only for an approved client, as for what an agent sends after its hello: a waiting one could double the log
		// with every reconnect, and one the register refuses names a client that is not its own.
		s.Events.Log("", "ha_hello_fields_dropped", map[string]any{"client": h.Name, "fields": dropped,
			"fingerprint": fp})
	}
	s.Events.Log("", "ha_hello", map[string]any{"client": h.Name, "state": state, "reason": reason, "fingerprint": fp,
		"integration_version": h.IntegrationVersion, "remote": remote, "hybrid": hybrid.IsHybrid(h.PublicKey),
		"key_exchange": keyExchangeName})
	if state == wire.StateRejected {
		_ = conn.Send(wire.Status{T: wire.TStatus, State: state, Reason: reason, Fingerprint: fp,
			Features: s.haFeatures(h.Name, fp)})
		return nil, false
	}
	// The session is registered before its status goes out, and the status is sent under sess.mu with the client
	// register read inside the lock. A decision about the client that comes from now on (approve-client, client-role)
	// finds the session and sends its status after this one; one that came since the hello is in this one. Either way
	// the client's last status names its state and features as they are (ADR-0192).
	sess := &haSession{name: h.Name, fingerprint: fp, conn: conn, dirty: make(chan struct{}, 1), done: make(chan struct{}),
		hosts: map[string]string{}, live: make(chan wire.LiveView, liveBuffer), watches: map[string]time.Time{}}
	sess.mu.Lock()
	s.mu.Lock()
	if old := s.haSessions[h.Name]; old != nil {
		old.conn.Close() // the client reconnected; the old connection is dead or stale
	}
	s.haSessions[h.Name] = sess
	s.mu.Unlock()
	c, ok := s.Clients.Get(h.Name)
	sent := ok && c.Fingerprint == fp // forgotten since the hello: the connection ends, as notifyClient ends it
	if sent {
		status := wire.Status{T: wire.TStatus, State: c.State, Fingerprint: fp, Features: s.haFeatures(h.Name, fp)}
		if c.State == wire.StateRejected {
			status.Reason = wire.ReasonRejected // rejected since the hello
		}
		sent = conn.Send(status) == nil && c.State != wire.StateRejected
		sess.approved = sent && c.State == wire.StateApproved
	}
	sess.mu.Unlock()
	if !sent {
		s.dropHA(sess)
		return nil, false
	}
	sess.markDirty()
	return sess, true
}

func (s *Server) dropHA(sess *haSession) {
	close(sess.done)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.haSessions[sess.name] == sess {
		delete(s.haSessions, sess.name)
		s.Events.Log("", "ha_disconnected", map[string]any{"client": sess.name})
	}
}

// loopHA reads until the client goes quiet for IdleTimeout or sends something it must not.
func (s *Server) loopHA(sess *haSession) {
	for {
		t, raw, err := sess.conn.Receive(wire.IdleTimeout)
		if err != nil {
			return
		}
		switch t {
		case wire.THeartbeat:
			if sess.conn.Send(wire.Heartbeat{T: wire.THeartbeat}) != nil {
				return
			}
		case wire.TCommand:
			var c wire.Command
			if json.Unmarshal(raw, &c) != nil || !requestIDPattern.MatchString(c.RequestID) ||
				!nodePattern.MatchString(c.Node) || len(c.Command) > maxCommandLen {
				s.Events.Log("", "ha_protocol_violation", map[string]any{"client": sess.name, "type": t})
				return
			}
			if sess.conn.Send(s.haCommand(sess, c)) != nil {
				return
			}
		case wire.TAgentDownload:
			var a wire.AgentDownload
			if json.Unmarshal(raw, &a) != nil || !requestIDPattern.MatchString(a.RequestID) {
				s.Events.Log("", "ha_protocol_violation", map[string]any{"client": sess.name, "type": t})
				return
			}
			res := s.haAgentDownload(sess, a)
			if sess.conn.Send(res) != nil || res.Code == string(AdminClientNotApproved) {
				// A client that is not approved has nothing to ask for: one answer with the code, one line in the event
				// log, and the connection ends, so that a pending client cannot write the log full (ADR-0167).
				return
			}
		case wire.TApproveHost:
			var a wire.ApproveHost
			if json.Unmarshal(raw, &a) != nil || !requestIDPattern.MatchString(a.RequestID) || !nodePattern.MatchString(a.Node) {
				s.Events.Log("", "ha_protocol_violation", map[string]any{"client": sess.name, "type": t})
				return
			}
			res := s.haApproveHost(sess, a)
			if sess.conn.Send(res) != nil || res.Code == string(AdminClientNotApproved) {
				return // as with agent_download: a client that is not approved gets one answer (ADR-0192)
			}
		case wire.THoldRelease:
			var h wire.HoldRelease
			if json.Unmarshal(raw, &h) != nil || !requestIDPattern.MatchString(h.RequestID) || !nodePattern.MatchString(h.Node) {
				s.Events.Log("", "ha_protocol_violation", map[string]any{"client": sess.name, "type": t})
				return
			}
			res := s.haHoldRelease(sess, h)
			if sess.conn.Send(res) != nil || res.Code == string(AdminClientNotApproved) {
				return // as with approve_host: a client that is not approved gets one answer (ADR-0208)
			}
		case wire.TKnownCall:
			var k wire.KnownCall
			if s.Detection == nil || json.Unmarshal(raw, &k) != nil || !requestIDPattern.MatchString(k.RequestID) ||
				!nodePattern.MatchString(k.Node) {
				s.Events.Log("", "ha_protocol_violation", map[string]any{"client": sess.name, "type": t})
				return
			}
			res := s.haKnownCall(sess, k)
			if sess.conn.Send(res) != nil || res.Code == string(AdminClientNotApproved) {
				return // as with hold_release: a client that is not approved gets one answer
			}
		case wire.TFindings:
			// The list stays raw until the client and the host are checked (takeFindings).
			var f findingsMessage
			ok := s.Security != nil && json.Unmarshal(raw, &f) == nil && requestIDPattern.MatchString(f.RequestID) &&
				nodePattern.MatchString(f.Node)
			var res wire.FindingsResult
			if ok {
				res, ok = s.takeFindings(sess, f.RequestID, f.Node, func() ([]secinv.Finding, bool, error) {
					return decodeFindings(f.Findings)
				})
			}
			if !ok {
				s.Events.Log("", "ha_protocol_violation", map[string]any{"client": sess.name, "type": t})
				return // without Security the hub never announced FeatureFindings
			}
			if sess.conn.Send(res) != nil || res.Code == string(AdminClientNotApproved) {
				return // as with hold_release: a client that is not approved gets one answer
			}
		case wire.TWatch:
			var w wire.WatchHost
			if json.Unmarshal(raw, &w) != nil || !requestIDPattern.MatchString(w.RequestID) || !nodePattern.MatchString(w.Node) {
				s.Events.Log("", "ha_protocol_violation", map[string]any{"client": sess.name, "type": t})
				return
			}
			code := s.watch(sess, w.Node, w.Detail)
			if sess.conn.Send(wire.WatchResult{T: wire.TWatchResult, RequestID: w.RequestID, Code: string(code)}) != nil ||
				code == AdminClientNotApproved {
				return // as with hold_release: a client that is not approved gets one answer
			}
		case wire.TControl:
			var c wire.Control
			if json.Unmarshal(raw, &c) != nil || !requestIDPattern.MatchString(c.RequestID) || !nodePattern.MatchString(c.Node) ||
				!protocol.ValidControlScope(controlScope(c)) {
				s.Events.Log("", "ha_protocol_violation", map[string]any{"client": sess.name, "type": t})
				return
			}
			if code := s.control(sess, c); code != AdminOK {
				if sess.conn.Send(wire.ControlResult{T: wire.TControlResult, RequestID: c.RequestID, Code: string(code)}) != nil ||
					code == AdminClientNotApproved {
					return
				}
			}
		default:
			s.Events.Log("", "ha_protocol_violation", map[string]any{"client": sess.name, "type": t})
			return
		}
	}
}

// haCommand answers a command at once: ok means the job is signed and sent, waits for the running run, or is that
// run already (job_id then is the running one); its result follows in the host's view.
func (s *Server) haCommand(sess *haSession, c wire.Command) wire.CommandResult {
	res := wire.CommandResult{T: wire.TCommandResult, RequestID: c.RequestID}
	fields := map[string]any{"client": sess.name, "command": c.Command, "request_id": c.RequestID}
	refused := func(code AdminCode) wire.CommandResult {
		fields["code"] = code
		s.Events.Log(c.Node, "command_refused", fields)
		res.Code = string(code)
		return res
	}
	client, ok := s.approvedClient(sess)
	if !ok {
		return refused(AdminClientNotApproved)
	}
	verb, scope, code := s.Resolve(c.Node, c.Command)
	if code != AdminOK {
		return refused(code)
	}
	if !RoleAllows(client.Role, verb) {
		fields["role"] = EffectiveRole(client.Role)
		return refused(AdminRoleForbids)
	}
	if c.Reason != "" {
		e, _ := s.Reg.Get(c.Node) // Resolve found it
		switch {
		case !changesPackages(verb) && verb != protocol.VerbReboot:
			return refused(AdminBadRequest) // check and agent updates have no window
		case !protocol.ValidReason(c.Reason):
			return refused(AdminBadReason)
		case !e.Policy.OutsideWindow:
			return refused(AdminOutsideWindowUnsupported)
		}
	}
	// The install button installs at once (ADR-0109): outside the window the install carries ButtonReason.
	reason := s.haReason(c.Node, verb, c.Reason)
	if reason != "" {
		fields["outside_window"] = reason
	}
	// The decision the person took with this command (ADR-0292), "" for every other one.
	var accept string
	if id, ok := strings.CutPrefix(c.Command, acceptCommand); ok {
		accept = id
	}
	if run, ok := s.runningRun(c.Node); ok && run.Verb == verb && run.Scope == scope &&
		(accept == "" || s.acceptedFor(c.Node, run.JobID) == accept) {
		// The same command as the running run (a second tap, a second person): it is being done. Queued, it would run
		// again afterwards for nothing or be refused (a second reboot, rejected_rate_limited).
		fields["job_id"] = run.JobID
		s.Events.Log(c.Node, "command_already_running", fields)
		res.Code, res.JobID = string(AdminOK), run.JobID
		return res
	}
	if s.windowRefuses(c.Node, protocol.Job{Verb: verb, OutsideWindow: reason}) {
		// Closed window, and the agent takes no reason (older than ADR-0087): it would refuse the install. Said here,
		// before the backup check and before a guest is backed up for nothing.
		return refused(AdminOutsideWindow)
	}
	if s.intervalRefuses(c.Node, protocol.Job{Verb: verb, Scope: scope}) {
		// The agent's minimum interval has not passed (ADR-0110): the host view says when it has.
		return refused(AdminRateLimited)
	}
	if changesPackages(verb) && !oldFiles(scope) && s.Backups != nil {
		// It changes the host: only with a state to go back to. Asked of PBS now, not from a schedule.
		ctx, cancel := context.WithTimeout(context.Background(), backupFetchTimeout)
		code, b := s.backupGate(ctx, c.Node)
		cancel()
		fields["backup"] = b.State
		if code != AdminOK {
			s.changedHA() // the host's backup view may have moved with this fresh look
			return refused(code)
		}
	}
	by := ByHA(sess.name)
	start := func() (*SentJob, AdminCode) {
		if verb == protocol.VerbAgentUpdate {
			// The button: this host now, whatever its ring - with the current release, as in the rollout.
			return s.StartAgentUpdate(c.Node, by)
		}
		job := s.haJob(c.Node, verb, scope, c.Reason)
		if accept != "" {
			s.setAccepted(c.Node, job.ID, accept)
		}
		return s.startJob(c.Node, job, by)
	}
	if s.running(c.Node) {
		// Another run on this host is still going: the command waits for it (queue.go). The backup check above holds
		// for it; the wait is minutes. The queue keeps only the person's own reason, so that one given later still
		// replaces the button's.
		// Who may start it is decided again when its turn comes, on the register as it is then (ADR-0281): a client
		// that lost its approval or its role while the command waited starts nothing any more.
		q := queuedJob{verb: verb, scope: scope, by: by, outsideWindow: c.Reason, accept: accept, start: func() (*SentJob, AdminCode) {
			client, ok := s.approvedClient(sess)
			switch {
			case !ok:
				return nil, AdminClientNotApproved
			case !RoleAllows(client.Role, verb):
				return nil, AdminRoleForbids
			}
			return start()
		}}
		if code := s.enqueue(c.Node, q); code != AdminOK {
			return refused(code)
		}
		fields["queued"] = s.Queued(c.Node)
		s.Events.Log(c.Node, "command_queued", fields)
		s.changedHA()
		res.Code = string(AdminOK)
		return res
	}
	job, code := start()
	if code != AdminOK {
		return refused(code)
	}
	fields["job_id"] = job.ID
	s.Events.Log(c.Node, "command", fields)
	// Once the hub is stopping nobody waits here: the run stays open and the agent's next hello settles it (ADR-0114,
	// ADR-0142).
	s.spawn(func() {
		ctx, cancel := context.WithTimeout(context.Background(), waitTimeout(verb))
		defer cancel()
		s.WaitJob(ctx, job)
	})
	res.Code, res.JobID = string(AdminOK), job.ID
	return res
}

// approvedClient is the session's client as the register has it now, and whether it is approved with the session's
// key. Every request is decided on the register as it is now, not as it was at login.
func (s *Server) approvedClient(sess *haSession) (ClientEntry, bool) {
	c, ok := s.Clients.Get(sess.name)
	return c, ok && c.State == wire.StateApproved && c.Fingerprint == sess.fingerprint
}

// haJob is the job a Home Assistant command becomes. It is decided when the job goes out, since a command that waited
// in the queue may start later: the reason outside the window (ADR-0109), and the fixes the agent may take at its
// shorter minimum age (ADR-0111).
func (s *Server) haJob(node string, verb protocol.Verb, scope, given string) protocol.Job {
	job := protocol.Job{ID: newJobID(), Verb: verb, Scope: scope, OutsideWindow: s.haReason(node, verb, given)}
	if verb == protocol.VerbInstall && s.Packages != nil {
		job.SecurityFix = s.Packages.SecurityFixes(node, scope)
	}
	return job
}

// pushHA sends views to the client on every change and every haPushInterval.
func (s *Server) pushHA(sess *haSession) {
	t := time.NewTicker(haPushInterval)
	defer t.Stop()
	for {
		select {
		case <-sess.done:
			return
		case m := <-sess.live:
			if sess.conn.Send(m) != nil {
				sess.conn.Close()
				return
			}
			continue
		case <-sess.dirty:
		case <-t.C:
		}
		if s.syncHA(sess) != nil {
			sess.conn.Close() // the read loop ends and drops the session
			return
		}
	}
}

// syncHA sends the snapshot once after approval, afterwards what changed since.
func (s *Server) syncHA(sess *haSession) error {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if !sess.approved {
		return nil
	}
	now := s.Now()
	entries := s.Reg.List()
	hub := s.HubView(entries)
	views := map[string]wire.HostView{}
	var nodes []string
	for _, e := range entries {
		if e.State == wire.StateApproved {
			views[e.Node] = s.HostView(e, now)
			nodes = append(nodes, e.Node)
		}
	}
	hubJSON := mustJSON(hub)
	// Within what a client reads, whatever the hosts report (ADR-0278).
	sent := s.fitForClients(views, len(hubJSON))
	if !sess.synced {
		snap := wire.Snapshot{T: wire.TSnapshot, Hub: hub, Hosts: []wire.HostView{}}
		for _, n := range nodes {
			snap.Hosts = append(snap.Hosts, sent[n].view)
		}
		if err := sess.conn.Send(snap); err != nil {
			return err
		}
		sess.hosts = map[string]string{}
		for n, sv := range sent {
			sess.hosts[n] = sv.json
		}
		sess.hub, sess.synced = hubJSON, true
		return nil
	}
	for _, n := range nodes {
		sv := sent[n]
		if sess.hosts[n] == sv.json {
			continue
		}
		if err := sess.conn.Send(wire.HostMsg{T: wire.THost, Host: sv.view}); err != nil {
			return err
		}
		sess.hosts[n] = sv.json
	}
	var gone []string
	for n := range sess.hosts {
		if _, ok := views[n]; !ok {
			gone = append(gone, n)
		}
	}
	sort.Strings(gone)
	for _, n := range gone {
		if err := sess.conn.Send(wire.HostRemoved{T: wire.THostRemoved, Node: n}); err != nil {
			return err
		}
		delete(sess.hosts, n)
	}
	if hubJSON != sess.hub {
		if err := sess.conn.Send(wire.HubMsg{T: wire.THub, Hub: hub}); err != nil {
			return err
		}
		sess.hub = hubJSON
	}
	return nil
}

// notifyClient tells a connected client about a decision: approval starts the snapshot, rejection and forgetting
// end the connection.
func (s *Server) notifyClient(name string) {
	s.mu.Lock()
	sess := s.haSessions[name]
	s.mu.Unlock()
	if sess == nil {
		return
	}
	c, ok := s.Clients.Get(name)
	switch {
	case !ok || c.Fingerprint != sess.fingerprint:
		sess.conn.Close() // forgotten
	case c.State == wire.StateRejected:
		_ = sess.conn.Send(wire.Status{T: wire.TStatus, State: c.State, Reason: wire.ReasonRejected, Fingerprint: c.Fingerprint})
		sess.conn.Close()
	case c.State == wire.StateApproved:
		sess.mu.Lock()
		// Status before the snapshot: sent under sess.mu, which syncHA needs as well. The features are read inside the
		// lock, so that of this status and a resent one (client-role), the later names the role as it is then.
		err := sess.conn.Send(wire.Status{T: wire.TStatus, State: c.State, Fingerprint: c.Fingerprint,
			Features: s.haFeatures(name, c.Fingerprint)})
		sess.approved, sess.synced = err == nil, false
		sess.mu.Unlock()
		sess.markDirty()
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only the wire types of this module are marshalled
	}
	return string(b)
}

// changedHA marks every client's views as outdated.
func (s *Server) changedHA() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, hs := range s.haSessions {
		hs.markDirty()
	}
}
