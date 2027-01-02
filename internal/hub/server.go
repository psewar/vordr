package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/psewar/vordr/internal/hybrid"
	"github.com/psewar/vordr/internal/identity"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/versions"
	"github.com/psewar/vordr/internal/wire"
)

// JobLifetime: how long a signed job stays valid (protocol.MaxJobLifetime is the upper bound agents accept).
const JobLifetime = 2 * time.Minute

var nodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// Server serves the tunnel endpoint for agents, the Home Assistant endpoint and administration requests.
type Server struct {
	Reg        *Registry
	Clients    *ClientRegistry // Home Assistant clients
	Events     *Events
	Key        *identity.Identity // the hub key; signs every job
	MaxPending int
	Limits     Limits
	Version    string // shown in Home Assistant
	Now        func() time.Time
	Log        *log.Logger
	// Backups: the backup check before installs; nil when hub.yaml has none.
	Backups *Backups
	// The waits of a backup before an install for its hypervisor (ADR-0147). IdlePoll: how often it looks again,
	// and the first pause after a busy refusal. BusyPatience: how long a hypervisor that refuses the backup as busy
	// with a check of its own is asked again, with growing pauses. StartupWait: how long the backup waits at most for
	// a hypervisor that connected and has not reported yet. Set by NewServer; tests shorten them.
	IdlePoll     time.Duration
	BusyPatience time.Duration
	StartupWait  time.Duration
	// Releases: agent releases and their rollout; nil when hub.yaml has no agent_update section.
	Releases *Releases
	// AutoInstall: install runs the hub starts itself (install.auto: hub); nil without an auto_install section.
	AutoInstall *AutoInstall
	// AutoRemove: deletions of old files the hub starts itself (auto_remove, ADR-0250); nil: it starts none.
	AutoRemove *AutoRemove
	// Packages: the hosts' pip/npm inventories and the OSV data they are matched against; nil: the hub does not
	// announce FeatureInventory, and agents send none.
	Packages *Packages
	// Security: the security inventories of Windows hosts and the findings lists clients hand the hub (ADR-0216); nil:
	// the hub announces neither FeatureSystemInventory nor FeatureFindings.
	Security *SecurityFindings
	// Readings: what the hosts measure besides their updates (ADR-0237); nil: the hub does not announce
	// FeatureReadings, and agents send none.
	Readings *HostReadings
	// Software: which containers and named services of the hosts run (ADR-0288); nil: the hub does not announce
	// FeatureSoftware, and agents send none.
	Software *HostSoftware
	// Detection: the Sigma rules the hub evaluates on the hosts' Windows events (ADR-0251); nil: the hub does not
	// announce FeatureDetection, and agents send no events.
	Detection *Detection
	// Investigations: the last investigate job of each kind per host (ADR-0252); nil: the hub does not announce
	// FeatureInvestigate, and agents offer no investigate verb.
	Investigations *HostInvestigations
	// HAApprovesHosts: hub.yaml ha_approves_hosts; a Home Assistant client with role admin may approve a waiting host
	// (ADR-0192, approvehost.go).
	HAApprovesHosts bool

	mu         sync.Mutex
	sessions   map[string]*session
	accepted   map[string]acceptance // per host, the decision a person took for a job (ADR-0292)
	haSessions map[string]*haSession
	lastSeen   map[string]time.Time // when a host was last connected (in memory)
	// successors: jobs whose agent announced its own restart, waiting for the agent that starts next to report. By host
	// and job: only the host a job went to settles it, whoever else names its id (ADR-0277).
	successors map[successor]chan wire.JobStatus
	// queues: commands waiting for the host's running run (queue.go); dispatching: a host whose next one is starting.
	queues      map[string][]queuedJob
	dispatching map[string]bool
	// backupSem: one backup before an install at a time (prebackup.go); backingUp: the hypervisor works on one now.
	backupSem chan struct{}
	backingUp map[string]bool
	// claims: per host, the session whose hello named the jobs the agent runs or reports (ADR-0114).
	claims map[string]*session
	// boundsLogged: per host and event, when logBounds last logged what the hub did not take (ADR-0195).
	boundsLogged map[string]map[string]*boundsLog
	started      time.Time
	upgrader     websocket.Upgrader
	// conns: the tunnel and Home Assistant connections being served; work counts them and the goroutines the server
	// started (spawn), and Close waits for it; closing: Close has begun, nothing new starts (close.go, ADR-0142).
	// conns and closing under mu. closed ends when Close begins (endClosed); the waits for jobs listen to it.
	conns     map[*wire.Conn]struct{}
	work      sync.WaitGroup
	closing   bool
	closed    context.Context
	endClosed context.CancelFunc
}

type session struct {
	node     string
	conn     *wire.Conn
	mu       sync.Mutex
	lastSeen time.Time
	waiters  map[string]chan wire.JobStatus
	// acks: the agent named its runs in the hello and takes an ack for every final status (ADR-0114).
	acks bool
	// hybrid: the agent asked for hybrid signatures (ADR-0223). Its challenge, jobs and vet answers are signed with the
	// hub's hybrid key, and an agent_update carries the release's hybrid signature with the operator key that made it.
	// An agent before ADR-0223 gets Ed25519 signatures alone, the only ones it can check.
	hybrid bool
	// claimed: the jobs its hello named as running or as results it holds; claimedRunning: those named as running
	// whose result has not come yet. Both under Server.mu.
	claimed        []string
	claimedRunning []string
	// connected: when this connection came (wall clock, for waits); reported: a report came on it. Until then the
	// agent runs the check that follows its start and holds its lock (ADR-0147). Both under mu.
	connected time.Time
	reported  bool
	// sending: held from the moment a job goes out until its run is recorded (sendJob). The agent may report its first
	// phase, or even its result, at once; deliver waits for it, so that a phase is not dropped for want of a run to put
	// it in and a result settles the run that was sent.
	sending sync.Mutex
}

// NewServer starts with the default limits of hub.yaml; the caller may set Limits and Version before serving. An
// install that a previous hub left waiting for its backup ends here (endOrphanedBackups), and what OpenRegistry did not
// take of the reports a previous hub stored goes into the service log.
func NewServer(reg *Registry, clients *ClientRegistry, events *Events, key *identity.Identity, maxPending int,
	logger *log.Logger) *Server {
	s := &Server{
		Reg: reg, Clients: clients, Events: events, Key: key, MaxPending: maxPending, Now: time.Now, Log: logger,
		Limits: Limits{StaleAfter: defaultStaleDays * 24 * time.Hour, OfflineAfter: defaultOfflineMin * time.Minute,
			RebootAfter: defaultRebootDays * 24 * time.Hour, NoReportAfter: defaultNoReportH * time.Hour},
		IdlePoll: 5 * time.Second, BusyPatience: 2 * time.Minute, StartupWait: 10 * time.Minute,
		Version: "dev", sessions: map[string]*session{}, haSessions: map[string]*haSession{},
		lastSeen: map[string]time.Time{}, successors: map[successor]chan wire.JobStatus{},
		queues: map[string][]queuedJob{}, dispatching: map[string]bool{}, started: time.Now(),
		backupSem: make(chan struct{}, 1), backingUp: map[string]bool{}, claims: map[string]*session{},
		conns: map[*wire.Conn]struct{}{},
		upgrader: websocket.Upgrader{
			HandshakeTimeout: 10 * time.Second,
			// Agents and Home Assistant send no Origin header. Browsers always do: refusing them stops cross-site
			// WebSocket hijacking.
			CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
		},
	}
	s.closed, s.endClosed = context.WithCancel(context.Background())
	for _, line := range reg.outOfBounds {
		logger.Printf("register: %s", line) // the reports an earlier hub stored, bounded on load (ADR-0195)
	}
	s.endOrphanedBackups()
	return s
}

// Handler serves only the tunnel path, the Home Assistant path and, with releases, their two download paths.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(wire.TunnelPath, s.serveTunnel)
	mux.HandleFunc(wire.HAPath, s.serveHA)
	if s.Releases != nil {
		mux.Handle(AgentReleasePath, s.Releases)
		mux.HandleFunc(AgentDownloadPath, s.serveAgentDownload)
	}
	return mux
}

func (s *Server) serveTunnel(w http.ResponseWriter, r *http.Request) {
	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return // the upgrader has answered the request already
	}
	conn := wire.NewConn(ws)
	defer conn.Close()
	if !s.open(conn) {
		return // the hub is stopping; the agent connects again later
	}
	defer s.release(conn)

	agentNonce, _ := wire.AgentNonce(r.Header) // nil from an agent before ADR-0170: its challenge goes unsigned
	sess, ok := s.login(conn, connInfo{remote: r.RemoteAddr, agentNonce: agentNonce, hybrid: wire.AsksHybrid(r.Header),
		keyExchange: keyExchange(r)})
	if !ok {
		return
	}
	defer s.drop(sess)
	s.loop(sess)
}

// connInfo is what the hub knows of a tunnel connection before its first message.
type connInfo struct {
	remote     string
	agentNonce []byte // nil from an agent before ADR-0170
	hybrid     bool   // the agent asked for hybrid signatures (wire.AsksHybrid, ADR-0223)
	// keyExchange: the TLS key exchange of the connection, as Go names it; "" without TLS (ADR-0226).
	keyExchange string
}

// keyExchange names the TLS key exchange a request came over (ADR-0226), for the event log.
func keyExchange(r *http.Request) string {
	if r.TLS == nil {
		return ""
	}
	return r.TLS.CurveID.String()
}

// login runs challenge and hello and answers with the registration state. Only pending and approved hosts stay.
// For an agent that sent its own nonce the challenge carries the hub key's signature over both nonces (ADR-0170): the
// agent checks hub.public_key with it before it sends anything about its host. An agent that asked for hybrid
// signatures gets the hybrid signature and the hub's hybrid key with it (ADR-0223, ADR-0225); an older one the Ed25519
// signature alone.
func (s *Server) login(conn *wire.Conn, ci connInfo) (*session, bool) {
	remote := ci.remote
	nonce := make([]byte, wire.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, false
	}
	// The hello comes before the status: what it may carry beyond the base protocol is announced here (ADR-0114,
	// ADR-0187).
	ch := wire.Challenge{T: wire.TChallenge, Nonce: nonce, Features: []string{wire.FeatureAck, wire.FeatureRebootWindow,
		wire.FeatureInstallBurst, wire.FeatureLive, wire.FeatureHardware}}
	if s.Investigations != nil {
		ch.Features = append(ch.Features, wire.FeatureInvestigate)
	}
	switch {
	case ci.hybrid:
		ch.Features = append(ch.Features, wire.FeatureHybrid)
		ch.HubSig, ch.HubKey = s.Key.Sign(wire.ChallengeSigned(nonce, ci.agentNonce)), s.Key.Public()
	case ci.agentNonce != nil:
		ch.HubSig = s.Key.SignClassical(wire.ChallengeSigned(nonce, ci.agentNonce))
	}
	if conn.Send(ch) != nil {
		return nil, false
	}
	t, raw, err := conn.Receive(wire.HelloTimeout)
	if err != nil {
		// An agent that refuses this hub's key ends with a close code instead of a hello (ADR-0170). It names no host,
		// so the event has only the code and the address: hosts going offline after a new hub key show here.
		if hubKey, refused := wire.HubKeyRefusal(wire.CloseCode(err)); refused {
			s.Events.Log("", "agent_refused_hub_key", map[string]any{"hub_key": hubKey, "remote": remote,
				"hybrid": ci.hybrid})
		}
		return nil, false
	}
	var h wire.Hello
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if t != wire.THello || dec.Decode(&h) != nil || !helloIdentityHolds(h, nonce) {
		s.Events.Log("", "hello_refused", map[string]any{"reason": wire.ReasonBadHello, "remote": remote})
		_ = conn.Send(wire.Status{T: wire.TStatus, State: wire.StateRejected, Reason: wire.ReasonBadHello})
		return nil, false
	}
	drops := takeHello(&h) // bounded before anything of it is kept (ADR-0187, ADR-0191)
	fp := identity.Fingerprint(h.PublicKey)
	before, known := s.Reg.Get(h.Node)
	state, reason, err := s.Reg.Admit(h, fp, s.Now(), s.MaxPending)
	if err != nil {
		s.Log.Printf("register: %v", err)
		return nil, false
	}
	if state != wire.StateRejected {
		s.logDrops(h.Node, fp, drops) // a refused hello names a node that is not its own
		if known && before.Fingerprint != fp {
			// The register took the hybrid key around the Ed25519 key it had (ADR-0225).
			s.Events.Log(h.Node, "key_upgraded", map[string]any{"from": before.Fingerprint, "fingerprint": fp})
		}
	}
	s.Events.Log(h.Node, "hello", map[string]any{"state": state, "reason": reason, "fingerprint": fp,
		"agent_version": h.AgentVersion, "remote": remote, "hybrid": hybrid.IsHybrid(h.PublicKey),
		"key_exchange": ci.keyExchange})
	sess := &session{node: h.Node, conn: conn, lastSeen: s.Now(), waiters: map[string]chan wire.JobStatus{},
		acks: h.Runs != nil, connected: time.Now(), hybrid: ci.hybrid}
	if state == wire.StateApproved && h.Runs != nil {
		// Before any job can reach the host: what the agent says about its runs replaces the hub's guess.
		s.claim(sess, *h.Runs)
		s.reconcileRuns(h.Node, *h.Runs)
	}
	if conn.Send(wire.Status{T: wire.TStatus, State: state, Reason: reason, Fingerprint: fp, Features: s.features()}) != nil ||
		state == wire.StateRejected {
		s.unclaim(sess)
		return nil, false
	}
	s.mu.Lock()
	if old := s.sessions[h.Node]; old != nil {
		old.conn.Close() // the agent reconnected; the old connection is dead or stale
	}
	s.sessions[h.Node] = sess
	s.mu.Unlock()
	// A decision between Admit and here (approved, rejected, forgotten) found no session to tell, and the status above may
	// be stale. From here on Notify finds this session; what changed before is told now.
	if e, ok := s.Reg.Get(h.Node); !ok || e.State != state {
		s.Notify(h.Node)
	}
	s.changed(h.Node)
	return sess, true
}

// features: what this hub accepts beyond the base protocol, told to every agent in its status.
func (s *Server) features() []string {
	f := []string{wire.FeatureAck}
	if s.Security != nil {
		f = append(f, wire.FeatureSystemInventory)
	}
	if s.Readings != nil {
		f = append(f, wire.FeatureReadings)
	}
	if s.Software != nil {
		f = append(f, wire.FeatureSoftware)
	}
	if s.Detection != nil {
		f = append(f, wire.FeatureDetection, wire.FeatureScriptText, wire.FeatureLongFields, wire.FeaturePowerShell7)
	}
	if s.Packages == nil {
		return f
	}
	f = append(f, wire.FeatureInventory, wire.FeatureContainers)
	if s.Packages.OSVOn() {
		f = append(f, wire.FeatureVet, wire.FeatureWeigh)
	}
	if s.Packages.ImageContentsOn() {
		f = append(f, wire.FeatureImageContents) // a distribution's dump in osv.ecosystems (ADR-0120)
	}
	for _, e := range s.Packages.ExtraEcosystems() {
		f = append(f, wire.FeatureEcosystem(string(e)))
	}
	return f
}

// vet answers an agent's plan of a pip/npm update (design 11.4) with a statement signed like a job. Only for a run
// of that host that is an update of packages or a refresh of dependencies (ADR-0104: there it also names which
// installed dependencies have findings); anything else gets "no_running_update" - the agent then refuses. A request out
// of bounds is refused whole before anything else (refuseVet, ADR-0196). A host that is not approved has no run: its
// request does not get this far over the tunnel (loop, ADR-0277); asked here all the same, it gets "no_running_update"
// and logs nothing.
//
// sign is the hub key's signature the host's agent checks (signer).
func (s *Server) vet(node string, req wire.Vet, sign func([]byte) []byte) wire.VetResult {
	e, known := s.Reg.Get(node)
	approved := known && e.State == wire.StateApproved
	if bounds := boundVet(&req); !bounds.taken() {
		if approved {
			s.logBounds(node, e.Fingerprint, "vet", bounds)
		}
		return s.refuseVet(node, req, bounds, sign)
	}
	v := protocol.Vet{JobID: req.JobID, Node: node, Ecosystem: req.Ecosystem, IssuedAt: s.Now().UTC(),
		Packages: []protocol.VetPackage{}}
	run, ok := s.currentRun(node, req.JobID)
	switch {
	case !approved || !ok || run.Verb != protocol.VerbInstall || run.Code != "" ||
		!strings.HasPrefix(run.Scope, "pkg:") && !strings.HasPrefix(run.Scope, "deps:"):
		v.Unavailable = "no_running_update"
	case req.Weigh && strings.HasPrefix(run.Scope, "pkg:"):
		// Against what is installed (ADR-0292); a refresh of dependencies leaves a flagged one out instead.
		v.Packages, v.Weighed, v.Unavailable = s.Packages.VetWeighed(node, run.Scope, versions.Ecosystem(req.Ecosystem),
			req.Packages, req.Gone, s.acceptedFor(node, req.JobID))
		s.changed(node)
	default:
		v.Packages, v.Unavailable = s.Packages.Vet(versions.Ecosystem(req.Ecosystem), req.Packages)
	}
	flagged := 0
	for _, p := range v.Packages {
		if len(p.Flagged) > 0 {
			flagged++
		}
	}
	if approved {
		fields := map[string]any{"job_id": req.JobID, "ecosystem": req.Ecosystem,
			"packages": len(req.Packages), "flagged": flagged, "unavailable": v.Unavailable}
		if v.Weighed != nil {
			fields["verdict"], fields["new"] = v.Weighed.Verdict, v.Weighed.New
		}
		s.Events.Log(node, "vet", fields)
	}
	sv, err := protocol.SignVet(v, sign)
	if err != nil {
		s.Log.Printf("vet: %v", err)
	}
	return wire.VetResult{T: wire.TVetResult, JobID: req.JobID, Vet: sv}
}

// refuseVet answers a vet request out of bounds with a signed statement that vouches for nothing
// (protocol.VetOutOfBounds): the agent stops its update. Nothing of the request is echoed but a job id in bounds, so
// that the agent's waiting run gets the answer at once.
func (s *Server) refuseVet(node string, req wire.Vet, bounds *outOfBounds, sign func([]byte) []byte) wire.VetResult {
	jobID := req.JobID
	if _, bad := bounds.refused["job_id"]; bad {
		jobID = "" // the agent waiting for it, if any, runs into its timeout: fail-closed as well
	}
	v := protocol.Vet{JobID: jobID, Node: node, IssuedAt: s.Now().UTC(), Packages: []protocol.VetPackage{},
		Unavailable: protocol.VetOutOfBounds}
	sv, err := protocol.SignVet(v, sign)
	if err != nil {
		s.Log.Printf("vet: %v", err)
	}
	return wire.VetResult{T: wire.TVetResult, JobID: jobID, Vet: sv}
}

// inventoryFields: what the event log keeps of an inventory - counts, never the package list.
func inventoryFields(v *wire.PackagesView) map[string]any {
	if v == nil {
		return nil
	}
	f := map[string]any{"locations": len(v.Locations), "packages": v.Total}
	if v.Vulnerable != nil {
		f["vulnerable"], f["malicious"] = *v.Vulnerable, *v.Malicious
	}
	return f
}

// changed tells every Home Assistant client that a host's view may have changed (they compare and send the difference).
func (s *Server) changed(string) {
	s.changedHA()
}

// ViewsChanged: something every view shows has changed (e.g. the backup check refreshed); clients get new views.
func (s *Server) ViewsChanged() { s.changedHA() }

func (s *Server) drop(sess *session) {
	s.mu.Lock()
	if s.sessions[sess.node] == sess {
		delete(s.sessions, sess.node)
		s.lastSeen[sess.node] = s.Now()
		s.Events.Log(sess.node, "disconnected", nil)
	}
	if s.claims[sess.node] == sess {
		delete(s.claims, sess.node) // what it said about its runs ends with it
	}
	s.mu.Unlock()
	s.changed(sess.node)
	sess.mu.Lock()
	for id, ch := range sess.waiters {
		close(ch)
		delete(sess.waiters, id)
	}
	sess.mu.Unlock()
}

// loop reads until the agent goes quiet for IdleTimeout or sends something it must not.
func (s *Server) loop(sess *session) {
	for {
		t, raw, err := sess.conn.Receive(wire.IdleTimeout)
		if err != nil {
			return
		}
		sess.mu.Lock()
		sess.lastSeen = s.Now()
		sess.mu.Unlock()
		if t != wire.THeartbeat && !s.approved(sess.node) {
			// A host that waits for its approval (or lost it while connected) is heard and nothing else: no message of
			// it is stored, logged, answered or signed for, whatever its type (ADR-0277). Anyone who reaches the port
			// can be such a host.
			continue
		}
		if t != wire.TPower {
			s.awake(sess.node) // a host that sends anything else is up, whatever it said before
		}
		switch t {
		case wire.TPower:
			var p wire.Power
			if json.Unmarshal(raw, &p) != nil || !wire.ValidPower(p.State) {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return
			}
			if err := s.Reg.SetPower(sess.node, p.State, s.Now()); err != nil {
				s.Log.Printf("register: %v", err)
			}
			s.Events.Log(sess.node, "power", map[string]any{"state": p.State})
			s.changed(sess.node)
		case wire.THeartbeat:
			// The answer lets the agent tell a quiet hub from a dead connection.
			if sess.conn.Send(wire.Heartbeat{T: wire.THeartbeat}) != nil {
				return
			}
		case wire.TReport:
			var rep wire.Report
			if json.Unmarshal(raw, &rep) != nil {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return
			}
			e, ok := s.Reg.Get(sess.node)
			if !ok || e.State != wire.StateApproved {
				continue // pending hosts do not report; ignore rather than store
			}
			bounds := boundReport(&rep) // before anything of it is kept (ADR-0195)
			s.logBounds(sess.node, e.Fingerprint, "report", bounds)
			if bounds.taken() {
				s.takeReport(sess.node, e, rep)
			}
			// The check that follows the agent's start is over, also when the hub refused its report (ADR-0147).
			sess.mu.Lock()
			sess.reported = true
			sess.mu.Unlock()
			if bounds.taken() {
				s.Events.Log(sess.node, "report", reportFields(rep))
				s.changed(sess.node)
			}
		case wire.TJobStatus:
			var st wire.JobStatus
			if json.Unmarshal(raw, &st) != nil {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return
			}
			bounds := boundJobStatus(&st) // before anything of it is kept or logged (ADR-0195)
			if !bounds.whole() {
				if e, ok := s.Reg.Get(sess.node); ok && e.State == wire.StateApproved {
					s.logBounds(sess.node, e.Fingerprint, "job_status", bounds)
				}
			}
			if bounds.taken() {
				s.deliver(sess, st)
			}
		case wire.TVet:
			var req wire.Vet
			if s.Packages == nil || !s.Packages.OSVOn() || json.Unmarshal(raw, &req) != nil ||
				len(req.Packages) > wire.MaxVetPackages {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return // without OSV data the hub never announced FeatureVet
			}
			// Out of bounds otherwise, it is answered as refused (ADR-0196) and the connection stays.
			if sess.conn.Send(s.vet(sess.node, req, s.signer(sess))) != nil {
				return
			}
		case wire.TInventory:
			var inv wire.Inventory
			if s.Packages == nil || json.Unmarshal(raw, &inv) != nil {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return // without Packages the hub never announced the feature
			}
			e, ok := s.Reg.Get(sess.node)
			if !ok || e.State != wire.StateApproved {
				continue
			}
			// Before anything of it is kept (ADR-0195). An inventory is never refused as a whole: what is out of bounds is
			// dropped, the locations beyond the bound too.
			s.logBounds(sess.node, e.Fingerprint, "inventory", boundInventory(&inv))
			if err := s.Packages.SetInventory(sess.node, inv); err != nil {
				s.Log.Printf("packages: %v", err)
			}
			s.Events.Log(sess.node, "inventory", inventoryFields(s.Packages.View(sess.node)))
			s.changed(sess.node)
		case wire.TSystemInventory:
			if s.Security == nil {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return // the hub never announced the feature
			}
			e, ok := s.Reg.Get(sess.node)
			if !ok || e.State != wire.StateApproved {
				continue
			}
			// Before anything of it is kept (ADR-0195): too large or a field out of its bound refuses it whole, and the
			// host keeps its last one. The connection stays.
			var msg wire.SystemInventory
			bounds := newOutOfBounds()
			switch {
			case len(raw) > wire.MaxSystemInventory:
				bounds.refuse("system_inventory", dropTooLong)
			case json.Unmarshal(raw, &msg) != nil:
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return
			default:
				bounds = boundSystemInventory(&msg.Inventory)
			}
			s.logBounds(sess.node, e.Fingerprint, "system_inventory", bounds)
			if !bounds.taken() {
				continue
			}
			if err := s.Security.SetInventory(sess.node, msg.Inventory); err != nil {
				s.Log.Printf("security findings: %v", err)
			}
			s.Events.Log(sess.node, "system_inventory", map[string]any{"runtimes": len(msg.Dotnet.Runtimes),
				"openssl": len(msg.OpenSSL), "products": len(msg.Products), "winget": msg.Winget.State,
				"warnings": msg.Warnings})
			s.changed(sess.node)
		case wire.TReadings:
			if s.Readings == nil {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return // the hub never announced the feature
			}
			e, ok := s.Reg.Get(sess.node)
			if !ok || e.State != wire.StateApproved {
				continue
			}
			// As for system_inventory: too large or a field out of its bound refuses it whole, and the host keeps its last
			// one. A section this hub does not know is ignored.
			var msg wire.Readings
			bounds := newOutOfBounds()
			switch {
			case len(raw) > wire.MaxReadings:
				bounds.refuse("readings", dropTooLong)
			case json.Unmarshal(raw, &msg) != nil:
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return
			default:
				bounds = boundReadings(&msg.Readings)
			}
			s.logBounds(sess.node, e.Fingerprint, "readings", bounds)
			if !bounds.taken() {
				continue
			}
			if err := s.Readings.Set(sess.node, msg.Readings); err != nil {
				s.Log.Printf("readings: %v", err)
			}
			s.Events.Log(sess.node, "readings", readingsFields(msg.Readings))
			s.changed(sess.node)
		case wire.TSoftware:
			if s.Software == nil {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return // the hub never announced the feature
			}
			e, ok := s.Reg.Get(sess.node)
			if !ok || e.State != wire.StateApproved {
				continue
			}
			// As for readings: refused whole when it is too large or a field is out of its bound.
			var msg wire.Software
			bounds := newOutOfBounds()
			switch {
			case len(raw) > wire.MaxSoftware:
				bounds.refuse("software", dropTooLong)
			case json.Unmarshal(raw, &msg) != nil:
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return
			default:
				bounds = boundSoftware(&msg.Report)
			}
			s.logBounds(sess.node, e.Fingerprint, "software", bounds)
			if !bounds.taken() {
				continue
			}
			if err := s.Software.Set(sess.node, msg.Report); err != nil {
				s.Log.Printf("software: %v", err)
			}
			s.Events.Log(sess.node, "software", softwareFields(msg.Report))
			s.changed(sess.node)
		case wire.TEvents:
			if s.Detection == nil {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return // the hub never announced the feature
			}
			e, ok := s.Reg.Get(sess.node)
			if !ok || e.State != wire.StateApproved {
				continue
			}
			var msg wire.Events
			bounds := newOutOfBounds()
			switch {
			case len(raw) > wire.MaxEvents:
				bounds.refuse("events", dropTooLong)
			case json.Unmarshal(raw, &msg) != nil:
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return
			default:
				bounds = boundEvents(&msg.Batch)
			}
			s.logBounds(sess.node, e.Fingerprint, "events", bounds)
			if !bounds.taken() {
				continue
			}
			matches, err := s.Detection.Take(sess.node, msg.Batch)
			if err != nil {
				s.Log.Printf("detection: %v", err)
			}
			if len(matches) > 0 {
				s.Events.Log(sess.node, "detection", detectionFields(matches))
				s.changed(sess.node)
			}
		case wire.TLive:
			if !s.takeLive(sess, raw) {
				s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
				return
			}
		default:
			s.Events.Log(sess.node, "protocol_violation", map[string]any{"type": t})
			return
		}
	}
}

// approved: the register has the host as approved now. Asked for every message, so that an approval, a rejection or a
// forget holds on the connection that is open.
func (s *Server) approved(node string) bool {
	e, ok := s.Reg.Get(node)
	return ok && e.State == wire.StateApproved
}

// awake clears a host's announced sleep or shutdown once it is heard from again over the same connection (a short
// sleep the connection survived); after a reconnect its hello does it.
func (s *Server) awake(node string) {
	if e, ok := s.Reg.Get(node); !ok || e.Power == "" {
		return
	}
	if err := s.Reg.SetPower(node, "", s.Now()); err != nil {
		s.Log.Printf("register: %v", err)
	}
	s.changed(node)
}

func reportFields(rep wire.Report) map[string]any {
	f := map[string]any{}
	for _, src := range rep.Sources {
		f[src.Source] = map[string]any{"state": src.State, "code": src.Code, "pending": src.Pending, "security": src.Security}
	}
	if rep.Reboot != nil {
		f["reboot_required"] = rep.Reboot.Required
	}
	return f
}

// deliver hands a final job status to the request waiting for it. Phases and progress of the host's current run go
// into its last run, so Home Assistant sees them. A final status nobody waits for any more - the agent reconnected
// and reports a run the hub had to count as interrupted - still settles that run. An agent that takes acks gets one
// once the status is stored (ADR-0114), also for a second copy, which changes nothing else.
func (s *Server) deliver(sess *session, st wire.JobStatus) {
	fields := map[string]any{"job_id": st.JobID, "phase": st.Phase, "code": st.Code}
	if st.Reason != "" {
		fields["reason"] = st.Reason
	}
	if !st.Final() {
		sess.sending.Lock() // a job sent just now records its run first
		s.progress(sess.node, st)
		sess.sending.Unlock()
		return // progress is not an event worth keeping
	}
	sess.mu.Lock()
	ch := sess.waiters[st.JobID]
	delete(sess.waiters, st.JobID)
	sess.mu.Unlock()
	if s.claimSettled(sess.node, st.JobID) {
		defer s.dispatchNext(sess.node) // it waits for the host's own run too, if one is left
	}
	if ch == nil && s.settledAlready(sess.node, st) {
		// The agent sent the result again: the ack to it was lost, or it came from a journal before ADR-0114.
		s.Events.Log(sess.node, "job_status_again", map[string]any{"job_id": st.JobID, "code": st.Code})
		s.acknowledge(sess, st.JobID)
		return
	}
	s.Events.Log(sess.node, "job_status", fields)
	// Stored before the ack: the agent forgets the result once it has the ack. Not stored, no ack - the agent sends
	// it again on its next session.
	stored := true
	if st.InstallStarted != nil {
		// The run wrote the agent's journal: the agent's minimum interval counts from its start (ADR-0110, ADR-0230).
		if err := s.Reg.SetLastInstall(sess.node, *st.InstallStarted, st.NextInstall); err != nil {
			s.Log.Printf("register: %v", err)
			stored = false
		}
	}
	settled := false
	// A job sent just now records its run first, as for progress. An install that waited for its backup has a run
	// under the same ID already: without the wait its result would settle that one, which sendJob then replaces.
	sess.sending.Lock()
	if run, ok := s.currentRun(sess.node, st.JobID); ok {
		finished := s.Now()
		run.Phase, run.Code, run.Reason, run.Detail, run.Finished = "", st.Code, st.Reason, st.Detail, &finished
		run.Summary = st.Summary
		run.Progress, run.Item = nil, ""
		if err := s.Reg.SetRun(sess.node, run); err != nil {
			s.Log.Printf("register: %v", err)
			stored = false
		}
		s.keepInvestigation(sess.node, run, st)
		s.changed(sess.node)
		settled = true
	}
	sess.sending.Unlock()
	if stored {
		s.acknowledge(sess, st.JobID)
	}
	if ch != nil {
		ch <- st // buffered for exactly this one final status; WaitJob records it with what it knows of the job
		return
	}
	s.mu.Lock()
	succ := s.successors[successor{sess.node, st.JobID}]
	s.mu.Unlock()
	if succ != nil {
		select {
		case succ <- st:
		default: // buffered for one final status; a second one changes nothing
		}
		return // the WaitJob that waits for the successor hands on to the queue when it returns
	}
	if settled {
		// Nobody waits for this run any more - the hub restarted during it, or the tunnel broke and the run went on.
		// Commands queued behind it would otherwise wait until the next command for the host.
		s.dispatchNext(sess.node)
	}
}

// progress records the phase, percent and package of the host's current run.
func (s *Server) progress(node string, st wire.JobStatus) {
	run, ok := s.currentRun(node, st.JobID)
	if !ok || st.Phase == "" {
		return
	}
	if run.Code == protocol.CodeInterrupted {
		run.Code, run.Finished = "", nil // the tunnel broke, the run did not: the agent reports on
	}
	if run.Phase == st.Phase && run.Item == st.Item && equalPct(run.Progress, st.Progress) {
		return
	}
	run.Phase, run.Progress, run.Item = st.Phase, st.Progress, st.Item
	s.storeRun(node, run)
}

// currentRun is the host's last run if the status belongs to it and it is not settled yet (running, or counted as
// interrupted because the tunnel broke).
func (s *Server) currentRun(node, jobID string) (Run, bool) {
	e, ok := s.Reg.Get(node)
	if !ok || e.LastRun == nil || e.LastRun.JobID != jobID {
		return Run{}, false
	}
	if c := e.LastRun.Code; c != "" && c != protocol.CodeInterrupted {
		return Run{}, false
	}
	return *e.LastRun, true
}

func equalPct(a, b *int) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }

// Notify sends the current registration state to a connected host, e.g. right after approval. A rejected host's
// connection is closed.
func (s *Server) Notify(node string) {
	e, ok := s.Reg.Get(node)
	s.mu.Lock()
	sess := s.sessions[node]
	s.mu.Unlock()
	if sess == nil {
		return
	}
	if !ok {
		sess.conn.Close() // forgotten
		return
	}
	reason := wire.ReasonNone
	if e.State == wire.StateRejected {
		reason = wire.ReasonRejected
	}
	// Every status carries the features: an agent takes them from the last one it got.
	_ = sess.conn.Send(wire.Status{T: wire.TStatus, State: e.State, Reason: reason, Fingerprint: e.Fingerprint,
		Features: s.features()})
	if e.State == wire.StateRejected {
		sess.conn.Close()
	}
}

// Online reports whether a host is connected and when it last sent something.
func (s *Server) Online(node string) (bool, time.Time) {
	s.mu.Lock()
	sess := s.sessions[node]
	s.mu.Unlock()
	if sess == nil {
		return false, time.Time{}
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return true, sess.lastSeen
}

// DisconnectedSince: when a host that is not connected was last connected. Hosts not seen since the hub started
// count from the hub's start, so a hub restart does not report every host offline at once.
func (s *Server) DisconnectedSince(node string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.lastSeen[node]; ok {
		return t
	}
	return s.started
}

// SendJob signs a job for an approved, connected host, sends it and waits for its final status.
func (s *Server) SendJob(ctx context.Context, node string, verb protocol.Verb, scope string) (wire.JobStatus, AdminCode) {
	job, code := s.StartJob(node, verb, scope, ByAdmin)
	if code != AdminOK {
		return wire.JobStatus{}, code
	}
	return s.WaitJob(ctx, job)
}

// SentJob is a job on its way: StartJob sent it, WaitJob collects its result. An install that waits for a fresh
// backup of its guest (prebackup.go) is not sent yet: WaitJob makes the backup, then sends it.
type SentJob struct {
	ID      string
	node    string
	sess    *session
	run     Run
	ch      chan wire.JobStatus
	pending *pendingInstall
}

// StartJob signs a job for an approved, connected host and sends it. The hub checks what it can know before it
// asks (connected, approved, verb announced by the agent); the agent checks again. Every started job needs a
// WaitJob, which records its outcome.
func (s *Server) StartJob(node string, verb protocol.Verb, scope, by string) (*SentJob, AdminCode) {
	return s.startJob(node, protocol.Job{ID: newJobID(), Verb: verb, Scope: scope}, by)
}

// Who started a job, kept with its run and in job_sent: a Home Assistant client ("ha:<name>"), the admin socket, or
// the hub's own agent rollout.
const (
	ByAdmin   = "admin"
	ByRollout = "rollout"
)

// byHAPrefix starts every ByHA value.
const byHAPrefix = "ha:"

// ByHA names a Home Assistant client as the one who started a job.
func ByHA(client string) string { return byHAPrefix + client }

// startJob completes job (node, times) and sends it; job carries the verb and its parameters, by who asked for it.
// An install or a removal on a guest that gets a fresh backup first (ADR-0096) starts its run in phase backing_up instead; WaitJob
// sends it once the backup is there.
func (s *Server) startJob(node string, job protocol.Job, by string) (*SentJob, AdminCode) {
	if _, code := s.sendable(node, job.Verb); code != AdminOK {
		return nil, code
	}
	if s.windowRefuses(node, job) {
		// The agent would refuse it outside its window; said before a guest is backed up for it (ADR-0109).
		return nil, AdminOutsideWindow
	}
	if s.intervalRefuses(node, job) {
		// The same for the agent's minimum interval since its last run that changed packages (ADR-0110).
		return nil, AdminRateLimited
	}
	if changesPackages(job.Verb) && !oldFiles(job.Scope) && s.Backups != nil {
		if group := s.Backups.FreshFor(node); group != "" {
			return s.awaitBackup(node, job, by, group), AdminOK
		}
	}
	return s.sendJob(node, job, by, time.Time{})
}

// sendable: what the hub can know before it signs a job - the host is known, approved, announced the verb and is
// connected now. Returns its session.
func (s *Server) sendable(node string, verb protocol.Verb) (*session, AdminCode) {
	e, ok := s.Reg.Get(node)
	switch {
	case !ok:
		return nil, AdminUnknownNode
	case e.State != wire.StateApproved:
		return nil, AdminNotApproved
	case !slices.Contains(e.Verbs, verb):
		return nil, AdminVerbUnsupported
	}
	s.mu.Lock()
	sess := s.sessions[node]
	s.mu.Unlock()
	if sess == nil {
		return nil, AdminNotConnected
	}
	return sess, AdminOK
}

// signer is the hub key's signature the agent of a session checks (ADR-0223): hybrid for an agent that asked for it,
// Ed25519 alone for an older one, which knows no other.
func (s *Server) signer(sess *session) func([]byte) []byte {
	if sess != nil && sess.hybrid {
		return s.Key.Sign
	}
	return s.Key.SignClassical
}

// fitManifest gives an agent_update job the release signature the session's agent checks (ADR-0225): to an agent that
// asked for hybrid signatures the hybrid one with the operator key that made it, so that it learns that key; to an
// older agent the Ed25519 one the job already carries. A release without a hybrid signature, or one replaced since the
// job was made, keeps the Ed25519 signature: an agent that learned the hybrid key then refuses it as bad_manifest.
func (s *Server) fitManifest(sess *session, job protocol.Job) protocol.Job {
	if job.Verb != protocol.VerbAgentUpdate || sess == nil || !sess.hybrid || s.Releases == nil {
		return job
	}
	rel := s.Releases.Loaded()
	if rel == nil || rel.HybridSig == nil || !bytes.Equal(rel.Raw, job.Manifest) {
		return job
	}
	job.ManifestSig, job.ManifestKey = rel.HybridSig, rel.HybridKey
	return job
}

// signAndSend signs job for node and sends it over sess; the returned channel gets its final status.
func (s *Server) signAndSend(sess *session, node string, job protocol.Job) (protocol.Job, chan wire.JobStatus, AdminCode) {
	now := s.Now()
	job.Node, job.IssuedAt, job.ExpiresAt = node, now, now.Add(JobLifetime)
	sj, err := protocol.SignJob(s.fitManifest(sess, job), s.signer(sess))
	if err != nil {
		return job, nil, AdminSendFailed
	}
	ch := make(chan wire.JobStatus, 1)
	sess.mu.Lock()
	sess.waiters[job.ID] = ch
	sess.mu.Unlock()
	if err := sess.conn.Send(wire.JobMsg{T: wire.TJob, Job: sj}); err != nil {
		sess.mu.Lock()
		delete(sess.waiters, job.ID)
		sess.mu.Unlock()
		return job, nil, AdminSendFailed
	}
	return job, ch, AdminOK
}

// sendJob sends job and records it as the host's run. started: when the run began, if before now (an install that
// waited for its backup keeps the moment it was asked for); zero means now. What the session delivers of the job waits
// until the run is recorded: the agent can report its first phase, or its result, before this function gets there.
func (s *Server) sendJob(node string, job protocol.Job, by string, started time.Time) (*SentJob, AdminCode) {
	sess, code := s.sendable(node, job.Verb)
	if code != AdminOK {
		return nil, code
	}
	sess.sending.Lock()
	defer sess.sending.Unlock()
	job, ch, code := s.signAndSend(sess, node, job)
	if code != AdminOK {
		return nil, code
	}
	fields := map[string]any{"job_id": job.ID, "verb": job.Verb, "scope": job.Scope, "by": by}
	if job.OutsideWindow != "" {
		fields["outside_window"] = job.OutsideWindow
	}
	if len(job.SecurityFix) > 0 {
		fields["security_fix"] = job.SecurityFix // the shorter minimum age for these (ADR-0111)
	}
	s.Events.Log(node, "job_sent", fields)
	if started.IsZero() {
		started = job.IssuedAt
	}
	run := Run{JobID: job.ID, Verb: job.Verb, Scope: job.Scope, By: by, OutsideWindow: job.OutsideWindow,
		Phase: protocol.PhaseQueued, Started: started}
	s.storeRun(node, run)
	return &SentJob{ID: job.ID, node: node, sess: sess, run: run, ch: ch}, AdminOK
}

// WaitJob waits for the final status of a started job and records it as the host's last run. When it returns, the
// host's next waiting command (queue.go) gets its turn.
func (s *Server) WaitJob(ctx context.Context, j *SentJob) (wire.JobStatus, AdminCode) {
	defer s.dispatchNext(j.node)
	// A stopping hub ends the wait and records nothing: the run stays as it is (ADR-0142).
	ctx, stop := s.untilClose(ctx)
	defer stop()
	if j.pending != nil {
		// The install waits for its guest's fresh backup (prebackup.go); without one it ends here, never sent.
		if st, ok := s.backupFirst(ctx, j); !ok {
			if s.stopping() {
				return wire.JobStatus{JobID: j.ID}, AdminHubStopping
			}
			s.finishRun(j, st)
			return st, AdminOK
		}
	}
	var st wire.JobStatus
	code := AdminOK
	select {
	case got, open := <-j.ch:
		st = got
		if !open && s.stopping() {
			return wire.JobStatus{JobID: j.ID}, AdminHubStopping // Close ended the session, not the agent
		}
		if !open {
			if done, ok := s.settledRun(j.node, j.ID); ok {
				// Its result came over the agent's new session already (ADR-0114); never overwrite it.
				return done, AdminOK
			}
		}
		if !open && s.restarting(j.node, j.ID) {
			return s.awaitSuccessor(ctx, j, "job_awaits_restart")
		}
		if !open && s.claimedOpen(j.node, j.ID) {
			// The agent's new session named the job before the old one ended here (ADR-0114).
			return s.awaitSuccessor(ctx, j, "job_continues")
		}
		if !open {
			// The connection ended before the result: from the hub's view the run was interrupted.
			st, code = wire.JobStatus{JobID: j.ID, Code: protocol.CodeInterrupted}, AdminNotConnected
		}
	case <-ctx.Done():
		j.sess.mu.Lock()
		delete(j.sess.waiters, j.ID)
		j.sess.mu.Unlock()
		if s.stopping() {
			return wire.JobStatus{JobID: j.ID}, AdminHubStopping
		}
		st, code = wire.JobStatus{JobID: j.ID, Code: protocol.CodeTimeout, Detail: "no result from the agent in time"}, AdminTimeout
	}
	s.finishRun(j, st)
	return st, code
}

// restarting: the host's run is still this job, and the agent's last word was that it restarts itself.
func (s *Server) restarting(node, jobID string) bool {
	run, ok := s.currentRun(node, jobID)
	return ok && run.Code == "" && run.Phase == protocol.PhaseRebooting
}

// successor names a job whose result the host's next agent brings: the host it went to and its id.
type successor struct{ node, jobID string }

// awaitSuccessor: the end of the job's connection is expected, and the run goes on. Either the agent reported that it
// restarts itself (agent_update swaps its binary and exits; event job_awaits_restart): the agent that starts next
// reports the result - the new one confirms, or the old one, put back, reports the failed update. Or the agent's
// next session named the job as running or reported (job_continues, ADR-0114). deliver records the result. Only if
// none comes within the job's wait the run counts as timed out.
func (s *Server) awaitSuccessor(ctx context.Context, j *SentJob, event string) (wire.JobStatus, AdminCode) {
	ch := make(chan wire.JobStatus, 1)
	s.mu.Lock()
	s.successors[successor{j.node, j.ID}] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.successors, successor{j.node, j.ID})
		s.mu.Unlock()
	}()
	s.Events.Log(j.node, event, map[string]any{"job_id": j.ID})
	// The result came before this wait listened.
	if e, ok := s.Reg.Get(j.node); ok && e.LastRun != nil && e.LastRun.JobID == j.ID && e.LastRun.Code != "" {
		r := e.LastRun
		return wire.JobStatus{JobID: j.ID, Code: r.Code, Reason: r.Reason, Detail: r.Detail, Summary: r.Summary}, AdminOK
	}
	select {
	case st := <-ch:
		return st, AdminOK
	case <-ctx.Done():
		if s.stopping() {
			return wire.JobStatus{JobID: j.ID}, AdminHubStopping // the run stays open (ADR-0142)
		}
		st := wire.JobStatus{JobID: j.ID, Code: protocol.CodeTimeout,
			Detail: "the agent announced its restart and no agent reported back in time"}
		s.finishRun(j, st)
		return st, AdminTimeout
	}
}

// finishRun records a job's final status as the host's last run, unless another run has started since. WaitJob wakes
// after deliver has recorded the result and the views show it, so the next command can be sent before this; its run
// stays the host's run.
func (s *Server) finishRun(j *SentJob, st wire.JobStatus) {
	finished := s.Now()
	run := j.run
	run.Phase, run.Code, run.Reason, run.Detail, run.Finished = "", st.Code, st.Reason, st.Detail, &finished
	run.Summary = st.Summary
	stored, err := s.Reg.SetRunIfLast(j.node, run)
	if err != nil {
		s.Log.Printf("register: %v", err)
	}
	if stored && st.Code != "" {
		s.keepInvestigation(j.node, run, st)
	}
	if stored {
		s.changed(j.node)
	}
}

func (s *Server) storeRun(node string, run Run) {
	if err := s.Reg.SetRun(node, run); err != nil {
		s.Log.Printf("register: %v", err)
	}
	s.changed(node)
}

func newJobID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
