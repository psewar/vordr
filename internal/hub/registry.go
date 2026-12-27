package hub

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/wire"
)

// Entry is one host in the register. Its key is fixed at the first hello: another key under the same name is
// refused (key_mismatch) until the operator forgets the host.
type Entry struct {
	Node         string         `json:"node"`
	PublicKey    []byte         `json:"public_key"`
	Fingerprint  string         `json:"fingerprint"`
	State        wire.NodeState `json:"state"`
	FirstSeen    time.Time      `json:"first_seen"`
	DecidedAt    *time.Time     `json:"decided_at,omitempty"` // approval or rejection
	AgentVersion string         `json:"agent_version"`
	// AgentSince: since when the host has run AgentVersion (for "the canary ran the release long enough").
	AgentSince *time.Time         `json:"agent_since,omitempty"`
	Facts      facts.Host         `json:"facts"`
	Verbs      []protocol.Verb    `json:"verbs"`
	Policy     wire.PolicySummary `json:"policy"`
	LastReport *wire.Report       `json:"last_report,omitempty"`
	// PendingSince: since when updates have been pending without interruption (for "stale"); a held release does not
	// count (HeldRelease).
	PendingSince *time.Time `json:"pending_since,omitempty"`
	// HeldRelease: the release in another branch the operator holds (ADR-0208), until the host no longer offers
	// exactly it.
	HeldRelease *HeldRelease `json:"held_release,omitempty"`
	// PendingUpdates: the pending updates of the last complete report, each with when it was first reported - the
	// ring delay of automatic installs counts per update (ADR-0107).
	PendingUpdates []PendingUpdate `json:"pending_updates,omitempty"`
	// CleanInstallAt: when the host's last clean system install started (verb install, scope security or all, result
	// ok or ok_reboot_required). A canary's ends the ring delay for what was pending before it (ADR-0107).
	CleanInstallAt *time.Time `json:"clean_install_at,omitempty"`
	// CleanInstallEnd: when that install ended. A canary's run counts only once a complete report received after it
	// says what it left behind (PendingAt; ADR-0118).
	CleanInstallEnd *time.Time `json:"clean_install_end,omitempty"`
	// PendingAt: when the complete report PendingUpdates come from was received.
	PendingAt *time.Time `json:"pending_at,omitempty"`
	// LastInstall: when the agent's last run that changed packages started, as the agent reports it (hello, final
	// status); its install.min_interval_h counts from it (ADR-0110).
	LastInstall *time.Time `json:"last_install,omitempty"`
	// NextInstall: from when an agent with install.burst above 1 takes an install again, as it reports it beside
	// LastInstall (ADR-0230); nil: the plain interval after LastInstall.
	NextInstall *time.Time `json:"next_install,omitempty"`
	// RebootSince: since when the host has needed a reboot without interruption (for "reboot_pending").
	RebootSince *time.Time `json:"reboot_since,omitempty"`
	LastRun     *Run       `json:"last_run,omitempty"`
	// FailedInstall: the host's last install of the system packages (systemInstall) that ended with a problem,
	// kept until one of them goes through again with at least its scope (ADR-0124). Any other job - a check, an image,
	// package or agent update - leaves it: the failure stays the host's problem, and a canary's holds the later rings.
	FailedInstall *Run `json:"failed_install,omitempty"`
	// Power: the host said it goes to sleep or shuts down (wire.Power); cleared by its next hello or message.
	Power      string     `json:"power,omitempty"`
	PowerSince *time.Time `json:"power_since,omitempty"`
}

// Run is the last job the hub sent to a host, with its outcome once known.
type Run struct {
	JobID    string                 `json:"job_id"`
	Verb     protocol.Verb          `json:"verb"`
	Scope    string                 `json:"scope,omitempty"`
	By       string                 `json:"by,omitempty"`    // who started it: ha:<client>, admin, rollout
	Phase    protocol.Phase         `json:"phase,omitempty"` // while running
	Code     protocol.Code          `json:"code,omitempty"`  // once finished
	Reason   protocol.InvalidReason `json:"reason,omitempty"`
	Detail   string                 `json:"detail,omitempty"`
	Started  time.Time              `json:"started"`
	Finished *time.Time             `json:"finished,omitempty"`
	Progress *int                   `json:"progress,omitempty"` // while running, percent of the whole run
	Item     string                 `json:"item,omitempty"`     // while running, the package being worked on
	Summary  *wire.RunSummary       `json:"summary,omitempty"`  // once finished: what an install run did
	// OutsideWindow: why it was asked for outside the host's window (ADR-0087); empty for a run in the window.
	OutsideWindow string `json:"outside_window,omitempty"`
}

// PendingUpdate is one pending update as the register remembers it (ADR-0107). A new target version is a new update.
// Name is empty for a source that reports a count without a package list; the entry then stands for the source's
// whole pending set.
type PendingUpdate struct {
	Source   string    `json:"source"`
	Name     string    `json:"name,omitempty"`
	To       string    `json:"to,omitempty"`
	Security bool      `json:"security,omitempty"`
	Since    time.Time `json:"since"`
}

// AdminCode is the outcome of an administration request; the CLI prints it, scripts can rely on it.
type AdminCode string

const (
	AdminOK                  AdminCode = "ok"
	AdminUnknownNode         AdminCode = "unknown_node"
	AdminFingerprintMismatch AdminCode = "fingerprint_mismatch"
	AdminAlready             AdminCode = "already_in_state"
	AdminNotConnected        AdminCode = "not_connected"
	AdminNotApproved         AdminCode = "not_approved"
	AdminVerbUnsupported     AdminCode = "verb_unsupported_by_agent"
	AdminBadRequest          AdminCode = "bad_request"
	AdminTimeout             AdminCode = "timeout"
	AdminSendFailed          AdminCode = "send_failed"
	AdminStoreFailed         AdminCode = "store_failed"
	AdminNotAllowed          AdminCode = "not_allowed_by_host_policy"
	// AdminClientNotApproved: a Home Assistant client asked for something before (or after) its approval.
	AdminClientNotApproved AdminCode = "client_not_approved"
	// An install needs a state to go back to (backup check, hub.yaml backup), refused with the reason: the host's last
	// backup is older than backup.max_age_hours, PBS has none in its group, PBS does not answer, or hub.yaml names no
	// group for the host.
	AdminBackupStale       AdminCode = "backup_stale"
	AdminBackupMissing     AdminCode = "backup_missing"
	AdminBackupUnreachable AdminCode = "backup_unreachable"
	AdminBackupUnmapped    AdminCode = "backup_unmapped"
	// AdminHubStopping: the hub stopped while it waited for the job's result; the run stays open (ADR-0142).
	AdminHubStopping AdminCode = "hub_stopping"
)

// Registry is the register of hosts, kept in one JSON file that is replaced atomically on every change.
type Registry struct {
	mu    sync.Mutex
	path  string
	nodes map[string]*Entry
	// outOfBounds: what OpenRegistry did not take of the reports an earlier hub stored, one line per host, for the
	// service log (NewServer).
	outOfBounds []string
}

// OpenRegistry loads the register from path; a missing file is an empty register. An earlier hub kept reports
// unbounded: each is bounded as one that comes now (ADR-0195), and a refused one is not shown - unknown until the host
// reports again.
func OpenRegistry(path string) (*Registry, error) {
	list, err := loadList[*Entry](path)
	if err != nil {
		return nil, err
	}
	r := &Registry{path: path, nodes: map[string]*Entry{}}
	for _, e := range list {
		r.nodes[e.Node] = e
		if e.LastReport == nil {
			continue
		}
		if o := boundReport(e.LastReport); !o.whole() {
			if !o.taken() {
				e.LastReport = nil
			}
			r.outOfBounds = append(r.outOfBounds, fmt.Sprintf("stored report of %s out of bounds, kept %v: %v", e.Node,
				o.taken(), o.notTaken()))
		}
	}
	return r, nil
}

// save writes the register; the caller holds mu.
func (r *Registry) save() error {
	list := make([]*Entry, 0, len(r.nodes))
	for _, e := range r.nodes {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Node < list[j].Node })
	return saveList(r.path, list)
}

// Admit decides about a hello whose signature is already verified. Unknown hosts become pending_approval, as long
// as fewer than maxPending are waiting; known hosts must come with their registered key. A host registered with its
// Ed25519 key that proves the hybrid key around it is upgraded to that key; one registered with its hybrid key that
// comes with the Ed25519 half alone is refused as key_downgrade (ADR-0225).
func (r *Registry) Admit(h wire.Hello, fingerprint string, now time.Time, maxPending int) (wire.NodeState, wire.StatusReason, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.nodes[h.Node]
	if e == nil {
		if r.countLocked(wire.StatePendingApproval) >= maxPending {
			return wire.StateRejected, wire.ReasonTooManyPending, nil
		}
		e = &Entry{Node: h.Node, PublicKey: h.PublicKey, Fingerprint: fingerprint, State: wire.StatePendingApproval,
			FirstSeen: now}
		r.nodes[h.Node] = e
	}
	if e.Fingerprint != fingerprint {
		switch compareKeys(e.PublicKey, h.PublicKey) {
		case keyUpgrade:
			if e.State != wire.StateRejected {
				e.PublicKey, e.Fingerprint = h.PublicKey, fingerprint
			}
		case keyDowngrade:
			return wire.StateRejected, wire.ReasonKeyDowngrade, nil
		default:
			return wire.StateRejected, wire.ReasonKeyMismatch, nil
		}
	}
	if e.State == wire.StateRejected {
		return wire.StateRejected, wire.ReasonRejected, nil
	}
	if e.AgentVersion != h.AgentVersion || e.AgentSince == nil {
		since := now
		e.AgentSince = &since
	}
	e.AgentVersion, e.Facts, e.Verbs, e.Policy = h.AgentVersion, h.Facts, h.Verbs, h.Policy
	// The agent's own record; an agent before ADR-0110 sends none and announces no interval.
	e.LastInstall, e.NextInstall = h.LastInstall, h.NextInstall
	e.Power, e.PowerSince = "", nil // it is up again
	return e.State, wire.ReasonNone, r.save()
}

// SetLastInstall records the start of a run that wrote the agent's journal, from its final status (ADR-0110), and from
// when the agent takes the next one, if it says so (next, ADR-0230). Only for an approved host, as SetPower: a host that
// waits writes nothing into the register (ADR-0277).
func (r *Registry) SetLastInstall(node string, at time.Time, next *time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.nodes[node]
	if e == nil || e.State != wire.StateApproved || (sameTime(e.LastInstall, &at) && sameTime(e.NextInstall, next)) {
		return nil
	}
	e.LastInstall, e.NextInstall = &at, next
	return r.save()
}

func sameTime(a, b *time.Time) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Equal(*b)
}

// SetPower records what an approved host said about going away (wire.Power), or "" once it is heard from again.
// Unchanged: nothing written.
func (r *Registry) SetPower(node, state string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.nodes[node]
	if e == nil || e.State != wire.StateApproved || e.Power == state {
		return nil
	}
	e.Power, e.PowerSince = state, nil
	if state != "" {
		e.PowerSince = &at
	}
	return r.save()
}

func (r *Registry) countLocked(s wire.NodeState) int {
	n := 0
	for _, e := range r.nodes {
		if e.State == s {
			n++
		}
	}
	return n
}

// Decide approves or rejects a host. Approval needs the fingerprint the operator compared with the host itself.
func (r *Registry) Decide(node string, to wire.NodeState, fingerprint string, now time.Time) AdminCode {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.nodes[node]
	switch {
	case e == nil:
		return AdminUnknownNode
	case to == wire.StateApproved && fingerprint != e.Fingerprint:
		return AdminFingerprintMismatch
	case e.State == to:
		return AdminAlready
	}
	old := e.State
	e.State = to
	e.DecidedAt = &now
	if err := r.save(); err != nil {
		e.State = old
		return AdminStoreFailed
	}
	return AdminOK
}

// ApproveWaiting approves a host only while it waits for approval and fingerprint is the one of its key, decided under
// the register's lock on the register as it is then (ADR-0192). Unlike Decide, it never changes an approved or a
// rejected host: a rejection at the hub is not undone from Home Assistant.
func (r *Registry) ApproveWaiting(node, fingerprint string, now time.Time) AdminCode {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.nodes[node]
	switch {
	case e == nil:
		return AdminUnknownNode
	case e.State != wire.StatePendingApproval:
		return AdminNotWaiting
	case fingerprint != e.Fingerprint:
		return AdminFingerprintMismatch
	}
	e.State, e.DecidedAt = wire.StateApproved, &now
	if err := r.save(); err != nil {
		e.State, e.DecidedAt = wire.StatePendingApproval, nil
		return AdminStoreFailed
	}
	return AdminOK
}

// Forget removes a host; its next hello starts over as pending (e.g. after a reinstall with a new key).
func (r *Registry) Forget(node string) AdminCode {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.nodes[node]
	if e == nil {
		return AdminUnknownNode
	}
	delete(r.nodes, node)
	if err := r.save(); err != nil {
		r.nodes[node] = e
		return AdminStoreFailed
	}
	return AdminOK
}

// SetReport stores a report as if the hub had received it at the agent's own check time; see SetReportAt.
func (r *Registry) SetReport(node string, rep wire.Report) error {
	return r.SetReportAt(node, rep, rep.CheckedAt)
}

// SetReportAt stores the last report of an approved host, received by the hub at received, and keeps track of how
// long updates have been pending. A report whose sources failed changes nothing about that: it says nothing about what
// is pending.
//
// Something newly pending counts from the later of the agent's check time and the hub's receive time. The ring delay
// (ADR-0107) compares these times with the hub's clock, and a host whose clock lags - a board without a real-time
// clock, checking before its time is synced - would otherwise date its new updates days back and skip the delay.
// A clock that runs ahead only makes the wait longer.
func (r *Registry) SetReportAt(node string, rep wire.Report, received time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.nodes[node]
	if e == nil || e.State != wire.StateApproved {
		return nil
	}
	e.LastReport = &rep
	if system, version, ok := reportedSystem(rep); ok {
		e.Facts.OS, e.Facts.OSVersion = system, version // the system as this check found it (ADR-0210)
	}
	seen := rep.CheckedAt
	if received.After(seen) {
		seen = received
	}
	switch pending, known := pendingCount(rep); {
	case !known:
	case pending == 0:
		e.PendingSince, e.PendingUpdates, e.HeldRelease = nil, nil, nil
		at := seen
		e.PendingAt = &at
	default:
		if e.HeldRelease != nil && !e.HeldRelease.offeredIn(rep) {
			e.HeldRelease = nil // a newer release, another branch, or installed: it counts from now (ADR-0208)
		}
		switch {
		case undecided(rep, pending, e.HeldRelease) == 0:
			e.PendingSince = nil // all that is pending is held, by the operator's decision (ADR-0208, ADR-0229)
		case e.PendingSince == nil:
			at := seen
			e.PendingSince = &at
		}
		e.PendingUpdates = pendingUpdates(rep, e.PendingUpdates, seen)
		at := seen
		e.PendingAt = &at
	}
	// The same for the reboot; a report without an answering signal says nothing about it.
	if rb := rep.Reboot; rb != nil && len(rb.Checked) > 0 {
		switch {
		case !rb.Required:
			e.RebootSince = nil
		case e.RebootSince == nil:
			at := seen
			e.RebootSince = &at
		}
	}
	return r.save()
}

// pendingCount sums the pending updates of all sources; known is false if a source could not be checked.
func pendingCount(rep wire.Report) (int, bool) {
	n := 0
	for _, s := range rep.Sources {
		if s.Source == source.DeviceHealth {
			// The device's own state (ADR-0271) carries no updates: a degraded array is a problem, but the updates the
			// device offers stay known beside it.
			continue
		}
		if s.State == protocol.SourceCheckFailed || s.State == protocol.SourceUnknown {
			return 0, false
		}
		n += s.Pending
	}
	return n, len(rep.Sources) > 0
}

// undecided: how many of the pending updates of a complete report nobody decided to leave - not the packages the host's
// agent.yaml holds (ADR-0229), nor the release the operator holds at the hub (held, ADR-0208). Only these count as
// pending too long.
func undecided(rep wire.Report, pending int, held *HeldRelease) int {
	for _, s := range rep.Sources {
		if s.KeptBackWhy == protocol.KeptBackHeld {
			pending -= s.KeptBack
		}
	}
	if held != nil {
		pending--
	}
	return max(pending, 0)
}

// reportedSystem: the system as the first checked source of rep that names it gives it - facts os and os_version, each
// within the bound of the hello's facts (ADR-0210). ok is false where no checked source names both, or the one that
// does names a value beyond the bound.
func reportedSystem(rep wire.Report) (system, version string, ok bool) {
	for _, s := range rep.Sources {
		if s.State == protocol.SourceCheckFailed || s.State == protocol.SourceUnknown {
			continue
		}
		system, version = s.Facts[source.FactOS], s.Facts[source.FactOSVersion]
		if system == "" || version == "" {
			continue
		}
		return system, version, textBound(system, maxFactLen) == "" && textBound(version, maxFactLen) == ""
	}
	return "", "", false
}

// pendingUpdates lists the pending updates of a complete report; an update the register knew keeps its time, a new one
// counts from seen.
func pendingUpdates(rep wire.Report, old []PendingUpdate, seen time.Time) []PendingUpdate {
	since := make(map[PendingUpdate]time.Time, len(old))
	for _, u := range old {
		at := u.Since
		u.Since = time.Time{}
		since[u] = at
	}
	var out []PendingUpdate
	add := func(u PendingUpdate) { // u without Since: the key
		at, known := since[u]
		if !known {
			at = seen
		}
		u.Since = at
		out = append(out, u)
	}
	for _, s := range rep.Sources {
		switch {
		case s.Pending == 0:
		case len(s.Packages) == 0:
			add(PendingUpdate{Source: s.Source, Security: s.Security > 0})
		default:
			for _, p := range s.Packages {
				add(PendingUpdate{Source: s.Source, Name: p.Name, To: p.To, Security: p.Security})
			}
		}
	}
	return out
}

// cleanSystemInstall: an install of the system packages (systemInstall) that went through and changed
// packages. A run that found nothing to install met no update, and its ok says nothing about them, so it ends no ring
// delay (ADR-0107: with nothing installed at the canaries, the delay holds). That happens when
// nothing of the scope is pending, or with install.mode upgrade, which leaves packages that need new dependencies
// pending. Such a run writes no journal and sends no summary.
func cleanSystemInstall(run Run) bool {
	return systemInstall(run) && wentThrough(run.Code) && run.Summary != nil && run.Summary.PackageCount > 0
}

// systemInstall: an install of what the host's update sources report, scope security, all or programs.
func systemInstall(run Run) bool {
	scope := protocol.ScopeKind(run.Scope)
	return run.Verb == protocol.VerbInstall &&
		(scope == protocol.ScopeSecurity || scope == protocol.ScopeAll || scope == protocol.ScopePrograms)
}

// covers: a system install of scope run takes at least what one of scope failed takes. all covers security and
// programs; those two take different updates, so neither covers the other (ADR-0227).
func covers(run, failed string) bool {
	return protocol.ScopeKind(run) == protocol.ScopeAll || run == failed
}

func wentThrough(c protocol.Code) bool {
	return c == protocol.CodeOK || c == protocol.CodeOKRebootRequired
}

// SetRun stores the last job of a host, when its last clean system install started and ended, and its last failed
// system install (ADR-0124): a system install with a problem code is kept; one that goes through clears it when its
// scope covers the failed one's (covers). A refusal, a run still going, and every other job leave it.
func (r *Registry) SetRun(node string, run Run) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.setRunLocked(node, run)
}

// SetRunIfLast stores run as SetRun does, but only while it is the host's last run or the host has none; false: a
// run that started since is the host's last run, and nothing was stored. Checked and stored under one lock, so that
// a run started in between is never replaced by the end of the one before.
func (r *Registry) SetRunIfLast(node string, run Run) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.nodes[node]; e != nil && e.LastRun != nil && e.LastRun.JobID != run.JobID {
		return false, nil
	}
	return true, r.setRunLocked(node, run)
}

// setRunLocked is SetRun; the caller holds r.mu.
func (r *Registry) setRunLocked(node string, run Run) error {
	e := r.nodes[node]
	if e == nil {
		return nil
	}
	e.LastRun = &run
	if cleanSystemInstall(run) {
		at := run.Started
		e.CleanInstallAt, e.CleanInstallEnd = &at, nil
		if run.Finished != nil {
			end := *run.Finished
			e.CleanInstallEnd = &end
		}
	}
	if systemInstall(run) {
		switch f := e.FailedInstall; {
		case run.Code != "" && run.Code.Problem():
			failed := run
			e.FailedInstall = &failed
		case f != nil && wentThrough(run.Code) && covers(run.Scope, f.Scope):
			e.FailedInstall = nil
		}
	}
	return r.save()
}

// Get returns a copy of one entry.
func (r *Registry) Get(node string) (Entry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.nodes[node]; e != nil {
		return *e, true
	}
	return Entry{}, false
}

// List returns copies of all entries, sorted by node.
func (r *Registry) List() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Entry, 0, len(r.nodes))
	for _, e := range r.nodes {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Node < out[j].Node })
	return out
}
