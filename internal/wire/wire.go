// Package wire is the tunnel protocol between agent and hub: JSON text messages over a WebSocket over TLS, opened
// by the agent. Every message carries its type in "t".
//
//	hub   -> agent  challenge   {nonce, hub_sig}     hub_sig only for an agent that sent its own nonce in the upgrade
//	                                                 request (ChallengeNonceHeader, ADR-0170)
//	agent -> hub    hello      {node, public_key, signature, agent_version, facts, verbs, policy}
//	hub   -> agent  status      {state, reason}      again whenever the state changes (e.g. approved)
//	agent -> hub    heartbeat   every HeartbeatInterval; the hub answers with a heartbeat
//	agent -> hub    report      {sources, reboot}    after every check
//	hub   -> agent  job         {job: SignedJob}     only to approved agents
//	agent -> hub    job_status  {job_id, phase | code, reason, detail}
//	agent -> hub    power       {state}              the host is about to sleep or shut down (hub 0.15.0 and later)
//	agent -> hub    inventory   {locations}          packages of pip, pipx, npm; only to a hub whose status
//	                                                 announced FeatureInventory (hub 0.18.0 and later)
//	hub   -> agent  ack         {job_id}             a final job_status is stored; only to an agent whose hello
//	                                                 named its runs (ADR-0114)
//	agent -> hub    system_inventory {format, host, ...}  the security inventory of a Windows host after every check;
//	                                                 only to a hub whose status announced FeatureSystemInventory
//	                                                 (design/security-findings.md 6, ADR-0216)
//	agent -> hub    readings    {volumes, folders}   free space and the size of watched folders after every check; only
//	                                                 to a hub whose status announced FeatureReadings (ADR-0237)
//	agent -> hub    software    {kinds, entries}     which containers and named services run, when that changed and
//	                                                 with every check; only to a hub that announced FeatureSoftware
//	                                                 (ADR-0288)
//	agent -> hub    events      {events, dropped, channels}  the catalog's Windows events since the last one, every
//	                                                 EventsInterval; only to a hub whose status announced
//	                                                 FeatureDetection (ADR-0251); long scripts and other long
//	                                                 values whole only to one that announced FeatureScriptText
//	                                                 (ADR-0261) and FeatureLongFields (ADR-0262), the events of
//	                                                 PowerShell 7 to one that announced FeaturePowerShell7
//	                                                 (ADR-0265)
//	hub   -> agent  watch       {detail}             someone watches the host for the next live.WatchTime; only to an
//	                                                 agent whose hello named policy.live (ADR-0256)
//	agent -> hub    live        {cpu, memory, volumes, units}  every few seconds while watched, never otherwise
package wire

import (
	"time"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/inventory"
	"github.com/psewar/vordr/internal/investigate"
	"github.com/psewar/vordr/internal/live"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/software"
	"github.com/psewar/vordr/internal/source"
)

const (
	TunnelPath        = "/v1/tunnel"
	HeartbeatInterval = 30 * time.Second
	// IdleTimeout: the hub drops a connection that sent nothing for this long and reports the host offline.
	IdleTimeout = 3 * HeartbeatInterval
	// HelloTimeout: an agent has this long after the challenge to prove its key.
	HelloTimeout = 10 * time.Second
	// MaxMessage bounds one message (a report lists every pending package).
	MaxMessage = 4 << 20
	NonceSize  = 32
)

const (
	TChallenge = "challenge"
	THello     = "hello"
	TStatus    = "status"
	THeartbeat = "heartbeat"
	TReport    = "report"
	TJob       = "job"
	TJobStatus = "job_status"
	TPower     = "power"
	TInventory = "inventory"
	TVet       = "vet"        // agent -> hub: the plan of a pip/npm update, to be checked against OSV (11.4)
	TVetResult = "vet_result" // hub -> agent: the signed answer, only to an agent that asked
	TAck       = "ack"        // hub -> agent: a final job status is stored (ADR-0114)
	// TSystemInventory: agent -> hub, the security inventory of a Windows host (SystemInventory).
	TSystemInventory = "system_inventory"
	// TReadings: agent -> hub, what a host measures besides its updates (Readings).
	TReadings = "readings"
	// TSoftware: agent -> hub, which containers and named services of a host run (Software).
	TSoftware = "software"
	// TEvents: agent -> hub, the Windows events of the detection catalog (Events, ADR-0251).
	TEvents = "events"
	TWatch  = "watch" // hub -> agent (Watch, ADR-0256)
	TLive   = "live"  // agent -> hub (Live) and hub -> client (LiveView)
)

// Vet asks the hub to vouch for the plan of a running pip/npm update (job_id), dependencies included.
type Vet struct {
	T         string                `json:"t"`
	JobID     string                `json:"job_id"`
	Ecosystem string                `json:"ecosystem"`
	Packages  []protocol.VetPackage `json:"packages"`
	// Weigh: compare the plan's findings with those installed (ADR-0292), for a location agent.yaml names in
	// packages.weigh_findings. Gone: what the update takes away, so that the hub can say what it closes. Both only to a
	// hub that announced FeatureWeigh.
	Weigh bool                  `json:"weigh,omitempty"`
	Gone  []protocol.VetPackage `json:"gone,omitempty"`
}

// VetResult is the hub's signed answer (protocol.Vet).
type VetResult struct {
	T     string             `json:"t"`
	JobID string             `json:"job_id"`
	Vet   protocol.SignedVet `json:"vet"`
}

// MaxVetPackages bounds one plan; a global npm package with its whole tree has a few hundred.
const MaxVetPackages = 5000

// Features a hub announces in its status, beyond what every hub understands. An agent sends a message of a newer
// kind only to a hub that named it: an older hub drops the connection on a message it does not know, and the agent
// must not find that out by trying.
const (
	FeatureInventory = "inventory"
	// FeatureVet: the hub answers vet messages, so pip/npm updates can run (11.4).
	FeatureVet = "vet"
	// FeatureWeigh: the hub takes wire.Vet.Weigh and answers it with protocol.Vet.Weighed (ADR-0292).
	FeatureWeigh = "weigh"
	// FeatureAck: the hub takes Runs in the hello and acknowledges every final job status (ADR-0114). It is announced
	// in the challenge already, because the hello comes before the status, and an older hub refuses a hello with
	// fields it does not know.
	FeatureAck = "ack"
	// FeatureContainers: the hub keeps an inventory location of kind container (ADR-0113). An older hub would count
	// the images among the pip/npm packages, so an agent sends them only to a hub that announced this.
	FeatureContainers = "containers"
	// FeatureImageContents: the hub matches the packages inside container images with its OSV data (ADR-0120). The
	// agent reads them only for a hub that announced this: reading costs the host a little, and an older hub would
	// only carry them around.
	FeatureImageContents = "image_contents"
	// FeatureRebootWindow: the hub takes PolicySummary.RebootWindow and RebootWindowOnly in the hello (ADR-0187).
	// Announced in the challenge, like FeatureAck: an older hub refuses a hello with fields it does not know.
	FeatureRebootWindow = "reboot_window"
	// FeatureInstallBurst: the hub takes PolicySummary.InstallBurst and Hello.NextInstall (ADR-0230). Announced in the
	// challenge, like FeatureAck.
	FeatureInstallBurst = "install_burst"
	// FeatureSystemInventory: the hub keeps the security inventory of Windows hosts and checks the findings lists of
	// clients against it (ADR-0216). An agent sends system_inventory only to a hub that announced it.
	FeatureSystemInventory = "system_inventory"
	// FeatureReadings: the hub keeps the readings of its hosts (ADR-0237). An agent sends readings only to a hub that
	// announced it. A further kind of value in the message needs no further feature: a hub that does not know it
	// ignores it.
	FeatureReadings = "readings"
	// FeatureSoftware: the hub keeps which containers and services of its hosts run (ADR-0288). An agent looks and sends
	// only for a hub that announced it.
	FeatureSoftware = "software"
	// FeatureHybrid: in a challenge, the hub signed it with its hybrid key and takes a hello signed with a hybrid key
	// (ADR-0223). To an agent only when it asked (SignatureSchemeHeader), to Home Assistant always: a hub before it
	// refuses a hello whose key is not Ed25519 alone. From then on it signs this agent's jobs, vet answers and
	// release signatures hybrid.
	FeatureHybrid = "hybrid_signatures"
	// FeatureDetection: the hub evaluates Sigma rules on the events of its hosts (ADR-0251). An agent whose agent.yaml
	// turns detection on reads and sends events only to a hub that announced it, so that nothing is read for nobody.
	FeatureDetection = "detection"
	// FeatureScriptText: the hub takes the text of a PowerShell script up to detection.MaxScriptTextLen (ADR-0261). To
	// one that did not announce it an agent sends the text in pieces of detection.MaxFieldLen: an older hub refuses the
	// whole message otherwise.
	FeatureScriptText = "script_text"
	// FeatureLongFields: the hub takes every value of an event up to detection.MaxLongFieldLen (ADR-0262). For one that
	// did not announce it an agent cuts them to detection.MaxFieldLen, for the same reason.
	FeatureLongFields = "long_fields"
	// FeaturePowerShell7: the hub has rules for detection.PowerShell7Channel and takes its scripts like those of Windows
	// PowerShell (ADR-0265). For one that did not announce it an agent leaves the channel out: the hub has no use for its
	// events and refuses the whole message for a long script in it.
	FeaturePowerShell7 = "powershell_7"
	// FeatureInvestigate: the hub takes PolicySummary.Investigate in the hello and investigate jobs' results
	// (ADR-0252). Announced in the challenge, like FeatureAck: an older hub refuses a hello with fields it does not know.
	FeatureInvestigate = "investigate"
	// FeatureLive: the hub takes PolicySummary.Live in the hello and passes on what a watched host sends (ADR-0256).
	// Announced in the challenge, like FeatureAck, and to clients in their status: they may send watch and control.
	FeatureLive = "live"
	// FeatureHardware: the hub takes facts.Host.Hardware in the hello (ADR-0289). Announced in the challenge, like
	// FeatureAck.
	FeatureHardware = "hardware"
)

// FeatureEcosystem: the hub matches the packages of ecosystem e, one beyond PyPI and npm (versions.Ecosystem.Extra),
// with its OSV data, as "ecosystem:<e>" (ADR-0243). An agent reads such locations only for a hub that announced it:
// an older hub, or one without e in osv.ecosystems, would show their counts as unknown.
func FeatureEcosystem(e string) string { return "ecosystem:" + e }

// SystemInventory is the security inventory of a Windows host (design/security-findings.md 3.1 and 6): the report of
// `vordr-agent inventory` without a list, with what checking findings needs (secinv.Inventory). The hub refuses it
// whole when it is larger than MaxSystemInventory or a field is out of its bound (internal/hub/secfindings.go,
// ADR-0195), and keeps the host's last one.
type SystemInventory struct {
	T string `json:"t"`
	secinv.Inventory
}

// MaxSystemInventory bounds one system_inventory message. An inventory has a few hundred products and packages and a
// few dozen runtimes and libraries; the agent leaves out the applications, which the hub does not need, when it would
// be larger, and sends nothing when it still is.
const MaxSystemInventory = 1 << 20

// Readings is what a host measures besides its updates: free space and the size of the folders agent.yaml names
// (ADR-0237). The hub refuses it whole when it is larger than MaxReadings or a field is out of its bound
// (internal/hub/readings.go), and keeps the host's last one.
type Readings struct {
	T string `json:"t"`
	readings.Readings
}

// MaxReadings bounds one readings message. check-config refuses a storage section that would lead to a larger one
// (protocol.MaxStorageText). Every host view carries the readings to every client, and a snapshot of all hosts must stay
// within MaxMessage.
const MaxReadings = 64 << 10

// Software is which containers and named services of a host run (ADR-0288). The hub refuses it whole when it is larger
// than MaxSoftware or a field is out of its bound (internal/hub/software.go), and keeps the host's last one.
type Software struct {
	T string `json:"t"`
	software.Report
}

// MaxSoftware bounds one software message; the agent leaves out entries until it fits.
const MaxSoftware = 128 << 10

// Events carries a host's detection batch (ADR-0251). The hub refuses it whole when it is larger than MaxEvents or a
// field is out of its bound (internal/hub/detection.go); an agent fills a message only up to that size.
type Events struct {
	T string `json:"t"`
	detection.Batch
}

// MaxEvents bounds one events message, below MaxMessage.
const MaxEvents = 2 << 20

// EventsInterval: how often an agent with detection on sends what it read. Short enough that an attack shows within a
// minute, long enough that a quiet host sends one small message.
const EventsInterval = 30 * time.Second

// Watch asks the agent to send Live for the next live.WatchTime. It carries no authority: it reads only what agent.yaml
// names.
type Watch struct {
	T string `json:"t"`
	// Detail: someone looks at this host alone; without it, at many at once, and the agent reads less often.
	Detail bool `json:"detail,omitempty"`
}

// Live is what a watched host sends (ADR-0256). The hub refuses it whole when it is larger than MaxLive or a field is
// out of its bound (internal/hub/live.go), passes it on to the clients that watch and keeps nothing of it.
type Live struct {
	T string `json:"t"`
	live.Snapshot
}

// MaxLive bounds one live message; the agent leaves out units until it fits.
const MaxLive = 256 << 10

// Runs is what the agent knows about its runs, in the hello to a hub that announced FeatureAck in its challenge
// (ADR-0114). The hub takes it as the fact and stops guessing from the disconnect. Absent: an agent before ADR-0114,
// or a hub that did not announce it; the hub then keeps its guess.
type Runs struct {
	// Running: the jobs the agent carries out now.
	Running []string `json:"running"`
	// Unacknowledged: final results the agent holds and sends on this session - its run journal until the hub
	// acknowledged it, a self-update or a reboot it reports after its restart.
	Unacknowledged []string `json:"unacknowledged"`
}

// Ack tells the agent that the hub has stored the final status of a job; the run journal counts a result as reported
// only then (ADR-0114). It carries no authority: a forged one could only make the agent stop resending a result, and
// whoever can forge it can also drop the result.
type Ack struct {
	T     string `json:"t"`
	JobID string `json:"job_id"`
}

// Inventory lists the packages of language package managers on the host (design 11.2). The hub matches them against
// its OSV data; they go nowhere else. The hub takes each field only within its bound, before it keeps anything of it
// (internal/hub/bounds.go, ADR-0195); a new field here or in the types it holds gets its bound there.
type Inventory struct {
	T         string               `json:"t"`
	CheckedAt time.Time            `json:"checked_at"`
	Locations []inventory.Location `json:"locations"`
	// OutdatedAt: when the agent last asked the registries for newer releases (11.3); nil: it does not ask.
	OutdatedAt *time.Time `json:"outdated_at,omitempty"`
	// MinAgeDays: how long a release must have been public to be a candidate, as the host's policy says.
	MinAgeDays int `json:"min_age_days,omitempty"`
	// MinAgeDaysSecurity: the shorter minimum age for fixes (ADR-0111). Its presence says that the agent reports
	// security candidates and takes security_fix in its jobs; agents before it: 0, and the hub sends no such job.
	MinAgeDaysSecurity int `json:"min_age_days_security,omitempty"`
}

// MaxInventory bounds an inventory message below MaxMessage; the agent shortens the largest locations to fit
// (their code says so).
const MaxInventory = 3 << 20

// Power: the host says it is about to sleep or shut down. Until its next hello or message, a missing connection is no
// problem: a PC that sleeps is expected to be away, one that drops off without notice is not.
type Power struct {
	T     string `json:"t"`
	State string `json:"state"` // PowerSleeping or PowerShutdown
}

const (
	PowerSleeping = "sleeping"
	PowerShutdown = "shutdown"
)

// ValidPower reports whether s is a power state a host may announce.
func ValidPower(s string) bool { return s == PowerSleeping || s == PowerShutdown }

// Type reads only the type of a message.
type Type struct {
	T string `json:"t"`
}

type Challenge struct {
	T     string `json:"t"`
	Nonce []byte `json:"nonce"`
	// Features: what the hub accepts in the hello (FeatureAck). Hubs before ADR-0114 send none.
	Features []string `json:"features,omitempty"`
	// HubSig: the hub key's signature over ChallengeSigned(nonce, the agent's nonce), sent only to an agent that gave
	// its own nonce in the upgrade request (ADR-0170). Hubs before it send none; agents before it ignore the field.
	// Hybrid (internal/hybrid) to an agent that asked for it (SignatureSchemeHeader); Features then names
	// FeatureHybrid (ADR-0223).
	HubSig []byte `json:"hub_sig,omitempty"`
	// HubKey: the hub's hybrid public key, with a hybrid HubSig. An agent whose agent.yaml pins the Ed25519 key alone
	// learns the ML-DSA half from it (ADR-0225).
	HubKey []byte `json:"hub_key,omitempty"`
}

// PolicySummary is what the local policy allows; the hub offers only matching buttons in Home Assistant.
type PolicySummary struct {
	AllowedScopes []string  `json:"allowed_scopes"`
	DefaultScope  string    `json:"default_scope,omitempty"`
	Auto          string    `json:"auto"`
	AutoScope     string    `json:"auto_scope,omitempty"` // what install.auto installs; empty: DefaultScope (agents before 0.8.2)
	RebootAllowed bool      `json:"reboot_allowed"`
	AgentUpdate   bool      `json:"agent_update"`
	Apps          []AppInfo `json:"apps,omitempty"`
	// Window and TZ: when the local policy lets installs run, in the host's own time zone (IANA name). The hub plans
	// install.auto: hub runs inside it instead of asking and being refused (design 10.3). Agents before 0.7.4: none.
	// TZ comes with either window, this one or RebootWindow.
	Window *WindowInfo `json:"window,omitempty"`
	TZ     string      `json:"tz,omitempty"`
	// RebootWindow and RebootWindowOnly: reboot.window and reboot.window_only (ADR-0154) of a host with reboot.allowed,
	// in TZ, so that Home Assistant can say when a reboot runs (ADR-0187). Only to a hub that announced
	// FeatureRebootWindow in its challenge; agents before it, and hosts without a reboot window, send none.
	RebootWindow     *WindowInfo `json:"reboot_window,omitempty"`
	RebootWindowOnly bool        `json:"reboot_window_only,omitempty"`
	// OutsideWindow: install and reboot jobs that carry a reason run outside the windows too (ADR-0087). Agents before
	// it: false, and the hub sends them no such job (they would refuse the unknown field as an invalid job).
	OutsideWindow bool `json:"outside_window,omitempty"`
	// MinIntervalH: install.min_interval_h, the agent's minimum gap between install runs of the system packages or an
	// app (ADR-0110). Agents before it: 0, and the hub leaves the check to the agent.
	MinIntervalH int `json:"min_interval_h,omitempty"`
	// InstallBurst: install.burst, how many such runs the agent takes in a row before MinIntervalH holds (ADR-0230).
	// Only above 1 and only to a hub that announced FeatureInstallBurst; absent it is 1.
	InstallBurst int `json:"install_burst,omitempty"`
	// Investigate: the kinds of investigate job agent.yaml configures (ADR-0252), so that clients offer only those.
	// Only to a hub that announced FeatureInvestigate.
	Investigate []investigate.Kind `json:"investigate,omitempty"`
	// Live: the host can be watched (live.enabled, ADR-0256). Only to a hub that announced FeatureLive.
	Live bool `json:"live,omitempty"`
}

// WindowInfo is install.window of agent.yaml: days mon..sun, start and end HH:MM (end before start: over midnight).
type WindowInfo struct {
	Days  []string `json:"days"`
	Start string   `json:"start"`
	End   string   `json:"end"`
}

type AppInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Hello is the agent's first message. The hub takes each field only within its bound, before it keeps anything of it
// (internal/hub/hello.go, ADR-0191); a new field gets its bound there.
type Hello struct {
	T    string `json:"t"`
	Node string `json:"node"`
	// PublicKey and Signature: the agent's hybrid key and its hybrid signature over HelloSigned(nonce, node,
	// public_key) to a hub whose challenge named FeatureHybrid; the Ed25519 key alone and its signature to an older
	// one (ADR-0223).
	PublicKey    []byte          `json:"public_key"`
	Signature    []byte          `json:"signature"`
	AgentVersion string          `json:"agent_version"`
	Facts        facts.Host      `json:"facts"`
	Verbs        []protocol.Verb `json:"verbs"` // what this agent version can do
	Policy       PolicySummary   `json:"policy"`
	// LastInstall: when the run in the agent's journal started - the last run that changed packages, from which
	// install.min_interval_h counts (ADR-0110). Absent when there is none, and from agents before it.
	LastInstall *time.Time `json:"last_install,omitempty"`
	// NextInstall: with PolicySummary.InstallBurst, from when the agent takes an install again (ADR-0230) - in the past
	// while it takes one now. Absent like LastInstall.
	NextInstall *time.Time `json:"next_install,omitempty"`
	// Runs: the jobs the agent runs and the results it holds, only to a hub that announced FeatureAck (ADR-0114).
	Runs *Runs `json:"runs,omitempty"`
}

// helloContext separates hello signatures from anything else the agent key signs.
const helloContext = "vordr/hello/v1\x00"

// HelloSigned is what the agent signs to prove its key for this connection. The nonce binds it to the challenge,
// node and key bind it to the claimed identity. pub is the key the hello carries, Ed25519 alone or hybrid.
func HelloSigned(nonce []byte, node string, pub []byte) []byte {
	b := append([]byte(helloContext), nonce...)
	b = append(b, 0)
	b = append(b, node...)
	b = append(b, 0)
	return append(b, pub...)
}

// NodeState is the registration state of a host at the hub.
type NodeState string

const (
	StatePendingApproval NodeState = "pending_approval"
	StateApproved        NodeState = "approved"
	StateRejected        NodeState = "rejected"
)

// StatusReason says why the hub refused a hello. "" with an approved or pending state.
type StatusReason string

const (
	ReasonNone           StatusReason = ""
	ReasonBadHello       StatusReason = "bad_hello"        // malformed, bad node name or key, signature wrong
	ReasonKeyMismatch    StatusReason = "key_mismatch"     // the node is registered with another key
	ReasonTooManyPending StatusReason = "too_many_pending" // the hub holds no more unapproved hosts
	ReasonRejected       StatusReason = "rejected"         // the operator rejected this host
	// ReasonKeyDowngrade: the hub holds the hybrid key of this host or client, and the hello proves its Ed25519 key
	// alone - an agent or integration before ADR-0223 put back, or someone who has the Ed25519 key only (ADR-0225).
	ReasonKeyDowngrade StatusReason = "key_downgrade"
)

type Status struct {
	T           string       `json:"t"`
	State       NodeState    `json:"state"`
	Reason      StatusReason `json:"reason,omitempty"`
	Fingerprint string       `json:"fingerprint,omitempty"` // as the hub saw the key, for comparing with "identity"
	// Features: what this hub accepts beyond the base protocol (FeatureInventory ...). Older hubs send none.
	Features []string `json:"features,omitempty"`
}

type Heartbeat struct {
	T string `json:"t"`
}

// Report is the result of a check. The hub takes each field only within its bound, before it keeps anything of it
// (internal/hub/bounds.go, ADR-0195); a new field here or in the types it holds gets its bound there.
type Report struct {
	T         string          `json:"t"`
	CheckedAt time.Time       `json:"checked_at"`
	Sources   []source.Report `json:"sources"`
	Reboot    *source.Reboot  `json:"reboot,omitempty"`
}

type JobMsg struct {
	T   string             `json:"t"`
	Job protocol.SignedJob `json:"job"`
}

// JobStatus reports a phase while the job runs, and a code once it is done (then Phase is empty). The hub takes each
// field only within its bound (internal/hub/bounds.go, ADR-0195); a new field gets its bound there.
type JobStatus struct {
	T      string                 `json:"t"`
	JobID  string                 `json:"job_id"`
	Phase  protocol.Phase         `json:"phase,omitempty"`
	Code   protocol.Code          `json:"code,omitempty"`
	Reason protocol.InvalidReason `json:"reason,omitempty"` // with rejected_invalid_job
	Detail string                 `json:"detail,omitempty"` // for humans only
	// While the job runs: percent of the whole run, and the package being worked on when known.
	Progress *int   `json:"progress,omitempty"`
	Item     string `json:"item,omitempty"`
	// With the result of a run that changed packages: what it did.
	Summary *RunSummary `json:"summary,omitempty"`
	// InstallStarted: with the result of a run that wrote the agent's journal, when it started; install.min_interval_h
	// counts from it (ADR-0110).
	InstallStarted *time.Time `json:"install_started,omitempty"`
	// NextInstall: beside InstallStarted from an agent with install.burst above 1, from when it takes an install again
	// (ADR-0230). A hub before it ignores the field and counts the plain interval.
	NextInstall *time.Time `json:"next_install,omitempty"`
	// Investigation: with the final status of an investigate job that ran its tool, what it found (ADR-0252).
	Investigation *investigate.Result `json:"investigation,omitempty"`
}

// MaxSummaryPackages caps RunSummary.Packages; PackageCount is always the whole count, the run log on the host has all.
const MaxSummaryPackages = 100

// RunSummary is what an install run did, sent with its result.
type RunSummary struct {
	PackageCount int      `json:"package_count"`
	Packages     []string `json:"packages,omitempty"`
	Seconds      int      `json:"seconds"`
	// LogFile: the package manager's whole output of the run, on the host.
	LogFile string `json:"log_file,omitempty"`
	// OutdatedServices still run with replaced libraries (needrestart); they pick up the new ones only on a restart.
	OutdatedServices []string `json:"outdated_services,omitempty"`
	// Replaced: packages the run removed because a package of the run replaces them, "old -> new".
	Replaced []string `json:"replaced,omitempty"`
	// Restarted: containers that ran before the run, did not come back by themselves and were started by the agent.
	Restarted []string `json:"restarted,omitempty"`
}

// Final reports whether the status ends the job.
func (s JobStatus) Final() bool { return s.Code != "" }
