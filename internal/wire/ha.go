package wire

import (
	"time"

	"github.com/psewar/vordr/internal/live"
	"github.com/psewar/vordr/internal/secinv"
)

// The Home Assistant side of the hub (design/ha-integration.md, section 5): JSON messages over a WebSocket at HAPath,
// opened by the integration.
//
//	hub -> ha  challenge       {nonce}
//	ha  -> hub hello           {role: "ha", name, public_key, signature, integration_version, protocol}
//	hub -> ha  status          {state, reason}             again whenever the client's state changes
//	hub -> ha  snapshot        {hub, hosts}                after approval and on every connect
//	hub -> ha  host            {host}                      a host's view changed
//	hub -> ha  host_removed    {node}                      a host was forgotten or rejected
//	hub -> ha  hub             {hub}                       the hub's own state changed
//	ha  -> hub command         {request_id, node, command}
//	hub -> ha  command_result  {request_id, code, job_id}  ok = job signed and sent; the run's result follows in host
//	ha  -> hub agent_download  {request_id, os, arch}      only to a hub whose status named FeatureAgentDownload
//	hub -> ha  agent_download_result {request_id, code, version, manifest, manifest_sig, hub_key, expires_at,
//	                                  downloads}
//	ha  -> hub approve_host    {request_id, node, fingerprint}  only to a hub whose status named FeatureApproveHost
//	hub -> ha  approve_host_result {request_id, code}      ok = the waiting host is approved
//	ha  -> hub hold_release    {request_id, node, to}      only to a hub whose status named FeatureHoldRelease
//	hub -> ha  hold_release_result {request_id, code}      ok = the release in another branch is held
//	ha  -> hub known_call      {request_id, node, rule, call, known, reason, count}  only to a hub whose status named
//	                                                      FeatureKnownCall; without a call FeatureKnownRest
//	hub -> ha  known_call_result {request_id, code}        ok = the call is marked as known, or no longer
//	ha  -> hub findings        {request_id, node, findings}  only to a hub whose status named FeatureFindings
//	hub -> ha  findings_result {request_id, code}          ok = the hub keeps the list and checks it
//	ha  -> hub watch           {request_id, node, detail}  only to a hub whose status named FeatureLive; holds for
//	                                                      live.WatchTime, a client that looks on sends it again before
//	hub -> ha  watch_result    {request_id, code}          ok = the host was asked; what it shows comes as live
//	hub -> ha  live            {node, live}                what a watched host shows now
//	ha  -> hub control         {request_id, node, action, kind, key}  only to a hub whose status named FeatureLive
//	hub -> ha  control_result  {request_id, code, detail}  once the host is done, which takes up to minutes
//	both       heartbeat       every HeartbeatInterval; the hub answers the client's
const (
	HAPath     = "/v1/ha"
	HAProtocol = 2 // 2: views carry codes and limits instead of German texts (H5)
	RoleHA     = "ha"

	TSnapshot            = "snapshot"
	THost                = "host"
	THostRemoved         = "host_removed"
	THub                 = "hub"
	TCommand             = "command"
	TCommandResult       = "command_result"
	TAgentDownload       = "agent_download"
	TAgentDownloadResult = "agent_download_result"
	TApproveHost         = "approve_host"
	TApproveHostResult   = "approve_host_result"
	THoldRelease         = "hold_release"
	THoldReleaseResult   = "hold_release_result"
	TKnownCall           = "known_call"
	TKnownCallResult     = "known_call_result"
	TFindings            = "findings"
	TFindingsResult      = "findings_result"
	TWatchResult         = "watch_result"
	TControl             = "control"
	TControlResult       = "control_result"
)

// FeatureAgentDownload, in the status the hub sends a Home Assistant client: the hub answers agent_download
// (ADR-0167). As with the agents (ADR-0067), a client sends the message only to a hub that named it; an older hub
// drops the connection on a message it does not know.
const FeatureAgentDownload = "agent_download"

// FeatureApproveHost, in the status the hub sends a Home Assistant client: this client may approve a waiting host
// (ADR-0192). Named only while hub.yaml sets ha_approves_hosts and the client is approved with role admin; a role
// change sends the status again. A client sends approve_host only while its last status named it.
const FeatureApproveHost = "approve_host"

// FeatureHoldRelease, in the status the hub sends a Home Assistant client: this client may hold a release a host offers
// only in another branch (ADR-0208). Named while the client is approved with role operate or admin; a client sends
// hold_release only while its last status named it.
const FeatureHoldRelease = "hold_release"

// FeatureKnownCall, in the status the hub sends a client: this client may mark a call that matched a Sigma rule as known
// (ADR-0259). Named while the hub evaluates rules and the client is approved with role operate or admin; a client sends
// known_call only while its last status named it.
const FeatureKnownCall = "known_call"

// FeatureKnownRest, in the status the hub sends a client: known_call without a call marks the rest of a rule's matches,
// which nobody can tell apart, as known until another one comes (ADR-0270). Named with FeatureKnownCall.
const FeatureKnownRest = "known_rest"

// FeatureFindings, in the status the hub sends a client: the hub takes the findings list of a host (ADR-0216). Named
// to every client while the hub keeps security inventories; the role is decided per list, as for agent_download: a
// client without role operate or admin gets role_forbids. A client sends findings only while its last status named it.
const FeatureFindings = "findings"

// ReasonProtocolMismatch: the client speaks another protocol version than the hub.
const ReasonProtocolMismatch StatusReason = "protocol_mismatch"

// HAHello is a Home Assistant client's first message. The hub refuses it when its identity is out of bounds and takes
// every other field only within its bound (internal/hub/hello.go, ADR-0195); a new field gets its bound there.
type HAHello struct {
	T    string `json:"t"`
	Role string `json:"role"`
	Name string `json:"name"`
	// PublicKey and Signature: the client's hybrid key and its hybrid signature over HAHelloSigned(nonce, name,
	// public_key) to a hub whose challenge named FeatureHybrid; the Ed25519 key alone and its signature to an older
	// one, or from an integration before ADR-0223.
	PublicKey          []byte `json:"public_key"`
	Signature          []byte `json:"signature"`
	IntegrationVersion string `json:"integration_version"`
	Protocol           int    `json:"protocol"`
}

const haHelloContext = "vordr/ha-hello/v1\x00"

// HAHelloSigned is what a Home Assistant client signs; its own context keeps it apart from agent hellos. pub is the
// key the hello carries, Ed25519 alone or hybrid.
func HAHelloSigned(nonce []byte, name string, pub []byte) []byte {
	b := append([]byte(haHelloContext), nonce...)
	b = append(b, 0)
	b = append(b, name...)
	b = append(b, 0)
	return append(b, pub...)
}

type Snapshot struct {
	T     string     `json:"t"`
	Hub   HubView    `json:"hub"`
	Hosts []HostView `json:"hosts"`
}

type HostMsg struct {
	T    string   `json:"t"`
	Host HostView `json:"host"`
}

type HostRemoved struct {
	T    string `json:"t"`
	Node string `json:"node"`
}

type HubMsg struct {
	T   string  `json:"t"`
	Hub HubView `json:"hub"`
}

type Command struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Node      string `json:"node"`
	Command   string `json:"command"` // check | install | install_security | install_app:<id> | reboot | agent_update
	// Reason: a person asks for this install or reboot outside the host's window, and why (ADR-0087). Empty: the
	// window holds.
	Reason string `json:"reason,omitempty"`
}

type CommandResult struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
	JobID     string `json:"job_id,omitempty"`
}

// AgentDownload asks for the current agent release, to install the agent on a new host (ADR-0167). Only a client
// with role admin gets it.
type AgentDownload struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	// OS and Arch: the platform of the new host, as the manifest names it (linux/amd64, linux/arm64, linux/arm,
	// windows/amd64). Both empty: every binary of the release.
	OS   string `json:"os,omitempty"`
	Arch string `json:"arch,omitempty"`
}

// AgentDownloadResult answers AgentDownload. Everything but code comes only with code ok.
//
// The hub passes the manifest on exactly as the operator signed it. Home Assistant checks the signature with the
// operator key it has from the person who set it up, never from the hub, and takes version, hashes and sizes only from
// the manifest it checked: the hub can withhold a release, not slip in a binary (ADR-0032).
type AgentDownloadResult struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
	// Version: the manifest's version, for display before the check.
	Version string `json:"version,omitempty"`
	// Manifest and ManifestSig: the exact bytes of manifest.json and manifest.sig (base64 in JSON). The signature is
	// the operator's Ed25519 signature over "vordr/agent-manifest/v1\x00" followed by the manifest; empty when the
	// release has none.
	Manifest    []byte `json:"manifest,omitempty"`
	ManifestSig []byte `json:"manifest_sig,omitempty"`
	// ManifestHybridSig and ManifestHybridKey: the exact bytes of manifest.hybrid.sig and manifest.hybrid.key, the
	// operator's hybrid signature over the same bytes and the hybrid key that made it (ADR-0223), when the release has
	// them. Home Assistant checks the hybrid signature with a hybrid operator key from its own options, never with
	// this key; the key only says which one signed.
	ManifestHybridSig []byte `json:"manifest_hybrid_sig,omitempty"`
	ManifestHybridKey []byte `json:"manifest_hybrid_key,omitempty"`
	// HubKey: the hub's Ed25519 public key that signs every job, as hub.public_key in agent.yaml (base64). The Ed25519
	// key alone, as every agent release takes it; an agent from ADR-0223 on learns the hub's hybrid key at its first
	// login (ADR-0225).
	HubKey []byte `json:"hub_key,omitempty"`
	// ExpiresAt: after this, the paths in Downloads open nothing.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Downloads: one per binary asked for.
	Downloads []AgentDownloadFile `json:"downloads,omitempty"`
}

// AgentDownloadFile opens one binary of the release, once, until ExpiresAt.
type AgentDownloadFile struct {
	// File: the binary's name in the manifest, where its platform, hash and size are.
	File string `json:"file"`
	// Path: an HTTPS GET of this path at the hub's address, with its own token, returns the binary.
	Path string `json:"path"`
}

// ApproveHost asks the hub to approve a host that waits for approval (ADR-0192). The hub approves it only when the node
// waits and Fingerprint is the one it holds for the node's key: what `vordr-agent identity` printed on the host, or
// what "Add host" read over the SSH connection whose host key the person confirmed.
type ApproveHost struct {
	T           string `json:"t"`
	RequestID   string `json:"request_id"`
	Node        string `json:"node"`
	Fingerprint string `json:"fingerprint"` // hex SHA-256 of the host's public key, 64 lower-case digits
}

// ApproveHostResult answers ApproveHost with a code: ok, or why the hub did not approve.
type ApproveHostResult struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
}

// HoldRelease asks the hub to hold the release a host offers only in another branch of its updates (ADR-0208): the
// operator stays on the device's branch, and the release no longer counts as pending too long. To is the release as
// the host's view names it (HostView.OtherBranch); the hub holds it only while the host offers exactly that one.
type HoldRelease struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Node      string `json:"node"`
	To        string `json:"to"`
}

// HoldReleaseResult answers HoldRelease with a code: ok, or why the hub did not hold the release.
type HoldReleaseResult struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
}

// KnownCall marks one exact process start or PowerShell script that matched a rule on a host as known, or takes the mark
// back (ADR-0259, ADR-0260). Rule and Call are as the host's view names them (DetectionMatchView.Rule,
// DetectionCallView.ID), where the person saw it: the mark holds on every host, for every rule the call has matched so far
// (ADR-0267). Reason is required with Known and empty without.
//
// An empty Call means the rule's call without ID on this host: known until another match is counted in it (ADR-0270). To
// mark it, Count is its DetectionCallView.Count as the person saw it; the hub answers call_changed when it has another.
type KnownCall struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Node      string `json:"node"`
	Rule      string `json:"rule"`
	Call      string `json:"call"`
	Known     bool   `json:"known"`
	Reason    string `json:"reason,omitempty"`
	Count     int    `json:"count,omitempty"`
}

// KnownCallResult answers KnownCall with a code: ok, or why the hub did not change the mark.
type KnownCallResult struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
}

// Findings hands the hub the findings list of one host: what a vulnerability scanner outside Vördr reported for it, in
// the form of secinv.Finding (design/security-findings.md 4.1 and 6). The hub keeps it, replacing the host's last
// one, and checks it against the host's security inventory; an empty list drops the host's list. It is data only:
// nothing of it reaches the agent (ADR-0216). Bounds: MaxSecurityFindings findings, each within FindingBounds; otherwise the
// whole list is refused with bad_request.
type Findings struct {
	T         string           `json:"t"`
	RequestID string           `json:"request_id"`
	Node      string           `json:"node"`
	Findings  []secinv.Finding `json:"findings"`
}

// FindingsResult answers Findings with a code: ok, or why the hub did not take the list.
type FindingsResult struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
}

// WatchHost asks for what a host shows live (ADR-0256). Every approved client may: it reads, as the views do.
type WatchHost struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Node      string `json:"node"`
	// Detail: as in Watch; for the host a person opened, not for an overview of many.
	Detail bool `json:"detail,omitempty"`
}

type WatchResult struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
}

// LiveView passes on what a watched host sent. The hub leaves a snapshot out when the client does not keep up; the next
// one replaces it.
type LiveView struct {
	T    string        `json:"t"`
	Node string        `json:"node"`
	Live live.Snapshot `json:"live"`
}

// Control asks the hub to start, stop, restart, disable or enable one unit a live message named (ADR-0257).
type Control struct {
	T         string      `json:"t"`
	RequestID string      `json:"request_id"`
	Node      string      `json:"node"`
	Action    live.Action `json:"action"`
	Kind      live.Kind   `json:"kind"`
	Key       string      `json:"key"`
}

// ControlResult answers Control: ok, why the hub sent no job, or the result code of the job. Detail names the unit and
// what went wrong, for humans only.
type ControlResult struct {
	T         string `json:"t"`
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
	Detail    string `json:"detail,omitempty"`
}

// MaxSecurityFindings bounds the findings of one Findings message and of a host view.
const MaxSecurityFindings = 500

// FindingBounds bound each finding of a Findings message; texts and paths count characters.
var FindingBounds = secinv.FindingBounds{Paths: 32, CVEs: 200, TaskIDs: 32, Text: 1024, Path: 1024, Chars: true}
