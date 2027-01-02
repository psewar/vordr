// Package protocol holds what agent, hub and Home Assistant agree on: verbs, scopes, phases, result codes and the
// signed job format. Every name here is part of the interface (design/architecture.md, sections 6 and 7) and stays
// English; display texts belong to Home Assistant, in the reader's language.
package protocol

// Verb is one of the closed set of job verbs. There is no other way to make an agent act.
type Verb string

const (
	VerbCheck       Verb = "check"
	VerbInstall     Verb = "install"
	VerbReboot      Verb = "reboot"
	VerbAgentUpdate Verb = "agent_update"
	VerbCancel      Verb = "cancel"
	// VerbBackup: the hypervisor's agent backs up one of its guests to the backup server, right before that guest
	// installs (ADR-0096). It only ever adds a backup; it never prunes, restores or deletes.
	VerbBackup Verb = "backup"
	// VerbRemove: uninstalls one .NET package of a Windows host that its agent finds unused (ADR-0228), or one older copy
	// of a program beside its newest version (ADR-0236), or takes away a version a runner's update left (ADR-0238). The
	// scope names it in the version the host reported (ScopeDotnet, ScopeOlder, ScopeRunner); the agent checks it again
	// right before.
	VerbRemove Verb = "remove"
	// VerbInvestigate: runs one of the tools agent.yaml names under investigate (ADR-0252): a webshell scan, a hunt
	// through the event logs or a collection of traces. It reads and writes only into its own output folder; it changes
	// nothing else on the host.
	VerbInvestigate Verb = "investigate"
	// VerbControl: starts, stops, restarts, disables or enables one service, application pool or website agent.yaml
	// names under live (ADR-0257). The scope names it by a key the agent looks up among its own units.
	VerbControl Verb = "control"
)

// Valid reports whether v belongs to the closed verb set.
func (v Verb) Valid() bool {
	switch v {
	case VerbCheck, VerbInstall, VerbReboot, VerbAgentUpdate, VerbCancel, VerbBackup, VerbRemove, VerbInvestigate,
		VerbControl:
		return true
	}
	return false
}

// Phase is the step a running job is in.
type Phase string

const (
	PhaseQueued      Phase = "queued"
	PhasePrechecking Phase = "prechecking"
	PhaseDownloading Phase = "downloading"
	PhaseInstalling  Phase = "installing"
	PhaseVerifying   Phase = "verifying"
	PhaseRebooting   Phase = "rebooting"
	// PhaseBackingUp: an install waits for the fresh backup of its guest (ADR-0096). The hub sets it; the guest's own
	// agent has not received the job yet.
	PhaseBackingUp Phase = "backing_up"
)

// Code is the final result of a job. Every outcome a caller has to tell apart has its own code; error texts only
// travel along as an excerpt for humans and never decide anything.
type Code string

const (
	CodeOK                      Code = "ok"
	CodeOKRebootRequired        Code = "ok_reboot_required"
	CodeRejectedInvalidJob      Code = "rejected_invalid_job"
	CodeRejectedScopeNotAllowed Code = "rejected_scope_not_allowed"
	CodeRejectedOutsideWindow   Code = "rejected_outside_window"
	CodeRejectedRateLimited     Code = "rejected_rate_limited"
	CodeRejectedBusy            Code = "rejected_busy"
	CodeRejectedNotAllowed      Code = "rejected_not_allowed" // the local policy forbids this verb
	CodeRejectedUnsupported     Code = "rejected_unsupported" // this agent version or platform cannot do it
	// CodeRejectedNotIdle: the host's own idle check (reboot.idle_check, ADR-0155) says it is busy, or could not say that
	// it is idle; nothing was rebooted.
	CodeRejectedNotIdle Code = "rejected_not_idle"
	// CodeRejectedLastRebootFailed: the last reboot through Vördr did not take (failed_verification), and the host has
	// not booted another way since (ADR-0153). Someone has to look at it.
	CodeRejectedLastRebootFailed Code = "rejected_last_reboot_failed"
	// CodeRejectedInUse: the agent's check right before a removal found that something needs the package, or has a file of
	// it open (ADR-0228, ADR-0236, ADR-0238); nothing was removed.
	CodeRejectedInUse Code = "rejected_in_use"
	// CodeRejectedChanged: the package to remove is no longer as the host reported it - gone, in another version, or it
	// cannot be checked completely any more (ADR-0228, ADR-0236, ADR-0238); nothing was removed.
	CodeRejectedChanged         Code = "rejected_changed"
	CodePrecheckDiskSpace       Code = "precheck_disk_space"
	CodePrecheckPackageDBBroken Code = "precheck_package_db_broken"
	CodePrecheckRepoUnreachable Code = "precheck_repo_unreachable"
	// CodePrecheckHashMismatch: a downloaded installer or package does not match the hash its source states, so nothing
	// of it was installed (ADR-0151; first winget's 0x8A150011). Usually the publisher replaced the file before the
	// source caught up (nightly builds); it may also be tampering.
	CodePrecheckHashMismatch Code = "precheck_hash_mismatch"
	CodePrecheckWouldRemove  Code = "precheck_would_remove_packages"
	// pip/npm updates (design 11.4): a version of the plan is flagged by OSV; one is younger than min_age_days; the
	// hub could not vouch for the plan (no or stale OSV data, no answer); an npm plan has an entry from somewhere other
	// than the registry - another host, git, a file (ADR-0128).
	CodePrecheckVersionFlagged Code = "precheck_version_flagged"
	CodePrecheckVersionTooNew  Code = "precheck_version_too_new"
	// CodePrecheckDecisionNeeded: the plan brings known vulnerabilities the location does not have, none worse than
	// those it has (ADR-0292). Nothing was installed; a person decides.
	CodePrecheckDecisionNeeded     Code = "precheck_decision_needed"
	CodePrecheckVettingUnavailable Code = "precheck_vetting_unavailable"
	CodePrecheckNotFromRegistry    Code = "precheck_not_from_registry"
	// CodePrecheckWritableByOthers: an account other than the one the pip/npm update runs as can change the location,
	// a program the update starts or a folder above them, or the agent could not tell (ADR-0282); nothing of the
	// location was started.
	CodePrecheckWritableByOthers Code = "precheck_writable_by_others"
	CodeFailedPackageManager     Code = "failed_package_manager"
	CodeFailedVerification       Code = "failed_verification"
	CodeFailedHealth             Code = "failed_health" // the run went through, but a check from agent.yaml health: fails
	CodeFailedWindowsUpdate      Code = "failed_windows_update"
	// A proxy instance's appliance (design/proxy-agent.md, ADR-0089): the device refused the service account; the
	// device's certificate does not match the pinned fingerprint or name (someone may be in between); taking or
	// checking the configuration backup failed (ADR-0090). Over SSH (ADR-0094): the device does not offer the pinned
	// host key.
	CodeFailedTargetAuth    Code = "failed_target_auth"
	CodeFailedTargetTLS     Code = "failed_target_tls"
	CodeFailedTargetHostKey Code = "failed_target_hostkey"
	CodeFailedConfigBackup  Code = "failed_config_backup"
	// What a proxy instance that reads its device from the device's own files finds (ADR-0271): a file of the device
	// is missing or has a form the driver does not know; the device's own update check has not run for too long; a
	// data array misses a member; the device judges a disk not normal.
	CodeDeviceFormatUnknown Code = "device_format_unknown"
	CodeDeviceCheckStale    Code = "device_check_stale"
	CodeRaidDegraded        Code = "raid_degraded"
	CodeDiskWarning         Code = "disk_warning"
	// CodeFailedBackup: the backup right before an install did not come about (ADR-0096); the install never started.
	// The hypervisor's agent ends a failed backup job with it as well.
	CodeFailedBackup Code = "failed_backup"
	// CodeFailedTool: the program of an investigate job ended with an error or wrote nothing the agent could read
	// (ADR-0252); its output stays in the run's folder on the host.
	CodeFailedTool  Code = "failed_tool"
	CodeTimeout     Code = "timeout"
	CodeAborted     Code = "aborted"
	CodeInterrupted Code = "interrupted"
)

// codes lists every result code in the order of the design table, with whether it sets the host's problem sensor.
// Expected refusals (outside window, rate limit, busy, scope) are no problem by themselves; if they keep updates
// from landing, the hub's stale check catches it.
var codes = []struct {
	code    Code
	problem bool
}{
	{CodeOK, false},
	{CodeOKRebootRequired, false},
	{CodeRejectedInvalidJob, true},
	{CodeRejectedScopeNotAllowed, false},
	{CodeRejectedOutsideWindow, false},
	{CodeRejectedRateLimited, false},
	{CodeRejectedBusy, false},
	{CodeRejectedNotAllowed, false},
	// The hub knows the agent's verbs from its hello and should never send another one; if it does, that is worth seeing.
	{CodeRejectedUnsupported, true},
	// The host is busy by its own account: wait, as with rejected_busy.
	{CodeRejectedNotIdle, false},
	// A reboot that did not take is no routine matter; it stays a problem until someone looks.
	{CodeRejectedLastRebootFailed, true},
	// The check did its work: the package stays, and the host's next inventory says why.
	{CodeRejectedInUse, false},
	{CodeRejectedChanged, false},
	{CodePrecheckDiskSpace, true},
	{CodePrecheckPackageDBBroken, true},
	{CodePrecheckRepoUnreachable, true},
	// A file that is not the one its source vouches for: someone has to look, as with a flagged version.
	{CodePrecheckHashMismatch, true},
	{CodePrecheckWouldRemove, true},
	// An update that would bring malware or a known hole: someone has to look. A release too new waits by design.
	{CodePrecheckVersionFlagged, true},
	{CodePrecheckVersionTooNew, false},
	// An update that closes some holes and brings others: someone has to decide.
	{CodePrecheckDecisionNeeded, true},
	{CodePrecheckVettingUnavailable, true},
	// Code from outside the registry: someone has to look at where the dependency points.
	{CodePrecheckNotFromRegistry, true},
	// Someone else decides what an update would run with the agent's rights: someone has to look at who may write.
	{CodePrecheckWritableByOthers, true},
	{CodeFailedPackageManager, true},
	{CodeFailedVerification, true},
	{CodeFailedHealth, true},
	{CodeFailedWindowsUpdate, true},
	{CodeFailedTargetAuth, true},
	{CodeFailedTargetTLS, true},
	{CodeFailedTargetHostKey, true},
	{CodeFailedConfigBackup, true},
	// The device itself: someone has to look, at the device or at a new release that reads its new form.
	{CodeDeviceFormatUnknown, true},
	{CodeDeviceCheckStale, true},
	{CodeRaidDegraded, true},
	{CodeDiskWarning, true},
	{CodeFailedBackup, true},
	{CodeFailedTool, true},
	{CodeTimeout, true},
	{CodeAborted, false},
	{CodeInterrupted, true},
}

// AllCodes returns every result code in table order (the options of the Home Assistant enum sensor).
func AllCodes() []Code {
	out := make([]Code, len(codes))
	for i, c := range codes {
		out[i] = c.code
	}
	return out
}

// Valid reports whether c is a known result code.
func (c Code) Valid() bool {
	for _, k := range codes {
		if k.code == c {
			return true
		}
	}
	return false
}

// Problem reports whether c sets binary_sensor.<node>_problem. Unknown codes count as a problem.
func (c Code) Problem() bool {
	for _, k := range codes {
		if k.code == c {
			return k.problem
		}
	}
	return true
}

// SourceState is the state of one update source or app (design 7.2).
type SourceState string

const (
	SourceUpToDate         SourceState = "up_to_date"
	SourceUpdatesAvailable SourceState = "updates_available"
	SourceCheckFailed      SourceState = "check_failed"
	SourceUnknown          SourceState = "unknown"
)

// RebootReason says why a host needs a reboot (design 7.4).
type RebootReason string

const (
	RebootNone          RebootReason = ""
	RebootKernel        RebootReason = "kernel"
	RebootLibraries     RebootReason = "libraries"
	RebootWindowsUpdate RebootReason = "windows_update"
	RebootOther         RebootReason = "other"
)

// KeptBackReason says why a source holds back the updates it counts as kept back (ADR-0207), so that Home Assistant
// names the one step that brings them. A source holds them back for one reason.
type KeptBackReason string

const (
	KeptBackNone KeptBackReason = ""
	// KeptBackInstallMode: the host's install.mode upgrade leaves them, since they need packages added or removed
	// (ADR-0127); full-upgrade takes them.
	KeptBackInstallMode KeptBackReason = "install_mode"
	// KeptBackOtherBranch: the device offers them only in another branch of its updates, which the operator switches
	// in the device's own settings (ADR-0204).
	KeptBackOtherBranch KeptBackReason = "other_branch"
	// KeptBackHeld: agent.yaml holds them (install.hold, ADR-0229): no install takes them, whoever asks.
	KeptBackHeld KeptBackReason = "held"
)
