package wire

import (
	"time"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/inventory"
	"github.com/psewar/vordr/internal/investigate"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/software"
)

// MaxHostView bounds one host's view in bytes of JSON, far above what a host's view holds (ADR-0278): one host takes at
// most a sixteenth of a snapshot, which holds every host's view in one message of at most MaxMessage. Above it the hub
// sends who the host is and the problem view_too_large instead.
const MaxHostView = MaxMessage / 16

// HostView is the transport-neutral state of one approved host, as the hub sends it to Home Assistant
// (design/ha-integration.md, section 5). Whatever the hub does not know is nil - never a guess.
type HostView struct {
	Node   string     `json:"node"`
	Device DeviceView `json:"device"`
	Online bool       `json:"online"`
	// Power: "sleeping" or "shutdown" while the host is away after saying so; "" otherwise.
	Power   string       `json:"power,omitempty"`
	Problem *ProblemView `json:"problem"` // nil: no problem
	Pending *int         `json:"pending"` // nil: unknown (no report, or the check failed)
	// Security is nil exactly when Pending is.
	Security *int `json:"security"`
	// KeptBack: of Pending, the updates no install of scope all brings: those the host's install.mode upgrade leaves
	// (ADR-0127), a release the device offers only in another branch (ADR-0204), or the packages its agent.yaml holds
	// (ADR-0229); nil when there are none.
	KeptBack *int `json:"kept_back,omitempty"`
	// KeptBackWhy: why the host holds them back (ADR-0207), so that Home Assistant names the one step that brings
	// them; empty when KeptBack is nil, when a source names no reason (an agent before ADR-0207) and when two sources
	// name different ones.
	KeptBackWhy protocol.KeptBackReason `json:"kept_back_why,omitempty"`
	// HeldPackages: of Pending, the packages the host's agent.yaml holds, with the operator's reasons (ADR-0229). They
	// stay pending and kept back, but do not count as pending too long.
	HeldPackages []HeldPackageView `json:"held_packages,omitempty"`
	// OlderBeside: installed copies of programs whose newest version is installed beside them (ADR-0235), at most
	// MaxOlderBeside. They are not part of Pending: no install changes them, only uninstalling them does.
	OlderBeside []OlderVersionView `json:"older_beside,omitempty"`
	// OtherBranch: the release the host offers only in another branch of its updates (ADR-0204), as a hold names it
	// (ADR-0208); empty without one, and where the host offers more than one.
	OtherBranch string `json:"other_branch,omitempty"`
	// HeldRelease: the release in another branch the operator holds (ADR-0208); it stays pending and kept back, but no
	// longer counts as pending too long. Empty without a hold.
	HeldRelease string `json:"held_release,omitempty"`
	// Installable: the pending updates the install button would take under the host's policy (ADR-0106); nil exactly
	// when Pending is. Home Assistant shows the system entity as an update only when it is above zero.
	Installable *int `json:"installable"`
	// InstallableID names the set behind Installable (ADR-0274): another one as soon as a package joins, leaves or
	// moves to another version. Empty when the button takes nothing, or the report names no packages.
	InstallableID string `json:"installable_id,omitempty"`
	// NextInstall: while the agent's minimum interval since its last run that changed packages still runs, when it
	// takes an install of the system packages or an app again (ADR-0110); nil when now, or when the hub cannot tell.
	NextInstall *time.Time `json:"next_install,omitempty"`
	// RebootWindow: the host's reboot window as its agent reports it (ADR-0187); nil when the hub offers no reboot for
	// the host, from an agent that does not report it, and when the hub did not take the window (the event
	// reboot_window_refused says why). check-config requires reboot.window with reboot.allowed: a host that offers the
	// reboot without one has an invalid configuration.
	RebootWindow *RebootWindowView `json:"reboot_window,omitempty"`
	// NextReboot: while that window is closed, when it opens next (ADR-0187). Until then the agent refuses a reboot
	// without a reason, and with RebootWindow.WindowOnly also one with a reason. nil when it is open now, without a
	// RebootWindow, and when the host names no time zone.
	NextReboot *time.Time `json:"next_reboot,omitempty"`
	// System is nil when the host has no package source - or no report yet, see LastReport.
	System *SystemView `json:"system"`
	Reboot RebootView  `json:"reboot"`
	// LastReport nil: the host never reported, so whether it has package entities is not decided yet; neither create
	// nor remove them.
	LastReport *time.Time `json:"last_report"`
	LastRun    *RunView   `json:"last_run"`
	// FailedInstall: the host's kept failed install of the system packages (ADR-0124), with its detail, as long as it
	// is a reason of the problem; LastRun may show a later job. nil without one.
	FailedInstall *RunView     `json:"failed_install,omitempty"`
	Capabilities  Capabilities `json:"capabilities"`
	// Backup: nil when the hub has no backup check (no backup section in hub.yaml).
	Backup *BackupView `json:"backup,omitempty"`
	// AgentRelease: the agent version the hub hands out (signed by the operator); "" when it has none.
	AgentRelease string `json:"agent_release,omitempty"`
	// AgentReleaseNoBinary: the release has no binary for this host's platform, so the hub does not offer it here.
	AgentReleaseNoBinary bool `json:"agent_release_no_binary,omitempty"`
	// Queued: commands waiting for the host's running run, as verb or verb:scope (e.g. "install:all").
	Queued []string `json:"queued,omitempty"`
	// Packages: packages of pip, pipx and npm and what the OSV data says about them; nil when the host never sent an
	// inventory (an agent before 0.9.0, or packages.inventory: false).
	Packages *PackagesView `json:"packages,omitempty"`
	// Containers: the images of the running containers and what their registries say (ADR-0113); nil when the host
	// does not report them (packages.containers off, or an agent before it).
	Containers *ContainersView `json:"containers,omitempty"`
	// SecurityFindings: the findings list a client handed the hub for this host, checked against the host's security
	// inventory (ADR-0216); nil while the hub lacks either. Security above is the count of pending security updates,
	// something else.
	SecurityFindings *SecurityFindingsView `json:"security_findings,omitempty"`
	// Readings: free space and the size of watched folders as the agent last measured them (ADR-0237); nil from an
	// agent that sends none. Their states are no Problem: a full disk on one host holds nothing back on another.
	Readings *readings.Readings `json:"readings,omitempty"`
	// Software: which containers and named services run, as the agent last saw them (ADR-0288); nil from a host whose
	// agent.yaml asks for none. What is down is a Problem only where agent.yaml says so (software.Report.Problem).
	Software *software.Report `json:"software,omitempty"`
	// Detection: what the hub's Sigma rules found in the host's events (ADR-0251); nil while the host sent none.
	Detection *DetectionView `json:"detection,omitempty"`
	// Investigations: the last result of each kind of investigate job (ADR-0252), in the order of investigate.Kinds;
	// absent before the first.
	Investigations []InvestigationView `json:"investigations,omitempty"`
}

// DetectionView is a host's live detection (ADR-0251). Matches holds one entry per rule, the newest last match
// first, at most MaxDetectionMatches; a rule whose last match is older than detection.keep_days of hub.yaml is gone.
type DetectionView struct {
	// LastEvents: when the host last sent events.
	LastEvents time.Time `json:"last_events"`
	// Channels: the catalog channels the agent can and cannot read, as it last said.
	Channels []detection.Channel `json:"channels,omitempty"`
	// DroppedAt and Dropped: the last time the host's budget dropped events, and how many in the last 24 hours. While
	// it drops, a match can be missing: a flood of events is itself worth a look.
	DroppedAt *time.Time           `json:"dropped_at,omitempty"`
	Dropped   int                  `json:"dropped,omitempty"`
	Matches   []DetectionMatchView `json:"matches,omitempty"`
}

// DetectionMatchView is one rule that matched a host's events: how often, first and last, and the fields of the last
// matching event that the rule looks at - nothing else of the event is kept. Author and Rule name the rule as the
// Detection Rule License of the Sigma rules asks.
type DetectionMatchView struct {
	Rule    string            `json:"rule"` // the rule's id, or its path below the rule folder when it has none
	Title   string            `json:"title"`
	Level   string            `json:"level"`
	Tags    []string          `json:"tags,omitempty"` // attack.* only
	Author  string            `json:"author,omitempty"`
	Path    string            `json:"path"`
	Channel string            `json:"channel"`
	EventID int               `json:"event_id"`
	Count   int               `json:"count"`
	First   time.Time         `json:"first"`
	Last    time.Time         `json:"last"`
	Fields  map[string]string `json:"fields,omitempty"`
	// Calls splits Count by what ran (ADR-0259), the newest last first: one entry for each process start and each
	// PowerShell script told apart, one without id for the rest. Absent from a hub before it.
	Calls []DetectionCallView `json:"calls,omitempty"`
}

// DetectionCallView is a part of a rule's matches: with an ID, one exact process start - program, command line, parent
// process and user - or one exact PowerShell script - its whole text, file and user (ADR-0260) -, which known_call can
// mark as known; without, everything else, which it can mark until another one comes (ADR-0270). The same call has the same
// ID on every host (ADR-0267). Whatever is not Known asks for a person.
//
// Signer is a detection.Signer... code when the script carries the valid signature of that publisher; the hub then calls it
// Known without a mark (ADR-0268).
type DetectionCallView struct {
	ID     string              `json:"id,omitempty"`
	Signer string              `json:"signer,omitempty"`
	Known  *DetectionKnownView `json:"known,omitempty"`
	Count  int                 `json:"count"`
	First  time.Time           `json:"first"`
	Last   time.Time           `json:"last"`
	Fields map[string]string   `json:"fields,omitempty"`
}

// DetectionKnownView: who marked a call as known, when and why. By is "hub" where the hub itself knows it (Signer).
type DetectionKnownView struct {
	By     string    `json:"by"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// MaxDetectionMatches bounds DetectionView.Matches. MaxDetectionCalls bounds the calls with an ID of one host over all
// its rules, MaxDetectionKnown the known ones among them: a snapshot of all hosts must stay within MaxMessage.
const (
	MaxDetectionMatches = 100
	MaxDetectionCalls   = 100
	MaxDetectionKnown   = 50
)

// InvestigationView is the last investigate job of one kind on a host (ADR-0252): who started it, its code, and with a
// result, what the tool found. Running is true while the job runs; Code is then empty.
type InvestigationView struct {
	Kind    investigate.Kind    `json:"kind"`
	Scope   string              `json:"scope"`
	JobID   string              `json:"job_id"`
	By      string              `json:"by,omitempty"`
	Started time.Time           `json:"started"`
	Running bool                `json:"running,omitempty"`
	Code    protocol.Code       `json:"code,omitempty"`
	Result  *investigate.Result `json:"result,omitempty"`
}

// SecurityFindingsView is the hub's check of a host's findings list against its security inventory
// (design/security-findings.md 6). A status is the hub's statement from the agent's data; it changes nothing on the
// host. The evidence per path stays at the hub, as do the paths of runtimes and who installed them.
type SecurityFindingsView struct {
	ListAt      time.Time              `json:"list_at"`      // when the hub took the list
	InventoryAt time.Time              `json:"inventory_at"` // when the hub took the inventory
	Counts      SecurityFindingsCounts `json:"counts"`
	// Findings: the list's findings in its order, at most MaxSecurityFindings.
	Findings []SecurityFindingView `json:"findings"`
	// Runtimes: the host's shared .NET runtimes with their assessment, at most MaxSecurityRuntimes.
	Runtimes []SecurityRuntimeView `json:"runtimes"`
	// Packages: the .NET packages that brought them, with whether the host can do without them (ADR-0228), at most
	// MaxSecurityPackages. Which of them a command may remove is in Capabilities.RemoveDotnet.
	Packages []SecurityPackageView `json:"packages"`
	// UnreadableProcesses: the programs that did not show the host what they have loaded, at most MaxSecurityProcesses;
	// the doubt processes_unreadable of a package means them.
	UnreadableProcesses []string `json:"unreadableProcesses,omitempty"`
	// Cut: the view was larger than MaxSecurityFindingsBytes - remedy texts are shortened, runtimes name fewer users,
	// and the last findings may be left out, then the last runtimes and packages. Counts are complete.
	Cut bool `json:"cut,omitempty"`
}

// SecurityFindingsCounts: the findings per status.
type SecurityFindingsCounts struct {
	Present  int `json:"present"`
	Fixed    int `json:"fixed"`
	NotFound int `json:"not-found"`
	Unknown  int `json:"unknown"`
}

// SecurityFindingView is secinv.FindingCheck without its evidence.
type SecurityFindingView struct {
	Software string          `json:"software"`
	Vendor   string          `json:"vendor"`
	Version  string          `json:"version"`
	CVECount int             `json:"cveCount"`
	TaskIDs  []string        `json:"taskIds"`
	Status   string          `json:"status"`
	Product  *secinv.Product `json:"product"`
	Remedy   *secinv.Remedy  `json:"remedy"`
	// Packages: the .NET packages (SecurityPackageView.ID) whose releases the finding is about.
	Packages []string `json:"packages,omitempty"`
	// KnownExploited, KEVCVEs, KEVAdded, KEVRansomware and EPSS, EPSSPercentile, EPSSCVE mark the finding from the CVEs
	// of its list entry, as FindingView does for a package (ADR-0242); absent without a kev or epss section, and when
	// the catalog lists none of them or no score exists.
	KnownExploited bool     `json:"knownExploited,omitempty"`
	KEVCVEs        []string `json:"kevCves,omitempty"`
	KEVAdded       string   `json:"kevAdded,omitempty"`
	KEVRansomware  bool     `json:"kevRansomware,omitempty"`
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epssPercentile,omitempty"`
	EPSSCVE        string   `json:"epssCve,omitempty"`
}

// SecurityRuntimeView is secinv.Runtime without its path, installers and unhosted applications, with at most
// MaxSecurityRuntimeUsers entries in UsedBy and LoadedBy each.
type SecurityRuntimeView struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Architecture string   `json:"architecture"`
	Assessment   string   `json:"assessment"`
	Support      string   `json:"support"`
	SupportEnds  string   `json:"supportEnds,omitempty"`
	SupersededBy string   `json:"supersededBy,omitempty"`
	UsedBy       []string `json:"usedBy"`
	LoadedBy     []string `json:"loadedBy"`
}

// SecurityPackageView is secinv.DotnetPackage with at most MaxSecurityRuntimeUsers entries per list, and since when
// the hub knows it unused. Blocked and Doubts are fixed codes (secinv.Block*, secinv.Warn*, secinv.Doubt*).
type SecurityPackageView struct {
	ID                   string   `json:"id"`
	Name                 string   `json:"name"`
	Version              string   `json:"version"`
	Releases             []string `json:"releases"`
	SharedWith           []string `json:"sharedWith,omitempty"`
	UsedBy               []string `json:"usedBy,omitempty"`
	LoadedBy             []string `json:"loadedBy,omitempty"`
	UnhostedApplications []string `json:"unhostedApplications,omitempty"`
	SupersededBy         string   `json:"supersededBy,omitempty"`
	Removable            bool     `json:"removable"`
	Blocked              []string `json:"blocked,omitempty"`
	Doubts               []string `json:"doubts,omitempty"`
	// UnusedSince: no inventory since then found a use or an application that would take it; nil while one does.
	UnusedSince *time.Time `json:"unusedSince,omitempty"`
}

// Caps of SecurityFindingsView. MaxSecurityFindingsBytes bounds its JSON: every host view goes to every client, and a
// snapshot of all hosts must stay within MaxMessage.
const (
	MaxSecurityRuntimes      = 200
	MaxSecurityRuntimeUsers  = 10
	MaxSecurityPackages      = 100
	MaxSecurityProcesses     = 20
	MaxSecurityFindingsBytes = 32 << 10
)

// ContainersView is the host's container location: only reported, Vördr does not update images (ADR-0113).
type ContainersView struct {
	CheckedAt time.Time `json:"checked_at"`
	// Code: why the images could not be read (no_engine, engine_unreachable); empty: read.
	Code   string `json:"code,omitempty"`
	Images int    `json:"images"` // images of running containers
	// Local: images without a repo digest (built on the host), never compared.
	Local int `json:"local,omitempty"`
	// Outdated: images rebuilt under their tag or with a newer tag of the same form; Ready: of those, the ones with a
	// candidate (at least min_age_days old). Both nil while the images were never compared with their registries
	// (packages.outdated off, or the engine did not answer yet).
	Outdated *int `json:"outdated"`
	Ready    *int `json:"ready"`
	// Installable: of those, the images whose rebuild the install button would take - a rebuild old enough, and a
	// service the host lets Home Assistant update (ADR-0119). nil like Ready.
	Installable *int `json:"installable,omitempty"`
	// InstallableID names those rebuilds (ADR-0274): another one as soon as the button would take another set or
	// another build of the same tag. Empty when it takes nothing.
	InstallableID string `json:"installable_id,omitempty"`
	// ComparedAt: when the agent last compared the images; MinAgeDays: its policy's minimum age of a candidate.
	ComparedAt *time.Time `json:"compared_at,omitempty"`
	MinAgeDays int        `json:"min_age_days,omitempty"`
	// OutdatedFailed: images whose registry gave no answer; NotInRegistry: images the registry does not give
	// anonymous callers (private, or gone).
	OutdatedFailed int `json:"outdated_failed,omitempty"`
	NotInRegistry  int `json:"not_in_registry,omitempty"`
	// CompareFailed: the images behind OutdatedFailed, each with why (ADR-0126), at most MaxUpdates, in the inventory's
	// order. Empty from an agent before ADR-0126, which reports only the count.
	CompareFailed []ImageCompareFailedView `json:"compare_failed,omitempty"`
	// Updates: at most MaxUpdates outdated images, those with a candidate first.
	Updates []ImageUpdateView `json:"updates,omitempty"`
	// Known vulnerabilities inside the images (ADR-0120). Fixable: images with an advisory a newer package version
	// fixes - fixed in the distribution, which a newer image can bring; Unfixed: images whose advisories have no fix
	// yet. Both nil while no image was matched (the hub has no data for their distribution, or the agent did not read
	// them yet).
	Fixable *int `json:"fixable,omitempty"`
	Unfixed *int `json:"unfixed,omitempty"`
	// FixableNewer (ADR-0130): of Fixable, the images that have a candidate - a newer image old enough to install. The
	// others wait for their publisher to rebuild. nil while Fixable is, or while the images were never compared with
	// their registries (whether a newer image exists is unknown then).
	FixableNewer *int `json:"fixable_newer,omitempty"`
	// Vulnerable: at most MaxUpdates images with advisories or a reason they could not be matched, fixable ones first.
	Vulnerable []ImageFindingsView `json:"vulnerable,omitempty"`
}

// ImageCompareFailedView is one image whose comparison with its registry got no answer, and why (ADR-0126): no_answer,
// rate_limited, request_budget, manifest_share, tag_list_too_long.
type ImageCompareFailedView struct {
	Image      string   `json:"image"`
	Tag        string   `json:"tag"`
	Containers []string `json:"containers,omitempty"`
	Code       string   `json:"code"`
}

// ImageFindingsView is what the hub's OSV data says about the packages inside one image (ADR-0120). One CVE published
// several times by the distribution counts once; advisories the distribution rates "unimportant" do not count.
type ImageFindingsView struct {
	Image      string   `json:"image"`
	Tag        string   `json:"tag"`
	Containers []string `json:"containers,omitempty"`
	Release    string   `json:"release,omitempty"` // the OSV ecosystem matched: Debian:13, Alpine:v3.23
	Fixable    int      `json:"fixable"`           // advisories a newer package version fixes
	Unfixed    int      `json:"unfixed"`           // advisories without a fix yet
	IDs        []string `json:"ids,omitempty"`     // at most MaxFindingIDs, fixable ones first
	// Kernel: advisories of the kernel's own packages in the image, left out of Fixable and Unfixed: a container runs
	// the host's kernel (ADR-0122). Shown, so nothing is dropped silently.
	Kernel int `json:"kernel,omitempty"`
	// Newer (ADR-0130): the image has a candidate, a rebuild or a newer tag at least min_age_days old. Without it, its
	// fixable advisories are fixed in the distribution, but no newer image is there to install yet.
	Newer bool `json:"newer,omitempty"`
	// Code: why the image was not matched - not_read, no_package_db, unreadable, unknown_release,
	// unsupported_distribution, unsupported_release, no_data. Empty: matched.
	Code string `json:"code,omitempty"`
}

// MaxFindingIDs bounds the advisory ids per image in a view.
const MaxFindingIDs = 20

// ImageUpdateView is one outdated image: rebuilt under its tag, a newer tag of the same form, or both.
type ImageUpdateView struct {
	Image      string   `json:"image"` // repository with its registry
	Tag        string   `json:"tag"`
	Containers []string `json:"containers,omitempty"`
	// Rebuilt: the tag points to another build; RebuiltAt: when it was built; RebuiltReady: it is at least
	// min_age_days old.
	Rebuilt      bool       `json:"rebuilt,omitempty"`
	RebuiltAt    *time.Time `json:"rebuilt_at,omitempty"`
	RebuiltReady bool       `json:"rebuilt_ready,omitempty"`
	// Latest: the newest tag of the same form; Candidate: the newest one at least min_age_days old; LatestAt: when
	// Latest was built, while it is younger; Major: Latest changes the first number.
	Latest    string     `json:"latest,omitempty"`
	Candidate string     `json:"candidate,omitempty"`
	LatestAt  *time.Time `json:"latest_at,omitempty"`
	Major     bool       `json:"major,omitempty"`
	// SameMajor (ADR-0131): beside a candidate that is a new major version (or a Latest that is one, without a
	// candidate), the newest tag of the running major version at least min_age_days old - the smaller step.
	SameMajor string `json:"same_major,omitempty"`
	// Services: the Compose services of the image that may be moved to a rebuild by button ("<project>/<service>",
	// ADR-0119). Only a rebuild is installed; a newer tag needs the Compose file changed and stays the operator's.
	Services []string `json:"services,omitempty"`
}

// PackagesView is the host's last inventory, matched against the hub's OSV data (design 11.2).
type PackagesView struct {
	CheckedAt time.Time      `json:"checked_at"`
	Total     int            `json:"total"` // packages in all locations
	Locations []LocationView `json:"locations"`
	// Malicious: installed packages (name and version in one location) that an OSV entry calls malware.
	// Vulnerable: those with an advisory, malware not counted again. Both nil when the hub has no OSV data for an
	// ecosystem the host has packages of: unknown, not none.
	Vulnerable *int `json:"vulnerable"`
	Malicious  *int `json:"malicious"`
	// Waiting (ADR-0129): of the vulnerable ones, those whose fix nothing on the host can take now (reach held, no_fix,
	// too_new); only the others make the problem. Set together with Vulnerable.
	Waiting *int `json:"waiting,omitempty"`
	// Undecided: advisories that may apply but whose versions do not parse; neither counted nor dropped silently.
	Undecided int `json:"undecided,omitempty"`
	// KnownExploited (ADR-0168): of the findings, malware and vulnerable ones, those marked known_exploited. nil while
	// the hub has no KEV catalog (no kev section, or none fetched yet), and whenever Vulnerable is nil.
	KnownExploited *int `json:"known_exploited,omitempty"`
	// Findings: at most MaxFindings, malware first, then the known exploited ones (ADR-0168), then by rating, then by
	// EPSS score (ADR-0241).
	Findings []FindingView `json:"findings,omitempty"`
	// Outdated: direct packages with a newer release (11.3); nil when the agent does not ask the registries.
	Outdated *int `json:"outdated"`
	// OutdatedAt: when the agent last asked the registries; MinAgeDays: its policy's minimum age of a candidate.
	OutdatedAt *time.Time `json:"outdated_at,omitempty"`
	MinAgeDays int        `json:"min_age_days,omitempty"`
	// MinAgeDaysSecurity: its policy's shorter minimum age for fixes (ADR-0111); 0 from agents before it.
	MinAgeDaysSecurity int `json:"min_age_days_security,omitempty"`
	// Updates: at most MaxUpdates outdated packages, those with a candidate first.
	Updates []UpdateView `json:"updates,omitempty"`
	// Decisions (ADR-0292): updates that bring known vulnerabilities the location does not have, none worse than those
	// it has. A client may offer each to a person; the command accept_findings:<id> installs it.
	Decisions []DecisionView `json:"decisions,omitempty"`
}

// MaxDecisionFindings caps DecisionView.New, the most severe first; NewTotal is complete.
const MaxDecisionFindings = 20

// DecisionView is one update a person has to decide on.
type DecisionView struct {
	// ID stands for exactly these new findings of this update: with another one the hub asks anew.
	ID       string    `json:"id"`
	Location string    `json:"location"`
	Package  string    `json:"package,omitempty"` // the update is for this package alone
	At       time.Time `json:"at"`
	// Installed: what the location has now. Closed: how many of those the update ends, as far as the agent knows.
	Installed WeighedSide  `json:"installed"`
	Closed    int          `json:"closed"`
	New       []NewFinding `json:"new"`
	NewTotal  int          `json:"new_total"`
}

// WeighedSide: the vulnerabilities of a location, malware left out, with the worst rating and the highest EPSS score.
type WeighedSide struct {
	Vulnerabilities int      `json:"vulnerabilities"`
	Severity        string   `json:"severity,omitempty"`
	EPSS            *float64 `json:"epss,omitempty"`
}

// NewFinding is a vulnerability an update brings along.
type NewFinding struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	Advisory string   `json:"advisory"`
	Severity string   `json:"severity,omitempty"`
	EPSS     *float64 `json:"epss,omitempty"`
}

// MaxFindings caps PackagesView.Findings; the counts are always complete.
const MaxFindings = 50

// MaxUpdates caps PackagesView.Updates.
const MaxUpdates = 100

// UpdateView is one package with a newer release.
type UpdateView struct {
	Location  string `json:"location"`
	Name      string `json:"name"`
	Installed string `json:"installed"`
	Latest    string `json:"latest"`
	// Candidate: what an update would install (public for at least min_age_days); empty while every newer release
	// is younger - LatestAt says since when the latest one is public.
	Candidate string     `json:"candidate,omitempty"`
	LatestAt  *time.Time `json:"latest_at,omitempty"`
	Major     bool       `json:"major,omitempty"`
	// CandidateFlagged: OSV entries that apply to the candidate itself (malware or vulnerable); an update to it is
	// refused (11.4).
	CandidateFlagged []string `json:"candidate_flagged,omitempty"`
	// Fix: a release younger than min_age_days but public for min_age_days_security that fixes the installed
	// version's advisories and has no OSV entry itself (ADR-0111). An update takes it instead of Candidate.
	Fix string `json:"fix,omitempty"`
}

type LocationView struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Ecosystem  string `json:"ecosystem"`
	Path       string `json:"path"`
	Packages   int    `json:"packages"`
	Code       string `json:"code,omitempty"` // unreadable, too_many_packages
	Skipped    int    `json:"skipped,omitempty"`
	Vulnerable int    `json:"vulnerable,omitempty"`
	Malicious  int    `json:"malicious,omitempty"`
	Outdated   int    `json:"outdated,omitempty"`
	// InstallableID names the packages an update of the location would take now, each with its version (ADR-0274):
	// another one as soon as that set changes. Empty when it takes nothing.
	InstallableID string `json:"installable_id,omitempty"`
	// OutdatedFailed: direct packages whose registry did not answer in the last outdated run; NotInRegistry: those
	// the registry does not have (from a file, a git URL, a private index) - nothing to compare against.
	OutdatedFailed int `json:"outdated_failed,omitempty"`
	NotInRegistry  int `json:"not_in_registry,omitempty"`
}

// FindingView is one installed package with the advisories that apply to it.
type FindingView struct {
	Location   string   `json:"location"`
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Via        string   `json:"via,omitempty"` // npm: the top-level package it came with
	Malicious  bool     `json:"malicious,omitempty"`
	Advisories []string `json:"advisories"`        // OSV ids (https://osv.dev/vulnerability/<id>)
	Aliases    []string `json:"aliases,omitempty"` // CVE and GHSA ids
	Severity   string   `json:"severity,omitempty"`
	// FixedIn: the lowest version that fixes every advisory; empty when one names no fix, and always for malware.
	FixedIn string `json:"fixed_in,omitempty"`
	// Reach (ADR-0129, vulnerable only): where the fix is - one of the Reach values. HeldBy: what keeps the package
	// below FixedIn (reach held, update_via).
	Reach  string           `json:"reach,omitempty"`
	HeldBy []inventory.Hold `json:"held_by,omitempty"`
	// KnownExploited (ADR-0168): the KEV catalog lists a CVE of one of the advisories - the vulnerability is exploited.
	// KEVCVEs: those CVEs; KEVAdded: the earliest date one of them was added to the catalog (YYYY-MM-DD), not when its
	// exploitation began; KEVRansomware: the catalog knows one of them to be used in ransomware campaigns. All empty
	// when it lists none, and while the hub has no catalog (then PackagesView.KnownExploited is nil).
	KnownExploited bool     `json:"known_exploited,omitempty"`
	KEVCVEs        []string `json:"kev_cves,omitempty"`
	KEVAdded       string   `json:"kev_added,omitempty"`
	KEVRansomware  bool     `json:"kev_ransomware,omitempty"`
	// EPSS (ADR-0241): the highest score among the CVEs of the advisories, EPSSCVE the one it belongs to. All absent
	// while the hub has no EPSS scores, and when none of the CVEs is scored.
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
	EPSSCVE        string   `json:"epss_cve,omitempty"`
}

// Where the fix of a vulnerable finding is (ADR-0129). The first four make the problem vulnerable_package.
const (
	ReachUpdate    = "update"     // a Vördr update of the package takes the fix
	ReachUpdateVia = "update_via" // held, but what holds it, or the package it came with, has an update ready
	ReachRefresh   = "refresh"    // nothing holds it; the location's dependencies can be refreshed
	ReachByHand    = "by_hand"    // nothing holds it, but Vördr does not or may not update it there
	ReachHeld      = "held"       // something on the host keeps it below the fix (HeldBy)
	ReachNoFix     = "no_fix"     // no release fixes every advisory
	ReachTooNew    = "too_new"    // the fix is younger than the minimum age
)

// Actionable reports whether a reach is something the operator can do now.
func Actionable(reach string) bool {
	return reach != ReachHeld && reach != ReachNoFix && reach != ReachTooNew
}

// OSVView is the state of the hub's OSV data for one ecosystem. State: ok, stale (refresh failing for longer than
// stale_hours), missing (none yet); Code: why the last refresh failed (download_failed, bad_archive, store_failed,
// implausible_dump).
type OSVView struct {
	Ecosystem  string     `json:"ecosystem"`
	State      string     `json:"state"`
	Code       string     `json:"code,omitempty"`
	Checked    *time.Time `json:"checked,omitempty"`  // last download, or answer "not modified"
	Modified   *time.Time `json:"modified,omitempty"` // newest entry of the data
	Advisories int        `json:"advisories,omitempty"`
	Malicious  int        `json:"malicious,omitempty"`
}

// KEVView is the state of the hub's copy of the KEV catalog (ADR-0168). State: ok, stale (not confirmed for longer
// than stale_hours: entries added since may be missing), missing (none yet, nothing is marked); Code: why the last
// refresh failed (download_failed, bad_feed, store_failed, implausible_feed).
type KEVView struct {
	State          string     `json:"state"`
	Code           string     `json:"code,omitempty"`
	Checked        *time.Time `json:"checked,omitempty"`  // last download, or answer "not modified"
	Released       *time.Time `json:"released,omitempty"` // the catalog's dateReleased
	CatalogVersion string     `json:"catalog_version,omitempty"`
	Entries        int        `json:"entries,omitempty"` // CVEs listed
}

// EPSSView is the state of the hub's copy of the EPSS scores (ADR-0241), with the states and codes of KEVView.
type EPSSView struct {
	State        string     `json:"state"`
	Code         string     `json:"code,omitempty"`
	Checked      *time.Time `json:"checked,omitempty"`
	ScoreDate    *time.Time `json:"score_date,omitempty"`
	ModelVersion string     `json:"model_version,omitempty"`
	Entries      int        `json:"entries,omitempty"`
}

// BackupView is the host's last backup on Proxmox Backup Server as the hub's backup check sees it. An install only
// starts with state ok or exempt. State: ok, stale (older than max_age_hours), missing (none in the group),
// unreachable (PBS did not answer), unmapped (hub.yaml names no group for the host), exempt (no backup by decision;
// Exempt is the operator's reason). BeforeInstall: the host is a guest that gets a fresh backup right before each
// install, made by this node's agent (ADR-0096); then its age does not stop an install. ConfigBackup: the host is an
// appliance whose proxy agent backs up its configuration (ADR-0090); Last is then that backup as the agent reported
// it, missing means it reported none, and PBS plays no part (no group, never unreachable).
type BackupView struct {
	Group         string     `json:"group,omitempty"`
	Last          *time.Time `json:"last,omitempty"`
	MaxAgeHours   int        `json:"max_age_hours"`
	State         string     `json:"state"`
	Exempt        string     `json:"exempt,omitempty"`
	BeforeInstall string     `json:"before_install,omitempty"`
	ConfigBackup  bool       `json:"config_backup,omitempty"`
}

type DeviceView struct {
	Name         string `json:"name"` // "Vördr <node>"
	Model        string `json:"model"`
	AgentVersion string `json:"agent_version"`
	// Hardware: the machine as the agent reports it (ADR-0289, ADR-0291); absent when it found out nothing.
	Hardware facts.Hardware `json:"hardware,omitzero"`
}

// ProblemView carries codes only (reasons, result codes) and no text: Home Assistant writes the texts, in the
// language of whoever reads them. HubView.Limits holds the thresholds the texts mention.
type ProblemView struct {
	Reason          string        `json:"reason"` // the first of Reasons
	Reasons         []string      `json:"reasons"`
	CheckFailedCode protocol.Code `json:"check_failed_code,omitempty"`
}

// SystemView feeds the update entity "Systempakete": installed_version names the system. Whether something is
// pending comes from HostView.Pending/Security (nil: unknown, the check failed); the integration writes
// latest_version and the release summary from those and Packages in its own language.
type SystemView struct {
	InstalledVersion string        `json:"installed_version"`
	Packages         []PackageView `json:"packages,omitempty"` // at most MaxPackages pending ones, in report order
}

// MaxPackages caps SystemView.Packages: HA shows at most 255 characters of release summary anyway.
const MaxPackages = 30

type PackageView struct {
	Name     string `json:"name"`
	From     string `json:"from,omitempty"` // empty: newly installed as a dependency
	To       string `json:"to"`
	Security bool   `json:"security,omitempty"`
	Major    bool   `json:"major,omitempty"` // the upgrade changes the major version (source.MajorJump)
	Held     bool   `json:"held,omitempty"`  // the host's agent.yaml holds it: no install takes it (ADR-0229)
}

// HeldPackageView is one pending package the host's agent.yaml holds (install.hold, ADR-0229).
type HeldPackageView struct {
	Name   string `json:"name"`
	From   string `json:"from,omitempty"`
	To     string `json:"to"`
	Reason string `json:"reason"` // the operator's words, as agent.yaml has them
}

// MaxOlderBeside bounds HostView.OlderBeside, the others what each copy says: every host view goes to every client.
const (
	MaxOlderBeside = 30
	MaxOlderUsers  = 3   // entries of OlderVersionView.UsedBy
	MaxOlderUser   = 200 // bytes of one of them; longer, it ends with "…"
)

// MaxRunnerVersions bounds Capabilities.RemoveRunner.
const MaxRunnerVersions = 30

// OlderVersionView is an installed copy of a program whose newest version is installed beside it (ADR-0235).
type OlderVersionView struct {
	Name    string `json:"name"`
	Version string `json:"version"` // of this copy
	Newest  string `json:"newest"`  // installed beside it
	// Removable: the host can uninstall it by itself as far as its last inventory tells (ADR-0236); a command may where
	// Capabilities.RemoveOlder names it. Blocked says why not (secinv's Block constants and warnings), UsedBy what uses it,
	// at most MaxOlderUsers. Nothing of it while the host's agent does not judge it.
	Removable bool     `json:"removable,omitempty"`
	Blocked   []string `json:"blocked,omitempty"`
	UsedBy    []string `json:"used_by,omitempty"`
}

// RebootView: Required is nil when no signal answered on this host (e.g. an agent that cannot see every process) -
// unknown, not "no".
type RebootView struct {
	Required *bool                 `json:"required"`
	Reason   protocol.RebootReason `json:"reason,omitempty"`
	Packages []string              `json:"packages,omitempty"`
	Checked  []string              `json:"checked"`
	// Since: when the hub first saw the host needing a reboot (only while it does).
	Since *time.Time `json:"since,omitempty"`
	// The kernel the host runs and the newest one installed, where the kernel signal answered (not in containers).
	KernelRunning string `json:"kernel_running,omitempty"`
	KernelNewest  string `json:"kernel_newest,omitempty"`
	// Services that still run replaced libraries (ADR-0201): restarting them would be enough for them.
	Services []string `json:"services,omitempty"`
}

// RebootWindowView is reboot.window of the host's agent.yaml: days mon..sun, start and end HH:MM (end before start:
// over midnight), in TZ, the host's time zone as an IANA name ("" when the host does not say). WindowOnly:
// reboot.window_only, a reason does not open the window (ADR-0154).
type RebootWindowView struct {
	Days       []string `json:"days"`
	Start      string   `json:"start"`
	End        string   `json:"end"`
	TZ         string   `json:"tz,omitempty"`
	WindowOnly bool     `json:"window_only"`
}

type RunView struct {
	State      string                 `json:"state"` // phase while running, result code when done
	JobID      string                 `json:"job_id"`
	Verb       protocol.Verb          `json:"verb"`
	Scope      string                 `json:"scope,omitempty"`
	By         string                 `json:"by,omitempty"` // who started it: ha:<client>, admin, rollout
	Started    time.Time              `json:"started"`
	Finished   *time.Time             `json:"finished,omitempty"`
	Reason     protocol.InvalidReason `json:"reason,omitempty"`
	LogExcerpt string                 `json:"log_excerpt,omitempty"`
	// OutsideWindow: why it was asked for outside the host's window (ADR-0087); empty for a run in the window.
	OutsideWindow string `json:"outside_window,omitempty"`
	// While running: percent of the whole run and the package being worked on, as far as the agent knows them.
	Progress *int   `json:"progress,omitempty"`
	Item     string `json:"item,omitempty"`
	// Once finished: what an install run did (packages, duration, run log on the host, services to restart).
	Summary *RunSummary `json:"summary,omitempty"`
}

// Capabilities says which actions Home Assistant may offer: the agent announced the verb AND its local policy
// allows it. A policy alone offers nothing an agent version cannot do. The hub refuses every command not offered
// here (with install_security also allowed when it is the default scope).
type Capabilities struct {
	Check           bool      `json:"check"`
	Install         bool      `json:"install"`          // install with DefaultScope (install button of the update entity)
	InstallSecurity bool      `json:"install_security"` // a button of its own: security allowed and not the default
	Reboot          bool      `json:"reboot"`
	AgentUpdate     bool      `json:"agent_update"`
	DefaultScope    string    `json:"default_scope,omitempty"`
	Apps            []AppInfo `json:"apps,omitempty"` // apps that may be installed one by one
	// PackageUpdates: locations whose pip/npm packages may be updated (commands install_pkg:<location>[/<name>]).
	PackageUpdates []string `json:"package_updates,omitempty"`
	// DependencyRefresh: of those, the locations whose dependencies with findings may be refreshed (commands
	// refresh_deps:<location>, ADR-0104).
	DependencyRefresh []string `json:"dependency_refresh,omitempty"`
	// ImageUpdates: the Compose services whose image may be moved to the rebuild of its tag ("<project>/<service>",
	// ADR-0119): command install_image:<project>/<service> for one, install_images for all of them that have one.
	ImageUpdates []string `json:"image_updates,omitempty"`
	// RemoveDotnet: the .NET packages the host finds unused and may remove (SecurityPackageView.ID, ADR-0228): command
	// remove_dotnet:<id>.
	RemoveDotnet []string `json:"remove_dotnet,omitempty"`
	// RemoveOlder: the older copies beside their newest version the host may uninstall ("<name>/<version>" of
	// HostView.OlderBeside, ADR-0236): command remove_older:<name>/<version>.
	RemoveOlder []string `json:"remove_older,omitempty"`
	// RemoveRunner: the versions a runner's update left that the host may take away (secinv.RunnerVersion.Key, which a
	// finding's remedy names as scope runner:<key>, ADR-0238): command remove_runner:<key>. At most MaxRunnerVersions.
	RemoveRunner []string `json:"remove_runner,omitempty"`
	// RemoveOldFiles: the watched folders whose old files the host may delete and has some of (readings.Folder.ID,
	// ADR-0248): command remove_old_files:<id>.
	RemoveOldFiles []string `json:"remove_old_files,omitempty"`
	// Investigate: the kinds of investigate job the host's agent.yaml configures (ADR-0252): command
	// investigate:<scope>, e.g. investigate:eventlogs:72.
	Investigate []investigate.Kind `json:"investigate,omitempty"`
	// Live: the host can be watched (message watch, ADR-0256). Control: units it shows with control may be started and
	// stopped (message control, ADR-0257).
	Live    bool `json:"live,omitempty"`
	Control bool `json:"control,omitempty"`
	// OutsideWindow: install, remove and reboot commands may carry a reason and then run outside the host's window
	// (ADR-0087).
	OutsideWindow bool `json:"outside_window"`
}

// HubView is the hub's own state for Home Assistant.
type HubView struct {
	Version     string        `json:"version"`
	Protocol    int           `json:"protocol"`
	HostsOnline int           `json:"hosts_online"`
	Waiting     []WaitingHost `json:"waiting"` // hosts waiting for approval at the hub
	Limits      LimitsView    `json:"limits"`
	// OSV: the hub's vulnerability data per ecosystem; absent without an osv section in hub.yaml.
	OSV []OSVView `json:"osv,omitempty"`
	// KEV: the hub's KEV catalog (ADR-0168); absent without a kev section in hub.yaml.
	KEV *KEVView `json:"kev,omitempty"`
	// EPSS: absent without an epss section in hub.yaml (ADR-0241).
	EPSS *EPSSView `json:"epss,omitempty"`
	// Detection: the hub's Sigma rules (ADR-0251); absent without a detection section in hub.yaml.
	Detection *DetectionRulesView `json:"detection,omitempty"`
}

// DetectionRulesView: how many rules the hub evaluates, when it loaded them, and how many it left out by reason
// (sigma skip codes), so that a rule folder that brings little is visible.
type DetectionRulesView struct {
	Rules    int            `json:"rules"`
	LoadedAt time.Time      `json:"loaded_at"`
	Skipped  map[string]int `json:"skipped,omitempty"`
}

// LimitsView: the thresholds after which a host counts as having a problem, in the units of hub.yaml.
type LimitsView struct {
	OfflineAfterMinutes    int `json:"offline_after_minutes"`
	StaleAfterDays         int `json:"stale_after_days"`
	RebootPendingAfterDays int `json:"reboot_pending_after_days"`
	NoReportAfterHours     int `json:"no_report_after_hours"`
}

type WaitingHost struct {
	Node        string `json:"node"`
	Fingerprint string `json:"fingerprint"`
	OS          string `json:"os"`
}
