// Package secinv reads what a Windows host carries that vulnerability scans report on - the shared .NET runtimes and
// the applications that use them, OpenSSL libraries, installed products - and checks a list of findings against it
// (design/security-findings.md, ADR-0215, ADR-0216, ADR-0217).
//
// It only reads. It changes nothing, connects to nothing and starts one program: the read-only listing of winget's
// packages, as the winget source does. A finding is data: its paths are compared with what the inventory found, and
// of a path the inventory does not cover only the metadata of a local file is read (ADR-0216).
//
// Paths are Windows paths whatever system the code runs on: the inventory is read on Windows, its tests also run on
// Linux. The report keeps the shared inventory format 1 of the operator's scripts (camelCase fields), so that tools
// reading either read both.
package secinv

// Format is the version of the report. Fields are only added within it.
const Format = 1

// Report is what `vordr-agent inventory` prints.
type Report struct {
	Format int  `json:"format"`
	Host   Host `json:"host"`
	Scan   Scan `json:"scan"`
	// FindingsList: the list the findings came from; nil without one.
	FindingsList *ListInfo      `json:"findingsList,omitempty"`
	Dotnet       Dotnet         `json:"dotnet"`
	OpenSSL      []Library      `json:"openssl"`
	Winget       WingetState    `json:"winget"`
	Findings     []FindingCheck `json:"findings"`
	// Warnings are fixed codes (see the Warn constants), never texts.
	Warnings []string `json:"warnings"`
}

// Host names the machine the report is about.
type Host struct {
	Name         string `json:"name"` // COMPUTERNAME
	Node         string `json:"node"` // node in agent.yaml
	AgentVersion string `json:"agentVersion"`
	Elevated     bool   `json:"elevated"`
	At           string `json:"at"` // RFC 3339, UTC
}

// Scan says how the files were found.
type Scan struct {
	Method                string `json:"method"` // MethodKnownLocations, MethodAllDrives
	UserProfiles          bool   `json:"userProfiles"`
	UnreadableDirectories int    `json:"unreadableDirectories"`
	// UnreadableProcesses: the processes that did not show their modules and could have loaded .NET.
	UnreadableProcesses int `json:"unreadableProcesses"`
	// UnreadableProcessNames: the programs of these processes, each once.
	UnreadableProcessNames []string `json:"unreadableProcessNames"`
	// ProtectedProcesses: those that did not either, but that Windows keeps from loading .NET (protectedByWindows).
	ProtectedProcesses int     `json:"protectedProcesses"`
	Seconds            float64 `json:"seconds"`
	// Searched: the folders the search went through, with their subfolders or without. A library the search collects
	// that the inventory does not list, in a folder searched in full, is not there (ADR-0239). An agent before it
	// sends none.
	Searched []SearchedFolder `json:"searched,omitempty"`
	// Excluded: what a search with subfolders leaves out, unless the searched folder itself lies below it.
	Excluded []string `json:"excluded,omitempty"`
	// Unsearched: what the search did not enter below a searched folder - links and junctions, which it does not
	// follow, folders it could not read, files it could not read - at most MaxUnsearched; UnsearchedCut beyond.
	Unsearched    []string `json:"unsearched,omitempty"`
	UnsearchedCut bool     `json:"unsearchedCut,omitempty"`
}

// SearchedFolder is a folder the search started in.
type SearchedFolder struct {
	Path      string `json:"path"`
	Recursive bool   `json:"recursive"`
}

// MaxUnsearched bounds Scan.Unsearched, within the hub's bound of a list and the size of an inventory. Windows puts
// about twenty junctions into every user profile, which a search of all drives meets; beyond the bound no missing
// library counts as gone.
const MaxUnsearched = 2000

// ListInfo describes the findings list the report checked.
type ListInfo struct {
	ExportedAt string `json:"exportedAt,omitempty"`
	// Server: the entries of the list that name this host; empty when none does (code server_not_listed).
	Server   []string `json:"server"`
	Findings int      `json:"findings"`
	Code     string   `json:"code,omitempty"`
}

// Dotnet: the shared runtimes and the applications that ask for them.
type Dotnet struct {
	AspNetCoreModule *string       `json:"aspNetCoreModule"` // file version of the IIS module, nil without it
	Runtimes         []Runtime     `json:"runtimes"`
	Applications     []Application `json:"applications"`
	// Packages: the packages that brought them, and which of them nothing needs any more (ADR-0228).
	Packages []DotnetPackage `json:"packages"`
}

// Runtime is one release of a shared framework (Microsoft.NETCore.App, Microsoft.AspNetCore.App, ...).
type Runtime struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Architecture string   `json:"architecture"` // x64 or x86
	Path         string   `json:"path"`
	InstalledBy  []string `json:"installedBy"` // products of the uninstall list that bring it
	UsedBy       []string `json:"usedBy"`      // applications a site, a service or a task starts, with their starters
	// UnhostedApplications: runtimeconfig files of applications nothing starts that would take this release.
	UnhostedApplications []string `json:"unhostedApplications"`
	LoadedBy             []string `json:"loadedBy"`
	Assessment           string   `json:"assessment"` // AssessInUse, AssessOnlyUnhosted, AssessNoUse
	// SupersededBy: the newer patch of the same version line installed beside it, which .NET takes instead.
	SupersededBy string `json:"supersededBy,omitempty"`
	// Support: whether Microsoft still ships fixes for its major version (SupportSupported, SupportEnded,
	// SupportUnknown); SupportEnds the day it ends, when known.
	Support     string `json:"support"`
	SupportEnds string `json:"supportEnds,omitempty"`
}

// Application is one runtimeconfig.json outside the .NET installation.
type Application struct {
	Name          string      `json:"name"`
	Directory     string      `json:"directory"`
	RuntimeConfig string      `json:"runtimeConfig"`
	Readable      bool        `json:"readable"`
	SelfContained bool        `json:"selfContained"`
	RollForward   *string     `json:"rollForward"`
	Frameworks    []Requested `json:"frameworks"`
	HostedBy      []string    `json:"hostedBy"`
}

// Requested is one framework an application asks for and the release .NET would give it; ResolvesTo nil: none fits.
type Requested struct {
	Name       string  `json:"name"`
	Requested  string  `json:"requested"`
	ResolvesTo *string `json:"resolvesTo"`
}

// Library is one OpenSSL file.
type Library struct {
	Path            string   `json:"path"`
	FileVersion     *string  `json:"fileVersion"`
	ProductVersion  *string  `json:"productVersion"`
	EmbeddedVersion *string  `json:"embeddedVersion"` // the version OpenSSL compiles in, read only without a resource
	ProductName     *string  `json:"productName"`
	Company         *string  `json:"company"`
	Size            int64    `json:"size"`
	ModifiedUTC     string   `json:"modifiedUtc"`
	SHA256          *string  `json:"sha256"` // nil: not read (larger than MaxHashBytes, or unreadable)
	Owner           *string  `json:"owner"`  // the installed product whose folder holds it
	BelongsTo       []string `json:"belongsTo"`
	LoadedBy        []string `json:"loadedBy"`
	FindingPath     bool     `json:"findingPath"`
	Assessment      string   `json:"assessment"` // AssessLoaded, AssessInAppFolder, AssessPartOfProduct, AssessNoOwner
	IdenticalTo     []string `json:"identicalTo"`
}

// WingetState: whether winget answered, and how many packages it listed.
type WingetState struct {
	State    string `json:"state"` // WingetOK, WingetNotAsked, WingetClientMissing, WingetNeedsPowerShell7, WingetFailed
	Packages int    `json:"packages"`
}

// FindingCheck is one finding of the list with what the host says about it.
type FindingCheck struct {
	Software string     `json:"software"`
	Vendor   string     `json:"vendor"`
	Version  string     `json:"version"`
	CVECount int        `json:"cveCount"`
	TaskIDs  []string   `json:"taskIds"`
	Status   string     `json:"status"` // StatusPresent, StatusFixed, StatusNotFound, StatusUnknown
	Evidence []Evidence `json:"evidence"`
	Product  *Product   `json:"product"`
	Remedy   *Remedy    `json:"remedy"` // nil when fixed or not found
	// Packages: the .NET packages (DotnetPackage.ID) whose releases the finding is about, while it is present.
	Packages []string `json:"packages,omitempty"`
}

// Evidence is what the host says about one path of a finding.
type Evidence struct {
	Path        string   `json:"path"`
	Exists      *bool    `json:"exists"` // nil: not checked (Code says why)
	FileVersion *string  `json:"fileVersion"`
	Owner       *string  `json:"owner"`
	BelongsTo   []string `json:"belongsTo"`
	LoadedBy    []string `json:"loadedBy"`
	Code        string   `json:"code,omitempty"` // EvidenceNotChecked, EvidenceNotLocal, EvidenceNoVersion
}

// Product is what the finding belongs to on this host.
type Product struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"` // SourceUninstall, SourceWinget, SourceDotnetShared, SourceFile
}

// Remedy says what fixes a finding and whether Vördr can do it.
type Remedy struct {
	Kind             string `json:"kind"`
	WingetID         string `json:"wingetId,omitempty"`
	AvailableVersion string `json:"availableVersion,omitempty"`
	// Automatable: a job through the hub fixes it within this host's policy (Scope). On Windows that is a button or a
	// command of an approved client, never the agent on its own (ADR-0086, ADR-0217).
	Automatable bool `json:"automatable"`
	// Scope: the scope of the job that fixes it. all, security, programs and app:<id> install, dotnet:<package> and
	// runner:<key> remove.
	Scope  string `json:"scope,omitempty"`
	Reason string `json:"reason,omitempty"` // a Reason code: why it is not automatable, or what is missing
	Detail string `json:"detail"`           // for people
}

// Codes of the report.
const (
	MethodKnownLocations = "known-locations"
	MethodAllDrives      = "all-drives" // every local fixed disk, the user profiles included (ADR-0232)

	AssessInUse         = "in-use"
	AssessOnlyUnhosted  = "only-unhosted-applications"
	AssessNoUse         = "no-use-found"
	AssessLoaded        = "loaded"
	AssessInAppFolder   = "in-application-folder"
	AssessPartOfProduct = "part-of-product"
	AssessNoOwner       = "no-owner-no-user"

	SupportSupported = "supported"
	SupportEnded     = "ended"
	SupportUnknown   = "unknown"

	StatusPresent  = "present"
	StatusFixed    = "fixed"
	StatusNotFound = "not-found"
	StatusUnknown  = "unknown"

	SourceUninstall    = "uninstall"
	SourceWinget       = "winget"
	SourceDotnetShared = "dotnet-shared"
	SourceFile         = "file"

	EvidenceNotChecked = "not_checked" // not a local path the inventory reads (registry outside the uninstall list, UNC)
	EvidenceNotLocal   = "not_local"   // a drive that is not fixed
	EvidenceNoVersion  = "no_version"  // the file exists, its version could not be read

	WingetOK               = "ok"
	WingetNotAsked         = "not_asked"
	WingetClientMissing    = "client_missing"
	WingetNeedsPowerShell7 = "needs_powershell_7"
	WingetFailed           = "failed"
)

// Remedy kinds, in the order they are tried (shared format 1).
const (
	KindWingetUpgrade       = "winget-upgrade"
	KindDotnetRemove        = "dotnet-remove"
	KindDotnetMigrate       = "dotnet-migrate"
	KindDotnetUpdate        = "dotnet-update"
	KindApplicationUpdate   = "application-update"
	KindRemoveCandidate     = "remove-candidate"
	KindMicrosoftUpdate     = "microsoft-update"
	KindVendorUpdateMissing = "vendor-update-missing"
	KindManual              = "manual"
)

// Reason codes of a remedy.
const (
	ReasonScopeNotAllowed   = "scope_not_allowed"      // the fix is an install the host's policy does not allow
	ReasonHeld              = "held"                   // the host's policy holds the package (install.hold, ADR-0229)
	ReasonNoRemoveVerb      = "no_remove_verb"         // removing a file is not built (ADR-0218), or the agent is older than removing .NET (ADR-0228)
	ReasonRemoveNotAllowed  = "remove_not_allowed"     // the host's policy does not allow the removal (remove.unused_dotnet, remove.older_runner_versions)
	ReasonStillNeeded       = "still_needed"           // what would have to go cannot (DotnetPackage.Blocked, RunnerVersion.Blocked)
	ReasonNoPackage         = "no_package"             // no package of the uninstall list brings it on its own
	ReasonSupportEnded      = "support_ended"          // the major version gets no fixes
	ReasonOnlyUnhosted      = "only_unhosted"          // only applications nothing starts would take it
	ReasonNeedsMicrosoftUpd = "needs_microsoft_update" // the patch comes through Microsoft Update
	ReasonOwnerUpdates      = "owner_updates"          // the component comes with its owner's update
	ReasonNoNewerPackage    = "no_newer_package"       // winget knows the package, but has nothing newer
	ReasonNewestBeside      = "newest_beside"          // the newest version is installed beside this older copy (ADR-0235)
	ReasonMSIXUserOnly      = "msix_user_only"         // the update is an MSIX package, which only a signed-in user can install (ADR-0275)
	ReasonNoPackageSource   = "no_package_source"      // the product is installed, but no source of Vördr knows it
	ReasonNoOwnerFound      = "no_owner_found"         // nothing on the host says where it comes from
	ReasonUndecided         = "undecided"              // the host could not tell whether it is still there
	ReasonInstalledNewer    = "installed_newer"        // undecided, but the product is installed at a newer version (ADR-0253)
	ReasonNoUpdateMapping   = "no_update_mapping"      // which pending update fixes it is not known yet (ADR-0219)
)

// Warnings.
const (
	WarnNotElevated         = "not_elevated"          // modules of other processes and the IIS configuration may be missing
	WarnMachineRollForward  = "machine_roll_forward"  // DOTNET_ROLL_FORWARD is set machine-wide; resolution ignores it
	WarnIISConfigUnreadable = "iis_config_unreadable" // the IIS configuration exists but could not be read
	WarnTasksUnreadable     = "tasks_unreadable"      // the scheduled tasks could not be read
	WarnModulesUnreadable   = "modules_unreadable"    // some processes would not show their modules
	WarnWingetUnavailable   = "winget_unavailable"    // winget did not answer: winget-upgrade becomes manual
	WarnScanIncomplete      = "scan_incomplete"       // the search ran out of time: applications and libraries may be missing
)
