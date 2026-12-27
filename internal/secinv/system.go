package secinv

import (
	"context"
	"errors"
	"io"
	"time"
)

// System is what the inventory reads from the host. On Windows it is the real machine (Local); tests hand in a fake.
// Every method only reads.
type System interface {
	// Getenv: the agent's own environment (ProgramFiles, ProgramData, SystemDrive, SystemRoot, COMPUTERNAME).
	Getenv(name string) string
	// MachineEnv: a variable set for the whole machine, "" when it is not set.
	MachineEnv(name string) string
	// ReadDir lists a folder.
	ReadDir(dir string) ([]Entry, error)
	// Stat follows links; a missing file is an error that wraps fs.ErrNotExist.
	Stat(path string) (FileInfo, error)
	// Readlink: where a junction or a link leads, as it holds it.
	Readlink(path string) (string, error)
	// Open opens a file for reading.
	Open(path string) (io.ReadCloser, error)
	// FixedDrive reports whether the drive of an absolute path is a local fixed disk (not removable, not a network
	// share, not optical).
	FixedDrive(path string) bool
	// FixedDrives: the roots of the local fixed disks that have a drive letter (`C:\`).
	FixedDrives() []string
	// FileVersion reads the version resource of a program or library; the zero value when it has none.
	FileVersion(path string) VersionInfo
	// Products: the entries of the uninstall list, 64- and 32-bit.
	Products() []InstalledProduct
	// InstallerProduct reads what Windows Installer knows of the product with this code ("{GUID}"); ErrNoInstallerProduct
	// when it knows none.
	InstallerProduct(code string) (InstallerProduct, error)
	// Services: the Windows services with the command line they start (drivers left out).
	Services() []Service
	// Modules: the .NET and OpenSSL modules running processes have loaded, the programs of the processes that would not
	// show theirs ("backup.exe"), one entry per process, and how many more did not because Windows protects them
	// (protectedByWindows).
	Modules() (mods []Module, denied []string, protected int)
	// Elevated: an administrator's elevated token or LocalSystem.
	Elevated() bool
	// Winget lists the packages winget knows on this host, without changing anything.
	Winget(ctx context.Context) WingetList
}

// Entry is one name in a folder.
type Entry struct {
	Name    string
	Dir     bool
	Reparse bool // a junction or a link: not followed, it leads back into the tree or elsewhere
}

// FileInfo is what Stat says.
type FileInfo struct {
	Size     int64
	Modified time.Time
	Dir      bool
}

// VersionInfo is the version resource of a file. FileVersion comes from the fixed part ("3.0.13.0"), the rest from
// its first string table.
type VersionInfo struct {
	FileVersion    string
	ProductVersion string
	ProductName    string
	Company        string
}

// InstalledProduct is one entry of the uninstall list.
type InstalledProduct struct {
	Name      string `json:"name"`    // DisplayName
	Version   string `json:"version"` // DisplayVersion
	Publisher string `json:"publisher"`
	Location  string `json:"location"` // InstallLocation, "" when the entry names none
	Key       string `json:"key"`      // the entry's registry path, HKLM\SOFTWARE\...\Uninstall\<name>
	// VersionFolders: the names in the install folder that are versions (159.0.8154.113), none when the folder holds
	// none, could not be read or holds more than MaxVersionFolders. A path in a version folder it does not name is gone,
	// at the hub too (ADR-0253). An agent before it sends none.
	VersionFolders []string `json:"versionFolders,omitempty"`
	// Bundle: the installer Windows keeps for the entry (BundleCachePath), "" for an entry of Windows Installer alone. It
	// never leaves the host.
	Bundle string `json:"-"`
}

// InstallerProduct is a product Windows Installer installed, with its files.
type InstallerProduct struct {
	// Machine: installed for the whole machine, and for no single account. Only the account itself can uninstall what is
	// installed for it alone.
	Machine bool
	Files   []InstallerFile
	// Unlocated: files and services of the package that cannot be told by their path or name.
	Unlocated int
	// Services: the services its uninstall stops or removes. ClearsFolders: its uninstall also takes files it did not
	// install, by name or pattern.
	Services      []string
	ClearsFolders bool
}

// InstallerFile is a file of a product. Windows Installer counts who installed a component and takes its files away with
// the last one; two components that name the same file know nothing of each other.
type InstallerFile struct {
	Path, Component string
}

// ErrNoInstallerProduct: Windows Installer knows no product with that code.
var ErrNoInstallerProduct = errors.New("no product of Windows Installer")

// Service is one Windows service.
type Service struct {
	Name      string
	ImagePath string // as the registry holds it, %variables% not expanded
}

// Module is a file a running process has loaded.
type Module struct {
	Path  string
	Label string // "w3wp.exe (PID 1234)"
}

// WingetPackage is one package winget lists as installed. Available is set when winget offers a newer version.
type WingetPackage struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Installed string `json:"installed"`
	Available string `json:"available"`
	Source    string `json:"source"`
	// Entry: the entry of the uninstall list the package stands for, by the name of its key; "" where winget does not say,
	// as for a package of the store.
	Entry string `json:"entry,omitempty"`
	// Beside: the newest version, where it is installed beside this older copy. Then nothing is Available: an upgrade has
	// nothing to do, and the copy goes only with its own uninstall (ADR-0235). BesideEntry: the entry of that version.
	Beside      string `json:"beside,omitempty"`
	BesideEntry string `json:"besideEntry,omitempty"`
	// UserOnly: the newer version, where it comes as an MSIX package and the agent runs as the service, which cannot
	// install one (ADR-0275). Then nothing is Available to the agent.
	UserOnly string `json:"userOnly,omitempty"`
}

// WingetList: the answer of winget, with State one of the Winget constants.
type WingetList struct {
	State    string
	Packages []WingetPackage
}
