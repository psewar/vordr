package secinv

import (
	"context"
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
	// Open opens a file for reading.
	Open(path string) (io.ReadCloser, error)
	// FixedDrive reports whether the drive of an absolute path is a local fixed disk (not removable, not a network
	// share, not optical).
	FixedDrive(path string) bool
	// FileVersion reads the version resource of a program or library; the zero value when it has none.
	FileVersion(path string) VersionInfo
	// Products: the entries of the uninstall list, 64- and 32-bit.
	Products() []InstalledProduct
	// Services: the Windows services with the command line they start (drivers left out).
	Services() []Service
	// Modules: the .NET and OpenSSL modules running processes have loaded, and how many processes would not show
	// theirs.
	Modules() (mods []Module, denied int)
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
}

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
}

// WingetList: the answer of winget, with State one of the Winget constants.
type WingetList struct {
	State    string
	Packages []WingetPackage
}
