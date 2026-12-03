//go:build windows

package secinv

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/psewar/vordr/internal/source/winget"
)

// Local is the machine the agent runs on. ok is false where the inventory is not built (anything but Windows).
func Local() (System, bool) { return &windowsSystem{winget: winget.New()}, true }

type windowsSystem struct {
	winget *winget.Winget
}

func (*windowsSystem) Getenv(name string) string { return os.Getenv(name) }

const machineEnvironment = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

func (*windowsSystem) MachineEnv(name string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnvironment, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return v
}

func (*windowsSystem) ReadDir(dir string) ([]Entry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		x := Entry{Name: e.Name(), Dir: e.IsDir(), Reparse: e.Type()&(os.ModeSymlink|os.ModeIrregular) != 0}
		if info, err := e.Info(); err == nil {
			if a, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
				x.Reparse = x.Reparse || a.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
				x.Dir = x.Dir || a.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
			}
		}
		out = append(out, x)
	}
	return out, nil
}

func (*windowsSystem) Stat(path string) (FileInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{Size: st.Size(), Modified: st.ModTime(), Dir: st.IsDir()}, nil
}

func (*windowsSystem) Open(path string) (io.ReadCloser, error) { return os.Open(path) }

func (*windowsSystem) FixedDrive(path string) bool {
	if len(path) < 3 || path[1] != ':' {
		return false
	}
	root, err := windows.UTF16PtrFromString(path[:2] + `\`)
	if err != nil {
		return false
	}
	return windows.GetDriveType(root) == windows.DRIVE_FIXED
}

// FileVersion reads the version resource: the fixed part for the file version (language-neutral numbers), the
// first string table for the rest.
func (*windowsSystem) FileVersion(path string) VersionInfo {
	var zero windows.Handle
	size, err := windows.GetFileVersionInfoSize(path, &zero)
	if err != nil || size == 0 || size > 1<<20 {
		return VersionInfo{}
	}
	buf := make([]byte, size)
	if windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])) != nil {
		return VersionInfo{}
	}
	var vi VersionInfo
	var fixed *windows.VS_FIXEDFILEINFO
	var n uint32
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&fixed), &n) == nil && fixed != nil &&
		n >= uint32(unsafe.Sizeof(*fixed)) && fixed.Signature == 0xFEEF04BD {
		vi.FileVersion = fourParts(fixed.FileVersionMS, fixed.FileVersionLS)
	}
	var trans *[2]uint16
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&trans), &n) != nil ||
		trans == nil || n < 4 {
		return vi
	}
	prefix := `\StringFileInfo\` + hex4(trans[0]) + hex4(trans[1]) + `\`
	read := func(name string) string {
		var p *uint16
		var l uint32
		if windows.VerQueryValue(unsafe.Pointer(&buf[0]), prefix+name, unsafe.Pointer(&p), &l) != nil || p == nil ||
			l == 0 {
			return ""
		}
		return strings.TrimSpace(windows.UTF16PtrToString(p))
	}
	vi.ProductVersion, vi.ProductName, vi.Company = read("ProductVersion"), read("ProductName"), read("CompanyName")
	return vi
}

func fourParts(ms, ls uint32) string {
	return itoa(ms>>16) + "." + itoa(ms&0xffff) + "." + itoa(ls>>16) + "." + itoa(ls&0xffff)
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func hex4(v uint16) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[v>>12], digits[v>>8&0xf], digits[v>>4&0xf], digits[v&0xf]})
}

var uninstallKeys = []string{
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
	`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
}

func (*windowsSystem) Products() []InstalledProduct {
	var out []InstalledProduct
	for _, root := range uninstallKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, name := range names {
			e, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\`+name, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			str := func(v string) string { s, _, _ := e.GetStringValue(v); return strings.TrimSpace(s) }
			p := InstalledProduct{Name: str("DisplayName"), Version: str("DisplayVersion"), Publisher: str("Publisher"),
				Location: strings.Trim(str("InstallLocation"), `"`), Key: `HKLM\` + root + `\` + name}
			e.Close()
			if p.Name != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

const servicesKey = `SYSTEM\CurrentControlSet\Services`

// Services reads the services from the registry, as the service manager keeps them: those of type "own process" or
// "shared process" (drivers are left out).
func (*windowsSystem) Services() []Service {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	names, _ := k.ReadSubKeyNames(-1)
	k.Close()
	var out []Service
	for _, name := range names {
		s, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey+`\`+name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		typ, _, errT := s.GetIntegerValue("Type")
		image, _, errI := s.GetStringValue("ImagePath")
		s.Close()
		if errT == nil && errI == nil && typ&(windows.SERVICE_WIN32_OWN_PROCESS|windows.SERVICE_WIN32_SHARE_PROCESS) != 0 {
			out = append(out, Service{Name: name, ImagePath: image})
		}
	}
	return out
}

// Modules lists, per running process, the loaded modules below a dotnet\shared folder and OpenSSL's. A process that
// will not show its modules counts as denied; one that ended in between does not count.
func (*windowsSystem) Modules() ([]Module, int) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, 0
	}
	defer windows.CloseHandle(snap)
	var out []Module
	denied := 0
	pe := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if pe.ProcessID == 0 || pe.ProcessID == 4 {
			continue // the idle and the system process have no modules of their own
		}
		mods, ok := processModules(pe.ProcessID, windows.UTF16ToString(pe.ExeFile[:]))
		if !ok {
			denied++
			continue
		}
		out = append(out, mods...)
	}
	return out, denied
}

func processModules(pid uint32, exe string) ([]Module, bool) {
	var snap windows.Handle
	var err error
	for range 3 { // ERROR_BAD_LENGTH while the process loads a module: ask again
		snap, err = windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
		if !errors.Is(err, windows.ERROR_BAD_LENGTH) {
			break
		}
	}
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return nil, false
	case err != nil:
		return nil, true // ended, or a protected process without modules to show
	}
	defer windows.CloseHandle(snap)
	label := exe + " (PID " + itoa(pid) + ")"
	var out []Module
	me := windows.ModuleEntry32{Size: uint32(unsafe.Sizeof(windows.ModuleEntry32{}))}
	for err := windows.Module32First(snap, &me); err == nil; err = windows.Module32Next(snap, &me) {
		path := windows.UTF16ToString(me.ExePath[:])
		if strings.Contains(strings.ToLower(path), `\dotnet\shared\`) || opensslName.MatchString(baseOf(path)) {
			out = append(out, Module{Path: path, Label: label})
		}
	}
	return out, true
}

func (*windowsSystem) Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func (s *windowsSystem) Winget(ctx context.Context) WingetList { return listWinget(ctx, s.winget) }
