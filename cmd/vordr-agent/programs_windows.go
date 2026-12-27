//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Where the programs lie that install-service starts or writes into the service's recovery (ADR-0284). They run
// elevated or as LocalSystem, so the search path does not name them, and neither does the environment: an account sets
// variables for itself without being elevated, and its elevated programs get them as well. Windows itself is asked.

// systemProgram: a program of Windows itself, below its system folder.
func systemProgram(elem ...string) (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", fmt.Errorf("system folder of Windows: %w", err)
	}
	return filepath.Join(append([]string{dir}, elem...)...), nil
}

// programFiles: the folder for programs of all users.
func programFiles() (string, error) {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", fmt.Errorf("folder for programs: %w", err)
	}
	return dir, nil
}

const (
	// appInstallerFamily: the package winget.exe is part of. The suffix is derived from Microsoft's publisher name.
	appInstallerFamily = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe"
	// packageFilterHead: PACKAGE_FILTER_HEAD (appmodel.h), the package itself without its resource packages.
	packageFilterHead = 0x10
)

var (
	kernel32                        = windows.NewLazySystemDLL("kernel32.dll")
	procFindPackagesByPackageFamily = kernel32.NewProc("FindPackagesByPackageFamily")
	procGetPackagePathByFullName    = kernel32.NewProc("GetPackagePathByFullName")
)

// errNoWinget: App Installer is not registered for this account.
var errNoWinget = errors.New("winget is not installed for this user")

// wingetPath: winget.exe in the folder App Installer is installed in. The alias on the search path lies in the
// user's profile, where every program of the user can put another one in its place.
func wingetPath() (string, error) {
	dirs, err := packageFolders(appInstallerFamily)
	if err != nil {
		return "", err
	}
	if len(dirs) == 0 {
		return "", errNoWinget
	}
	pf, err := programFiles()
	if err != nil {
		return "", err
	}
	return wingetIn(dirs, filepath.Join(pf, "WindowsApps"))
}

// wingetIn takes the first package folder directly in store, the folder in which only Windows itself installs
// packages. A package can also be registered from any other folder, for development, under the same family name.
func wingetIn(dirs []string, store string) (string, error) {
	for _, dir := range dirs {
		if !strings.EqualFold(filepath.Dir(filepath.Clean(dir)), filepath.Clean(store)) {
			continue
		}
		p := filepath.Join(dir, "winget.exe")
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("App Installer has no winget.exe in %s (registered: %s)", store, strings.Join(dirs, ", "))
}

// packageFolders: the folders of the packages of a family that are registered for this account; none is no error.
func packageFolders(family string) ([]string, error) {
	fam, err := windows.UTF16PtrFromString(family)
	if err != nil {
		return nil, err
	}
	var count, length uint32
	r, _, _ := procFindPackagesByPackageFamily.Call(uintptr(unsafe.Pointer(fam)), packageFilterHead,
		uintptr(unsafe.Pointer(&count)), 0, uintptr(unsafe.Pointer(&length)), 0, 0)
	if e := windows.Errno(r); e != windows.ERROR_SUCCESS && e != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, fmt.Errorf("packages of %s: %w", family, e)
	}
	if count == 0 || length == 0 {
		return nil, nil
	}
	names, text := make([]*uint16, count), make([]uint16, length)
	r, _, _ = procFindPackagesByPackageFamily.Call(uintptr(unsafe.Pointer(fam)), packageFilterHead,
		uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&names[0])),
		uintptr(unsafe.Pointer(&length)), uintptr(unsafe.Pointer(&text[0])), 0)
	if e := windows.Errno(r); e != windows.ERROR_SUCCESS {
		return nil, fmt.Errorf("packages of %s: %w", family, e)
	}
	var out []string
	for _, name := range names[:count] {
		path := make([]uint16, windows.MAX_LONG_PATH)
		n := uint32(len(path))
		r, _, _ = procGetPackagePathByFullName.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&n)),
			uintptr(unsafe.Pointer(&path[0])))
		if e := windows.Errno(r); e != windows.ERROR_SUCCESS {
			return nil, fmt.Errorf("folder of package %s: %w", windows.UTF16PtrToString(name), e)
		}
		out = append(out, windows.UTF16ToString(path))
	}
	return out, nil
}
