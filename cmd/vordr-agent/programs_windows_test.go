//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// onSearchPath puts files with the names of the programs install-service starts first on the search path.
func onSearchPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"winget.exe", "sc.exe", "cmd.exe", "powershell.exe"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("not a program"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+";"+os.Getenv("PATH"))
	return dir
}

// decoys also points the variables that name Windows' folders there. Windows' own programs do not start that way, so
// a test that runs one takes onSearchPath.
func decoys(t *testing.T) string {
	t.Helper()
	dir := onSearchPath(t)
	for _, name := range []string{"SystemRoot", "windir", "ProgramFiles"} {
		t.Setenv(name, dir)
	}
	return dir
}

func TestProgramsComeFromWindowsNotFromTheEnvironment(t *testing.T) {
	dir := decoys(t)
	for _, name := range []string{"sc.exe", "cmd.exe", `WindowsPowerShell\v1.0\powershell.exe`} {
		p, err := systemProgram(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(p, dir) || !filepath.IsAbs(p) {
			t.Errorf("%s: %s", name, p)
		}
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
	cmd, err := windowsPowerShell("exit")
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(cmd.Path, dir) || !filepath.IsAbs(cmd.Path) {
		t.Errorf("Windows PowerShell: %s", cmd.Path)
	}
	if last := cmd.Env[len(cmd.Env)-1]; !strings.HasPrefix(last, "PSModulePath=") || strings.Contains(last, dir) {
		t.Errorf("module path: %s", last)
	}
}

func TestWingetIsNotTakenFromTheSearchPath(t *testing.T) {
	dir := decoys(t)
	p, err := wingetPath()
	if errors.Is(err, errNoWinget) {
		t.Skip("App Installer is not registered for this account")
	}
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(p, dir) || !strings.Contains(p, `\WindowsApps\Microsoft.DesktopAppInstaller_`) {
		t.Errorf("winget: %s", p)
	}
}

func TestWingetOnlyFromTheFolderOfInstalledPackages(t *testing.T) {
	store := filepath.Join(t.TempDir(), "WindowsApps")
	pkg := func(parts ...string) string {
		dir := filepath.Join(parts...)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "winget.exe"), nil, 0o755); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	installed := pkg(store, "installed")
	elsewhere := pkg(t.TempDir(), "development")
	below := pkg(store, "installed", "sub")
	beside := pkg(store+"2", "installed")
	empty := filepath.Join(store, "empty")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}

	got, err := wingetIn([]string{elsewhere, empty, strings.ToUpper(installed)}, store)
	if err != nil || !strings.EqualFold(got, filepath.Join(installed, "winget.exe")) {
		t.Errorf("installed: %q, %v", got, err)
	}
	for _, dir := range []string{elsewhere, below, beside, empty, filepath.Join(store, "..", "development")} {
		if got, err := wingetIn([]string{dir}, store); err == nil {
			t.Errorf("%s: %s taken", dir, got)
		}
	}
}

func TestPackageFoldersOfAnUnknownFamily(t *testing.T) {
	if dirs, err := packageFolders("Example.NotInstalled_8wekyb3d8bbwe"); err != nil || len(dirs) != 0 {
		t.Errorf("%v, %v", dirs, err)
	}
}
