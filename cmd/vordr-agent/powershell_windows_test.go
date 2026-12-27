//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Below PowerShell 7 the module path names 7's folders first, with a PackageManagement Windows PowerShell cannot load.
// The commands that install Microsoft.WinGet.Client must come from Windows PowerShell's own modules all the same.
func TestWindowsPowerShellIgnoresTheModulePathOfPowerShell7(t *testing.T) {
	seven := t.TempDir()
	for _, module := range []string{"PackageManagement", "PowerShellGet"} {
		dir := filepath.Join(seven, module)
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		manifest := "@{ ModuleVersion = '99.0'; PowerShellVersion = '7.0'; CmdletsToExport = '*'; FunctionsToExport = " +
			"'Install-PackageProvider', 'Install-Module' }"
		if err := os.WriteFile(filepath.Join(dir, module+".psd1"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PSModulePath", seven+";"+os.Getenv("PSModulePath"))

	// Loads the modules, installs nothing.
	cmd, err := windowsPowerShell("$ErrorActionPreference='Stop'; Import-Module PackageManagement, PowerShellGet; " +
		"(Get-Command Install-PackageProvider, Install-Module).Module.ModuleBase")
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	own := filepath.Join(os.Getenv("ProgramFiles"), "WindowsPowerShell", "Modules") + `\`
	bases := strings.Split(strings.TrimSpace(string(out)), "\r\n")
	if len(bases) != 2 {
		t.Fatalf("modules from %q, want two", bases)
	}
	for _, b := range bases {
		if len(b) < len(own) || !strings.EqualFold(b[:len(own)], own) {
			t.Errorf("command from %s, want one below %s", b, own)
		}
	}
}
