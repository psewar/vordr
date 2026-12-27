//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// rollback.cmd puts the previous binary back only while a self-update is pending, in a folder with a space in its
// name like %ProgramFiles%. The last line (sc start) asks for the service here instead: it would start the real one.
func TestRollbackScriptPutsBackOnlyWhilePending(t *testing.T) {
	sc, err := systemProgram("sc.exe")
	if err != nil {
		t.Fatal(err)
	}
	cmdExe, err := systemProgram("cmd.exe")
	if err != nil {
		t.Fatal(err)
	}
	onSearchPath(t)
	for _, pending := range []bool{true, false} {
		dir := filepath.Join(t.TempDir(), "Program Files", "Vordr")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		exe := filepath.Join(dir, "vordr-agent.exe")
		marker := filepath.Join(dir, "state", "update.json")
		write := func(path, s string) {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write(exe, "new agent")
		write(exe+".old", "old agent")
		if pending {
			write(marker, "{}")
		}
		lines := strings.Split(strings.TrimSuffix(rollbackScript(exe, marker, sc), "\r\n"), "\r\n")
		last := lines[len(lines)-1]
		if last != `"`+sc+`" start `+serviceName+" >nul" {
			t.Fatalf("last line %q does not start the agent", last)
		}
		lines[len(lines)-1] = strings.Replace(last, " start ", " query ", 1)
		script := filepath.Join(dir, "rollback-test.cmd")
		write(script, strings.Join(lines, "\r\n")+"\r\n")
		// As the service manager starts it: the whole command line at once.
		cmd := exec.Command(cmdExe)
		cmd.SysProcAttr = &windows.SysProcAttr{CmdLine: recoveryCommand(cmdExe, script)}
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		missing := errors.As(err, &exit) && exit.ExitCode() == int(windows.ERROR_SERVICE_DOES_NOT_EXIST)
		if err != nil && !missing { // sc ran and answered, whether the service is installed here or not
			t.Fatalf("pending %v: %v %s", pending, err, out)
		}
		got, _ := os.ReadFile(exe)
		_, oldErr := os.Stat(exe + ".old")
		switch {
		case pending && (string(got) != "old agent" || oldErr == nil):
			t.Fatalf("pending: exe %q, .old still there: %v", got, oldErr == nil)
		case !pending && (string(got) != "new agent" || oldErr != nil):
			t.Fatalf("not pending: exe %q, .old gone: %v", got, oldErr != nil)
		}
	}
}
