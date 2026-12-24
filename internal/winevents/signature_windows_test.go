//go:build windows

package winevents

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/detection"
)

// signedModule is a module of PowerShell 7 that Microsoft signed in the file itself, not by a catalog.
func signedModule(t *testing.T) string {
	t.Helper()
	file := filepath.Join(os.Getenv("ProgramFiles"), "PowerShell", "7", "Modules", "PSReadLine", "PSReadLine.psm1")
	if _, err := os.Stat(file); err != nil {
		t.Skip("PowerShell 7 is not installed")
	}
	return file
}

// Windows itself refuses whatever is changed in a signed script, also what isSigned would stop before.
func TestWindowsChecksTheSignature(t *testing.T) {
	file, err := os.ReadFile(signedModule(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := verifySignature(file); got != detection.SignerMicrosoft {
		t.Fatalf("signer %q", got)
	}
	begin := bytes.Index(file, []byte(signatureBegin))
	command := []byte("Remove-Thing\r\n")
	for what, content := range map[string][]byte{
		"nothing":                 nil,
		"no signature":            file[:begin],
		"another character":       bytes.Replace(file, []byte("e"), []byte("a"), 1),
		"a command before":        append(bytes.Clone(command), file...),
		"a command at its end":    bytes.Join([][]byte{file[:begin], file[begin:]}, command),
		"a command behind":        append(bytes.Clone(file), command...),
		"another signature":       bytes.Replace(file, []byte("# MII"), []byte("# MIJ"), 1),
		"its signature elsewhere": append(bytes.Clone(command), file[begin:]...),
	} {
		if got := verifySignature(content); got != "" {
			t.Errorf("%s: signer %q", what, got)
		}
	}
}

// PowerShell 7 reads a file without a mark as UTF-8, Windows signs it as ANSI. The module holds characters beyond ASCII.
func TestAScriptPowerShell7ReadHasItsSigner(t *testing.T) {
	file := filepath.Join(filepath.Dir(filepath.Dir(signedModule(t))), "Microsoft.PowerShell.Archive", "Microsoft.PowerShell.Archive.psm1")
	content, err := os.ReadFile(file)
	if err != nil {
		t.Skip(err)
	}
	text := string(content)
	if !utf8.ValidString(text) || strings.HasPrefix(text, "\ufeff") || !strings.ContainsFunc(text, func(r rune) bool { return r > 0x7F }) {
		t.Skip("this version of the module is saved in another way")
	}
	if got := signerOf(text, verifySignature); got != detection.SignerMicrosoft {
		t.Errorf("signer %q", got)
	}
	if got := signerOf(strings.Replace(text, "\u00b2", "\u00b3", 1), verifySignature); got != "" {
		t.Errorf("another character: signer %q", got)
	}
}

// The event that PowerShell logs when it loads a signed module says who signed it.
func TestARealSignedScriptHasItsSigner(t *testing.T) {
	file := signedModule(t)
	const channel = detection.ScriptBlockChannel
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := Start(ctx, []detection.Query{{Channel: channel, IDs: []int{detection.ScriptBlockID}}}, 0, nil)
	if got := states(w.Take(newHub))[channel]; got != detection.ChannelOK {
		t.Skipf("%s: %s", channel, got)
	}
	load := "Import-Module '" + file + "' -ErrorAction SilentlyContinue"
	if out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-Command", load).CombinedOutput(); err != nil {
		t.Skipf("PowerShell: %v: %s", err, out)
	}
	time.Sleep(2 * time.Second) // the log writes with a delay
	found, others := 0, 0
	for b := w.Take(newHub); len(b.Events) > 0; b = w.Take(newHub) {
		for _, ev := range b.Events {
			switch {
			case strings.EqualFold(ev.Fields["Path"], file) && strings.Contains(ev.Fields[detection.ScriptText], signatureBegin):
				found++
				if ev.Signer != detection.SignerMicrosoft {
					t.Errorf("signer %q", ev.Signer)
				}
			case !strings.Contains(ev.Fields[detection.ScriptText], signatureBegin):
				others++
				if ev.Signer != "" {
					t.Errorf("signer %q of a script without a signature", ev.Signer)
				}
			}
		}
	}
	t.Logf("%d events of the module, %d without a signature", found, others)
	if found == 0 {
		t.Skip("this host does not log script blocks")
	}
}
