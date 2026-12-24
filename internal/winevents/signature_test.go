package winevents

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/psewar/vordr/internal/detection"
)

const signature = "# SIG # Begin signature block\r\n# MIIabc+/0123456789\r\n# Zm9v==\r\n# SIG # End signature block\r\n"

const signedScript = "function Get-Thing { 'a < b & \u00e4' }\r\n\r\n" + signature

// signs is a verifier that knows content alone, and counts what it is asked.
func signs(content string, asked *int) verifier {
	return func(got []byte) string {
		*asked++
		if string(got) == content {
			return detection.SignerMicrosoft
		}
		return ""
	}
}

func signersOf(w *Watcher) []string {
	var out []string
	for _, ev := range w.Take(newHub).Events {
		out = append(out, ev.Signer)
	}
	return out
}

// The signature is checked over the text as the publisher wrote it, line breaks and all, however PowerShell split it and
// in whatever encoding it was saved.
func TestASignedScriptNamesItsSigner(t *testing.T) {
	utf16File := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(signedScript)) {
		utf16File = append(utf16File, byte(u), byte(u>>8))
	}
	for what, file := range map[string]string{
		"UTF-8": signedScript, "UTF-8 with a mark": "\ufeff" + signedScript, "UTF-16": string(utf16File),
		"UTF-8 signed as ANSI": strings.Replace(signedScript, "\u00e4", "\u00c3\u00a4", 1),
	} {
		for _, size := range []int{1, 7, len(signedScript)} {
			asked := 0
			w := newWatcher(nil, 0, newClock().now)
			w.verify = signs(file, &asked)
			read(t, w, split("1", signedScript, size)...)
			if got := signersOf(w); len(got) != 1 || got[0] != detection.SignerMicrosoft {
				t.Errorf("%s in parts of %d: signers %q", what, size, got)
			}
		}
	}
}

// Every character has a reading of its own, so no other text passes for the signed one.
func TestReadAsANSI(t *testing.T) {
	if got := string(readAsANSI("a\r\n\u2014\u00b2\u201d")); got != "a\r\n\u00e2\u20ac\u201d\u00c2\u00b2\u00e2\u20ac\u009d" {
		t.Errorf("read as %q", got)
	}
	seen := map[string]bool{}
	for b := range 256 {
		seen[string(readAsANSI(string([]byte{byte(b)})))] = true
	}
	if len(ansiControls) != 32 || len(seen) != 256 {
		t.Errorf("%d characters for 0x80 to 0x9F, %d readings of 256 bytes", len(ansiControls), len(seen))
	}
}

func TestOnlyAWholeScriptHasASigner(t *testing.T) {
	asked := 0
	clock := newClock()
	w := newWatcher(nil, 0, clock.now)
	w.verify = func([]byte) string { asked++; return detection.SignerMicrosoft }
	parts := split("1", signedScript, 60)
	read(t, w, parts[1:]...)
	read(t, w, split("2", "Get-Date\r\n", 60)...)
	clock.t = clock.t.Add(partWait)
	if got := signersOf(w); len(got) != 2 || got[0]+got[1] != "" || asked != 0 {
		t.Fatalf("signers %q, asked %d times", got, asked)
	}
	w.verify = nil // a system that cannot check
	read(t, w, split("3", signedScript, 60)...)
	if got := signersOf(w); len(got) != 1 || got[0] != "" {
		t.Fatalf("signers %q", got)
	}
}

// The signature covers what stands before it. Whatever a system makes of the rest, the agent takes no script that has
// more there than the signature.
func TestNothingHidesInOrBehindTheSignature(t *testing.T) {
	yes := func([]byte) string { return detection.SignerMicrosoft }
	body := strings.TrimSuffix(signedScript, signature)
	for _, text := range []string{signedScript, strings.ReplaceAll(signedScript, "\r\n", "\n"), strings.TrimSuffix(signedScript, "\r\n")} {
		if signerOf(text, yes) == "" {
			t.Errorf("not signed: %q", text)
		}
	}
	for what, text := range map[string]string{
		"no signature":           body,
		"nothing but one":        signature,
		"a command behind":       signedScript + "Remove-Thing\r\n",
		"a comment behind":       signedScript + "# more\r\n",
		"an empty line behind":   signedScript + "\r\n",
		"a command in it":        body + strings.Replace(signature, "# Zm9v==", "Remove-Thing", 1),
		"a comment in it":        body + strings.Replace(signature, "# Zm9v==", "# Zm9v; Remove-Thing", 1),
		"a line that ends early": body + strings.Replace(signature, "# Zm9v==", "# Zm9v\rRemove-Thing", 1),
		"an empty line in it":    body + strings.Replace(signature, "# Zm9v==", "", 1),
		"two of them":            signedScript + signature,
		"one in the script":      body + signature + body + signature,
		"behind a command":       strings.TrimSuffix(body, "\r\n") + "x " + signature,
		"no end":                 strings.TrimSuffix(signedScript, "# SIG # End signature block\r\n"),
		"no content":             body + "# SIG # Begin signature block\r\n# SIG # End signature block\r\n",
	} {
		if signerOf(text, yes) != "" {
			t.Errorf("signed with %s", what)
		}
	}
}

// A script is checked once, and one that was refused again after a while.
func TestAScriptIsCheckedOnce(t *testing.T) {
	asked := 0
	clock := newClock()
	w := newWatcher(nil, 0, clock.now)
	w.verify = signs(signedScript, &asked)
	run := func(text, want string, times int) {
		t.Helper()
		asked = 0
		read(t, w, split("1", text, 50)...)
		read(t, w, split("2", text, 90)...)
		for _, got := range signersOf(w) {
			if got != want {
				t.Fatalf("signer %q", got)
			}
		}
		if asked != times {
			t.Fatalf("asked %d times, want %d", asked, times)
		}
	}
	const encodings = 4
	other := "Remove-Thing\r\n" + signedScript
	run(signedScript, detection.SignerMicrosoft, 1)
	run(other, "", encodings)
	clock.t = clock.t.Add(refusedFor - time.Second)
	run(signedScript, detection.SignerMicrosoft, 0)
	run(other, "", 0)
	clock.t = clock.t.Add(time.Second)
	run(signedScript, detection.SignerMicrosoft, 0)
	run(other, "", encodings)
}

func TestChecksAreBounded(t *testing.T) {
	asked := 0
	w := newWatcher(nil, 0, newClock().now)
	w.verify = func([]byte) string { asked++; return detection.SignerMicrosoft }
	const more = 5
	for i := range maxChecks + more {
		read(t, w, split(fmt.Sprint(i), fmt.Sprint(i, "\r\n", signature), 1000)...)
	}
	signed := 0
	for _, s := range signersOf(w) {
		if s != "" {
			signed++
		}
	}
	if asked != maxChecks || signed != maxChecks || len(w.unchecked) != 0 {
		t.Fatalf("asked %d times, %d signed, %d still wait", asked, signed, len(w.unchecked))
	}
	for i := range maxVerdicts {
		w.verdicts[fmt.Sprint(i)] = verdict{}
	}
	read(t, w, split("x", signedScript, 1000)...)
	if got := signersOf(w); len(got) != 1 || got[0] == "" || len(w.verdicts) != 1 {
		t.Fatalf("signers %q, %d remembered", got, len(w.verdicts))
	}
}

// While the system checks a script, events go on arriving; a check that does not come back ends the checking, not the
// reading.
func TestACheckDoesNotHoldUpTheEvents(t *testing.T) {
	before := checkWait
	checkWait = 200 * time.Millisecond
	defer func() { checkWait = before }()
	w := newWatcher(nil, 0, newClock().now)
	hang := make(chan struct{})
	defer close(hang)
	w.verify = func(content []byte) string {
		if bytes.Contains(content, []byte("hangs")) {
			<-hang
		}
		w.add(detection.Event{Channel: "System", ID: 7045}, nil) // needs the lock
		return detection.SignerMicrosoft
	}
	read(t, w, split("1", signedScript, 1000)...)
	if got := signersOf(w); len(got) != 2 || got[0] != detection.SignerMicrosoft || got[1] != "" {
		t.Fatalf("signers %q", got)
	}
	read(t, w, split("2", "'hangs'\r\n"+signature, 1000)...)
	read(t, w, split("3", "'later'\r\n"+signature, 1000)...)
	if got := signersOf(w); len(got) != 2 || got[0]+got[1] != "" {
		t.Fatalf("signers %q", got)
	}
	read(t, w, split("4", signedScript, 1000)...)
	if got := signersOf(w); len(got) != 1 || got[0] != detection.SignerMicrosoft { // known from before
		t.Fatalf("signers %q", got)
	}
}
