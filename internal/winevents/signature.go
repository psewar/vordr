package winevents

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// A signed PowerShell script carries the signature of its publisher as comments at its end, and the event logs the whole
// text: the agent can tell from the event alone that the script is what the publisher signed, whatever has become of the
// file since (ADR-0268). A script signed by a catalog has nothing in its text and stays without a signer.

const (
	signatureBegin = "# SIG # Begin signature block"
	// maxChecks bounds the scripts checked for one Take, and those that wait for it. What comes beyond goes without a
	// signer, so scripts that only look signed cannot keep the agent busy.
	maxChecks = 50
	// maxVerdicts bounds the scripts whose signer is remembered.
	maxVerdicts = 1000
	// refusedFor: a refusal can come from a system that is still starting, so it is not for ever.
	refusedFor = time.Hour
)

// checkWait is how long the system may take for one script. Then the watcher checks no more until the agent starts again:
// the reading of the events must not wait for it. A variable for the tests.
var checkWait = 10 * time.Second

// verifier says which publisher signed the content of a script, a detection.Signer... code, or "" for none it knows.
type verifier func(content []byte) string

type unchecked struct{ script, raw string }

type verdict struct {
	signer string
	at     time.Time
}

// askSigner remembers a script for the next Take to check. The caller holds w.mu.
func (w *Watcher) askSigner(script, raw string) {
	if w.verify == nil || len(w.unchecked) >= maxChecks || !strings.Contains(raw, signatureBegin) {
		return
	}
	if v, ok := w.verdicts[script]; ok && (v.signer != "" || w.now().Sub(v.at) < refusedFor) {
		return
	}
	for _, u := range w.unchecked {
		if u.script == script {
			return
		}
	}
	w.unchecked = append(w.unchecked, unchecked{script, raw})
}

// checkSigners checks the scripts that wait, one after the other. The caller holds w.mu, which is free while the system
// checks: events go on arriving, also further scripts to check.
func (w *Watcher) checkSigners() {
	for n := 0; n < maxChecks && w.verify != nil && len(w.unchecked) > 0; n++ {
		u, verify := w.unchecked[0], w.verify
		w.unchecked = w.unchecked[1:]
		w.mu.Unlock()
		done := make(chan string, 1)
		go func() { done <- signerOf(exactText(u.raw), verify) }()
		signer, answered := "", true
		select {
		case signer = <-done:
		case <-time.After(checkWait):
			answered = false
		}
		w.mu.Lock()
		if !answered {
			w.verify = nil
			break
		}
		if len(w.verdicts) >= maxVerdicts {
			clear(w.verdicts)
		}
		w.verdicts[u.script] = verdict{signer, w.now()}
	}
	w.unchecked = nil
}

// exactText is the text as Windows logged it. A parser of XML gives every line break as \n, but the signature covers the
// \r as well.
func exactText(raw string) string { return textOf(strings.ReplaceAll(raw, "\r", "&#xD;")) }

// signerOf is the publisher that signed text, "" when nobody the verifier knows did. The signature covers the bytes of
// the file and the event has only its characters, so it tries the encodings a script is saved in.
func signerOf(text string, verify verifier) string {
	if !isSigned(text) {
		return ""
	}
	for _, encode := range []func(string) []byte{
		func(s string) []byte { return []byte(s) },
		func(s string) []byte { return append([]byte{0xEF, 0xBB, 0xBF}, s...) },
		utf16WithMark,
		readAsANSI,
	} {
		if signer := verify(encode(text)); signer != "" {
			return signer
		}
	}
	return ""
}

// ansiControls are the characters of the Windows code page 1252 for the bytes 0x80 to 0x9F; from 0xA0 on it is Latin-1.
var ansiControls = []rune("€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ")

// readAsANSI is for a file in UTF-8 without a mark: Windows reads it in the ANSI code page when it is signed, and so the
// signature covers "Ã¤" where PowerShell 7 ran and logged "ä". Each text has one such reading and no other text shares it,
// so what is signed is still the file that holds exactly this text.
func readAsANSI(s string) []byte {
	out := make([]rune, 0, len(s))
	for _, b := range []byte(s) {
		if b >= 0x80 && b < 0xA0 {
			out = append(out, ansiControls[b-0x80])
		} else {
			out = append(out, rune(b))
		}
	}
	return []byte(string(out))
}

func utf16WithMark(s string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// signatureBlock is the whole of a signature as PowerShell writes it.
var signatureBlock = regexp.MustCompile(`^` + signatureBegin + `\r?\n(?:# [A-Za-z0-9+/=]*\r?\n)+# SIG # End signature block(?:\r?\n)?$`)

// isSigned says whether text ends with one signature and holds no other. The signature covers what stands before it: so
// nothing in or behind it may be more than a comment, whatever the system makes of it.
func isSigned(text string) bool {
	i := strings.Index(text, signatureBegin)
	return i > 0 && text[i-1] == '\n' && signatureBlock.MatchString(text[i:])
}
