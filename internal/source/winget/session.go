package winget

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/source"
)

// MSIX updates in the session of the signed-in user (ADR-0276): Windows registers an MSIX package for a user and never
// for LocalSystem, so the service has winget list and upgrade them there, with that user's rights.
//
// The user controls the process that answers. Its answer is therefore bounded in time and size, only what has the
// form of a package counts, and it only ever decides what is upgraded in that same session. Nothing in it reaches a
// command the service runs as LocalSystem.

// Session is one signed-in user in whose session the service may run winget.
type Session struct {
	Lines LineRunner
	Close func()
}

// Fact winget_user_session: what became of the question in the users' sessions. Absent where agent.yaml does not
// allow it (install.msix_in_user_session).
const (
	FactUserSession = "winget_user_session"

	SessionNone     = "none"      // nobody is signed in
	SessionAnswered = "answered"  // every session gave a usable answer
	SessionNoAnswer = "no_answer" // at least one session gave none, e.g. winget is not set up for that user
)

const (
	sessionListTimeout = 3 * time.Minute // for all sessions together
	maxSessionPackages = 64              // taken from one session
	maxSessionOutput   = 1 << 20         // bytes read from a process in a session, then it is ended
	sessionWaitDelay   = 5 * time.Second // for what still holds the output after the process ended
)

// sessionVersion: what a version in a session's answer looks like; an MSIX package always has an exact one.
var sessionVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)

// sessionPackage is one MSIX update found in a session.
type sessionPackage struct{ ID, Installed, Available, Source string }

// inSession is one session with the updates found in it.
type inSession struct {
	Session
	Packages []sessionPackage
	Held     []string // of the held ids, the ones installed there
}

// mayUseSessions: only the service needs the users' sessions, and only agent.yaml allows them.
func (w *Winget) mayUseSessions() bool { return w.System && w.Sessions != nil }

// askSessions asks winget in the session of every signed-in user for its MSIX updates. own holds the ids the service
// installs itself, in lower case: they are left out, so no package has two ways. A package two users have appears in
// both sessions. The caller closes the sessions.
func (w *Winget) askSessions(ctx context.Context, own map[string]bool) ([]inSession, string) {
	sessions := w.Sessions()
	if len(sessions) == 0 {
		return nil, SessionNone
	}
	ctx, cancel := context.WithTimeout(ctx, sessionListTimeout)
	defer cancel()
	state := SessionAnswered
	out := make([]inSession, 0, len(sessions))
	for _, s := range sessions {
		in := inSession{Session: s}
		l, ok := w.listIn(ctx, s)
		if !ok {
			state = SessionNoAnswer
		}
		for _, p := range l.Packages {
			if len(in.Packages) == maxSessionPackages {
				break
			}
			if !p.MSIX || p.Beside != "" || !IDPattern.MatchString(p.ID) || own[strings.ToLower(p.ID)] ||
				unknownVersion(p.Installed) || !sessionVersion.MatchString(p.Installed) || !sessionVersion.MatchString(p.Available) ||
				slices.ContainsFunc(in.Packages, func(have sessionPackage) bool { return strings.EqualFold(have.ID, p.ID) }) {
				continue
			}
			sp := sessionPackage{ID: p.ID, Installed: p.Installed, Available: p.Available}
			if p.Source == "winget" || p.Source == "msstore" { // the two sources winget comes with
				sp.Source = p.Source
			}
			in.Packages = append(in.Packages, sp)
		}
		for id := range w.Held {
			if slices.ContainsFunc(l.HeldInstalled, func(have string) bool { return strings.EqualFold(have, id) }) {
				in.Held = append(in.Held, id)
			}
		}
		out = append(out, in)
	}
	return out, state
}

// listIn runs the list script in a session; false without a usable answer.
func (w *Winget) listIn(ctx context.Context, s Session) (listed, bool) {
	var l listed
	res := s.Lines.Lines(ctx, func(string) {}, w.PowerShell, w.args(withHeld(w.heldIDs()))...)
	if !res.Ran() || res.ExitCode != 0 || json.Unmarshal([]byte(lastLine(res.Stdout)), &l) != nil || l.Status != "ok" {
		return listed{}, false
	}
	return l, true
}

func closeSessions(sessions []inSession) {
	for _, s := range sessions {
		s.Close()
	}
}

// addSessions puts the MSIX updates of the users' sessions into the report. msix: what the service's own list has as
// MSIX packages; the ones a session can update are no longer named as out of reach. It returns the rest of msix and
// the held ids a session has installed.
func (w *Winget) addSessions(ctx context.Context, rep *source.Report, own map[string]bool, msix []string) (rest, held []string) {
	sessions, state := w.askSessions(ctx, own)
	defer closeSessions(sessions)
	rep.Facts[FactUserSession] = state
	seen := map[string]bool{}
	for _, s := range sessions {
		held = append(held, s.Held...)
		for _, p := range s.Packages {
			if seen[strings.ToLower(p.ID)] {
				continue
			}
			seen[strings.ToLower(p.ID)] = true
			w.addPackage(rep, p.ID, p.Installed, p.Available, p.Source)
		}
	}
	return slices.DeleteFunc(msix, func(id string) bool { return seen[strings.ToLower(id)] }), held
}

// sessionLines runs a command in a user's session. Unlike execLines it never waits for more than the user's process
// is entitled to: ctx ends it, too much output ends it, and what it leaves behind holding the output does not keep
// the agent waiting.
type sessionLines struct {
	prepare func(*exec.Cmd) // puts the command into the session
}

func (s sessionLines) Lines(ctx context.Context, onLine func(line string), name string, args ...string) runner.Result {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = sessionWaitDelay
	s.prepare(cmd)
	out, errOut := &boundedLines{onLine: onLine, tooMuch: cancel}, &boundedLines{tooMuch: cancel}
	cmd.Stdout, cmd.Stderr = out, errOut
	err := cmd.Run()
	res := runner.Result{Stdout: out.finish(), Stderr: errOut.finish()}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case ctx.Err() == nil && errors.As(err, &exitErr) && exitErr.ExitCode() >= 0:
		res.ExitCode = exitErr.ExitCode()
	default:
		res.Err = err
	}
	return res
}

// boundedLines keeps up to maxSessionOutput bytes and hands on each whole line. Beyond that it asks for the end of the
// process and takes the rest without keeping it.
type boundedLines struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	next    int // start of the line not handed on yet
	closed  bool
	onLine  func(string)
	tooMuch func()
}

func (b *boundedLines) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return len(p), nil
	}
	if b.buf.Len()+len(p) > maxSessionOutput {
		b.closed = true
		b.tooMuch()
		return len(p), nil
	}
	b.buf.Write(p)
	for b.onLine != nil {
		i := bytes.IndexByte(b.buf.Bytes()[b.next:], '\n')
		if i < 0 {
			break
		}
		line := string(b.buf.Bytes()[b.next : b.next+i])
		b.next += i + 1
		b.onLine(strings.TrimSuffix(line, "\r"))
	}
	return len(p), nil
}

// finish returns what was kept and takes nothing more, also from a writer that is still at it.
func (b *boundedLines) finish() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	return b.buf.Bytes()
}
