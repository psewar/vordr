//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/psewar/vordr/internal/protocol"
)

// The supervisor (ADR-0273): in a container there is no systemd to start the agent again after its self-update, to
// put the guard's process somewhere or to reap what ends. vordr-agent supervise is the container's first process and
// does these three things for the binary at Exe, which lives in the state volume so that a self-update can replace
// it. It knows nothing of releases, the hub or signatures: the agent and its update guard do that as on any host.

// SupervisorEnv names the supervisor's process id in the agent's environment. The agent takes it as "runs under the
// supervisor" only while it is its parent's (Supervised); the update guard, which outlives the agent, signals it.
const SupervisorEnv = "VORDR_SUPERVISOR"

// restartSignal: the update guard asks the supervisor to end the agent and start the binary now in place.
const restartSignal = syscall.SIGUSR1

// Supervisor runs one agent binary and starts it again after it ends.
type Supervisor struct {
	Image        string   // the image's own binary: the one supervise runs from
	ImageVersion string   // its version
	Exe          string   // the binary in the state volume that runs
	Args         []string // the agent's arguments: run --config ...
	Delay        time.Duration
	Log          *log.Logger
	// VersionOf: what "<path> version" says, and whether it said anything.
	VersionOf func(path string) (string, versionAnswer)
	// placed: Place put the image's binary at Exe.
	placed bool
}

// NewSupervisor returns the supervisor for exe with the image's binary and version, or why not: exe must be an
// absolute path in a folder that is not the image's own, and args must run the agent.
func NewSupervisor(exe, imageVersion string, args []string, logger *log.Logger) (*Supervisor, string) {
	image, err := os.Executable()
	if err == nil {
		image, err = filepath.EvalSymlinks(image)
	}
	switch {
	case err != nil:
		return nil, "own binary not found: " + err.Error()
	case !filepath.IsAbs(exe) || filepath.Clean(exe) != exe:
		return nil, "--exe must be an absolute, clean path in the state volume, e.g. /var/lib/vordr-agent/bin/vordr-agent"
	case filepath.Dir(exe) == filepath.Dir(image):
		return nil, "--exe must not be in the folder of the image's binary " + filepath.Dir(image) +
			": the self-update replaces it there"
	case len(args) == 0 || args[0] != "run":
		return nil, "the arguments after -- must run the agent: -- run --config <agent.yaml>"
	}
	return &Supervisor{Image: image, ImageVersion: imageVersion, Exe: exe, Args: args, Delay: 5 * time.Second,
		Log: logger, VersionOf: binaryVersion}, ""
}

// versionAnswer is what asking a binary for its version gave.
type versionAnswer int

const (
	versionSaid   versionAnswer = iota // it said its version
	versionNone                        // it ran and said none, or cannot be executed at all
	versionUnsure                      // it did not answer in time, or the system could not start it just now
)

// How a binary is asked: versionAttempts times while the answer is unsure, versionTimeout each. A NAS that starts is
// busy, and its slowness says nothing about the binary.
const (
	versionAttempts = 3
	versionTimeout  = 30 * time.Second
)

// binaryVersion asks a binary for its version, as the self-update's smoke test does.
func binaryVersion(path string) (string, versionAnswer) { return askVersion(path, versionTimeout) }

func askVersion(path string, timeout time.Duration) (string, versionAnswer) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.WaitDelay = time.Second // a child of it that keeps the output open does not hold this up
	out, err := cmd.Output()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return "", versionUnsure
	case errors.As(err, &exit):
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL {
			return "", versionUnsure // ended from outside, as for want of memory
		}
		return "", versionNone
	case errors.Is(err, syscall.ENOEXEC), errors.Is(err, os.ErrPermission), errors.Is(err, os.ErrNotExist),
		errors.Is(err, syscall.ELIBBAD):
		return "", versionNone
	case err != nil:
		return "", versionUnsure
	}
	v := strings.TrimSpace(string(out))
	if !protocol.ValidVersion(v) {
		return "", versionNone
	}
	return v, versionSaid
}

// Place puts the image's binary at Exe when none is there, when the one there does not say its version, when the
// image's is a newer release, or when the one there is a hand build (not X.Y.Z) and the image's is another version. A
// newer release in place, from a self-update, stays: a rebuilt image with an older release does not take the agent
// back, and a hand build in the image does not replace a release. One that does not answer in time stays as well: it
// may be that newer release on a busy device. A hand build in place came from an image - a
// self-update installs releases only - so another image is the operator's choice. It returns what it did.
func (s *Supervisor) Place() (string, error) {
	if err := os.MkdirAll(filepath.Dir(s.Exe), 0o755); err != nil {
		return "", err
	}
	in, err := os.Lstat(s.Exe)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "placed " + s.ImageVersion + " (none in place)", s.copyImage()
	case err != nil:
		return "", err
	case !in.Mode().IsRegular():
		return "", fmt.Errorf("%s is not a regular file", s.Exe)
	}
	have, answer := s.VersionOf(s.Exe)
	for n := 1; answer == versionUnsure && n < versionAttempts; n++ {
		have, answer = s.VersionOf(s.Exe)
	}
	switch {
	case answer == versionUnsure:
		return "kept the binary in place, which did not answer for its version (image: " + s.ImageVersion +
			"); remove it to take the image's", nil
	case answer == versionNone:
		return "placed " + s.ImageVersion + " (the binary in place does not say its version)", s.copyImage()
	case protocol.NewerRelease(s.ImageVersion, have), !protocol.IsRelease(have) && have != s.ImageVersion:
		return "placed " + s.ImageVersion + " (in place: " + have + ")", s.copyImage()
	}
	return "kept " + have + " (image: " + s.ImageVersion + ")", nil
}

// copyImage copies the image's binary next to Exe and renames it into place: a start never finds half a binary.
func (s *Supervisor) copyImage() error {
	src, err := os.Open(s.Image)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(s.Exe), ".vordr-agent-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // gone after the rename; left only if something failed
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.Exe); err != nil {
		return err
	}
	s.placed = true
	return nil
}

// ResumeGuard starts the update guard again for an update that was not settled when the container stopped: the guard
// the agent started ended with the container (ADR-0273). It runs from the image's binary, not from the new one it
// watches, and has its whole window again. Nothing to do when no update is pending, when there is no previous binary
// to go back to, or when Place put the image's binary in place of the new one. It returns the job it watches, or "".
func (s *Supervisor) ResumeGuard(cfgPath, stateDir string) (string, error) {
	if s.placed {
		return "", nil
	}
	if _, err := os.Stat(s.Exe + ".old"); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	raw, err := os.ReadFile(markerFile(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var m updateMarker
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("update marker: %w", err) // the agent removes it at its start
	}
	if m.JobID == "" {
		return "", errors.New("update marker names no job")
	}
	cmd := guardCommand(s.Image, s.Exe, cfgPath, m.JobID)
	cmd.Env = append(os.Environ(), SupervisorEnv+"="+strconv.Itoa(os.Getpid()))
	if err := cmd.Start(); err != nil {
		return "", err
	}
	return m.JobID, cmd.Process.Release() // reaped by reap
}

// Run starts the binary at Exe and starts it again Delay after it ends, until ctx ends: then it passes SIGTERM on and
// waits for the agent. It reaps every child that ends - also the update guard, once the agent that started it has
// gone - so that no zombie is left. It returns the agent's last exit code.
//
// The process becomes a child subreaper, so that orphans come to it also where it is not the first process (an init
// of the engine in front of it).
func (s *Supervisor) Run(ctx context.Context) int {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		s.Log.Printf("child subreaper: %v - orphans go to the first process", err)
	}
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGCHLD, restartSignal)
	defer signal.Stop(signals)
	env := append(os.Environ(), SupervisorEnv+"="+strconv.Itoa(os.Getpid()))
	code := 0
	for {
		pid, err := s.start(env)
		if err != nil {
			s.Log.Printf("start %s: %v", s.Exe, err)
		}
		if err == nil {
			code = s.wait(ctx, pid, signals)
			s.Log.Printf("agent ended (%d)", code)
		}
		if ctx.Err() != nil {
			return code
		}
		// The delay also takes the guard's request: it ends the agent, and the agent is not running now anyway.
		if !s.pause(ctx, signals) {
			return code
		}
	}
}

func (s *Supervisor) start(env []string) (int, error) {
	p, err := os.StartProcess(s.Exe, append([]string{s.Exe}, s.Args...), &os.ProcAttr{Env: env,
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
	if err != nil {
		return 0, err
	}
	pid := p.Pid
	_ = p.Release() // reaped by reap, not by os.Process: one wait4(-1) for every child
	return pid, nil
}

// wait waits until the agent pid ends and returns its exit code. ctx ending passes SIGTERM on; the guard's request
// ends the agent with SIGKILL, as a crash would.
func (s *Supervisor) wait(ctx context.Context, pid int, signals <-chan os.Signal) int {
	stop := ctx.Done()
	for {
		if code, ended := s.reap(pid); ended {
			return code
		}
		select {
		case <-stop:
			stop = nil // once
			_ = syscall.Kill(pid, syscall.SIGTERM)
		case sig := <-signals:
			if sig == restartSignal {
				s.Log.Printf("the update guard asks for a restart: ending the agent (%d)", pid)
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		case <-time.After(time.Second): // a SIGCHLD that came before Notify, or merged with another
		}
	}
}

// reap collects every child that has ended; ended reports whether pid was among them, with its exit code.
func (s *Supervisor) reap(pid int) (code int, ended bool) {
	for {
		var ws unix.WaitStatus
		got, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
		if err != nil || got <= 0 {
			return code, ended // ECHILD: no child left; 0: none has ended
		}
		if got != pid {
			continue // the update guard or an orphan of the agent
		}
		ended = true
		switch {
		case ws.Exited():
			code = ws.ExitStatus()
		case ws.Signaled():
			code = 128 + int(ws.Signal())
		}
	}
}

// pause waits Delay before the next start, reaping meanwhile; false when ctx ended.
func (s *Supervisor) pause(ctx context.Context, signals <-chan os.Signal) bool {
	t := time.NewTimer(s.Delay)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		case <-signals:
			s.reap(0)
		}
	}
}

// Supervised reports whether this process runs under vordr-agent supervise: the supervisor's id is in the
// environment and is this process's parent. The update guard, reparented to the supervisor, is supervised too.
func Supervised() bool {
	pid, ok := supervisorPid()
	return ok && os.Getppid() == pid
}

func supervisorPid() (int, bool) {
	pid, err := strconv.Atoi(os.Getenv(SupervisorEnv))
	return pid, err == nil && pid > 0
}

// AskSupervisorToRestart is the update guard's restart under the supervisor: it ends the agent, and the supervisor
// starts the binary now in place. false: no supervisor named in the environment.
func AskSupervisorToRestart() (bool, error) {
	pid, ok := supervisorPid()
	if !ok {
		return false, nil
	}
	return true, syscall.Kill(pid, restartSignal)
}
