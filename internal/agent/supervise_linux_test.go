//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
	"testing"
	"time"
)

// fakeBinary writes a shell script that answers "version" with v and otherwise runs body.
func fakeBinary(t *testing.T, path, v, body string) {
	t.Helper()
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = version ]; then echo %s; exit 0; fi\n%s\n", v, body)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// versionAt: the version the binary at path says, "" for none.
func versionAt(path string) string {
	v, _ := binaryVersion(path)
	return v
}

func testSupervisor(t *testing.T, imageVersion string) *Supervisor {
	t.Helper()
	dir := t.TempDir()
	image := filepath.Join(dir, "image", "vordr-agent")
	if err := os.MkdirAll(filepath.Dir(image), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBinary(t, image, imageVersion, "exit 0")
	return &Supervisor{Image: image, ImageVersion: imageVersion, Exe: filepath.Join(dir, "state", "bin", "vordr-agent"),
		Args: []string{"run"}, Delay: 50 * time.Millisecond, Log: log.New(io.Discard, "", 0), VersionOf: binaryVersion}
}

// The image's binary goes into the state volume when none is there, when the one there does not answer, or when the
// image's is newer; a newer one from a self-update stays (ADR-0273).
func TestSupervisorPlacesTheBinary(t *testing.T) {
	s := testSupervisor(t, "0.70.0")
	if did, err := s.Place(); err != nil || !strings.HasPrefix(did, "placed 0.70.0") || versionAt(s.Exe) != "0.70.0" {
		t.Fatalf("none in place: %q %v, now %q", did, err, versionAt(s.Exe))
	}
	for name, tc := range map[string]struct {
		inPlace, want string
		placed        bool
	}{
		"older":      {"0.69.3", "0.70.0", true},
		"newer":      {"0.71.0", "0.71.0", false},
		"same":       {"0.70.0", "0.70.0", false},
		"no version": {"not-a-version!", "0.70.0", true},
	} {
		t.Run(name, func(t *testing.T) {
			fakeBinary(t, s.Exe, tc.inPlace, "exit 0")
			did, err := s.Place()
			if err != nil || strings.HasPrefix(did, "placed") != tc.placed || versionAt(s.Exe) != tc.want {
				t.Fatalf("%q %v, now %q", did, err, versionAt(s.Exe))
			}
		})
	}
	// A hand build in the image (not X.Y.Z) never replaces a release in place; a hand build in place gives way to an
	// image of another version, a release or another hand build.
	hand := testSupervisor(t, "0.0.0-pr")
	_ = os.MkdirAll(filepath.Dir(hand.Exe), 0o755)
	fakeBinary(t, hand.Exe, "0.69.0", "exit 0")
	if did, _ := hand.Place(); !strings.HasPrefix(did, "kept 0.69.0") {
		t.Errorf("hand build in the image: %q", did)
	}
	for _, image := range []string{"0.70.0", "0.0.0-pr2"} {
		s := testSupervisor(t, image)
		_ = os.MkdirAll(filepath.Dir(s.Exe), 0o755)
		fakeBinary(t, s.Exe, "0.0.0-pr", "exit 0")
		if did, _ := s.Place(); !strings.HasPrefix(did, "placed "+image) {
			t.Errorf("hand build in place, image %s: %q", image, did)
		}
	}
	same := testSupervisor(t, "0.0.0-pr")
	_ = os.MkdirAll(filepath.Dir(same.Exe), 0o755)
	fakeBinary(t, same.Exe, "0.0.0-pr", "exit 0")
	if did, _ := same.Place(); !strings.HasPrefix(did, "kept 0.0.0-pr") {
		t.Errorf("the same hand build: %q", did)
	}
	dirAt := testSupervisor(t, "0.70.0")
	_ = os.MkdirAll(dirAt.Exe, 0o755)
	if _, err := dirAt.Place(); err == nil {
		t.Error("a folder at --exe was replaced")
	}
}

func TestNewSupervisorRefuses(t *testing.T) {
	image, _ := os.Executable()
	image, _ = filepath.EvalSymlinks(image)
	for name, tc := range map[string]struct {
		exe  string
		args []string
	}{
		"relative":     {"state/bin/vordr-agent", []string{"run"}},
		"unclean":      {"/var/lib/vordr-agent/../bin/vordr-agent", []string{"run"}},
		"image folder": {filepath.Join(filepath.Dir(image), "vordr-agent"), []string{"run"}},
		"no args":      {"/var/lib/vordr-agent/bin/vordr-agent", nil},
		"not run":      {"/var/lib/vordr-agent/bin/vordr-agent", []string{"check"}},
	} {
		if s, why := NewSupervisor(tc.exe, "0.70.0", tc.args, nil); s != nil || why == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if s, why := NewSupervisor("/var/lib/vordr-agent/bin/vordr-agent", "0.70.0", []string{"run", "--config", "/c"},
		nil); s == nil {
		t.Errorf("refused: %s", why)
	}
}

// supervisorHelper is the supervisor's process in TestSupervisorRuns: wait4(-1) would reap the children of other tests.
const supervisorHelper = "VORDR_TEST_SUPERVISOR_EXE"

func TestSupervisorHelperProcess(t *testing.T) {
	exe := os.Getenv(supervisorHelper)
	if exe == "" {
		t.Skip("the supervisor's process of TestSupervisorRuns")
	}
	s := &Supervisor{Exe: exe, Args: []string{"run"}, Delay: 100 * time.Millisecond, Log: log.New(os.Stderr, "", 0)}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	os.Exit(s.Run(ctx))
}

// The supervisor starts the agent again after it ends, ends it for the update guard, reaps orphans and passes a stop
// on (ADR-0273).
func TestSupervisorRuns(t *testing.T) {
	dir := t.TempDir()
	logf, exe := filepath.Join(dir, "log"), filepath.Join(dir, "vordr-agent")
	// Start 1 ends at once; every later one leaves an orphan, then waits and says when it is told to stop.
	fakeBinary(t, exe, "0.70.0", fmt.Sprintf(`echo "start $VORDR_SUPERVISOR $1" >> %[1]s
n=$(grep -c start %[1]s)
[ "$n" -eq 1 ] && exit 3
( sleep 0.2 & )
trap 'echo term >> %[1]s; exit 0' TERM
while :; do sleep 0.1; done`, logf))
	cmd := exec.Command(os.Args[0], "-test.run=^TestSupervisorHelperProcess$")
	cmd.Env = append(os.Environ(), supervisorHelper+"="+exe)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	starts := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			raw, _ := os.ReadFile(logf)
			if strings.Count(string(raw), "start ") >= n {
				return
			}
		}
		raw, _ := os.ReadFile(logf)
		t.Fatalf("not %d starts: %s", n, raw)
	}
	starts(2) // the first ended, the supervisor started it again
	raw, _ := os.ReadFile(logf)
	if want := fmt.Sprintf("start %d run\n", cmd.Process.Pid); !strings.HasPrefix(string(raw), want) {
		t.Errorf("the agent's environment and arguments: %q, want %q first", raw, want)
	}
	// The update guard's restart (AskSupervisorToRestart): the agent ends, the binary in place starts again.
	t.Setenv(SupervisorEnv, strconv.Itoa(cmd.Process.Pid))
	if asked, err := AskSupervisorToRestart(); !asked || err != nil {
		t.Fatalf("asked %v: %v", asked, err)
	}
	starts(3)
	time.Sleep(500 * time.Millisecond) // the orphans of starts 2 and 3 have ended
	if z := zombies(t, cmd.Process.Pid); len(z) > 0 {
		t.Errorf("not reaped: %v", z)
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("supervisor ended: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the supervisor did not stop")
	}
	if raw, _ := os.ReadFile(logf); !strings.HasSuffix(string(raw), "term\n") || strings.Count(string(raw), "start ") != 3 {
		t.Errorf("stop not passed on, or started again after it: %s", raw)
	}
}

// zombies: the children of pid that have ended and were not reaped.
func zombies(t *testing.T, pid int) []string {
	t.Helper()
	stats, _ := filepath.Glob("/proc/[0-9]*/stat")
	var out []string
	for _, p := range stats {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s := string(raw)
		fields := strings.Fields(s[strings.LastIndexByte(s, ')')+1:]) // state, ppid, ...
		if len(fields) > 1 && fields[0] == "Z" && fields[1] == strconv.Itoa(pid) {
			out = append(out, s[:strings.LastIndexByte(s, ')')+1])
		}
	}
	return out
}

// Supervised only while the supervisor named in the environment is the parent.
func TestSupervised(t *testing.T) {
	t.Setenv(SupervisorEnv, "")
	if Supervised() {
		t.Error("no supervisor in the environment")
	}
	t.Setenv(SupervisorEnv, strconv.Itoa(os.Getppid()))
	if !Supervised() {
		t.Error("the parent is the supervisor")
	}
	t.Setenv(SupervisorEnv, strconv.Itoa(os.Getpid()))
	if Supervised() {
		t.Error("another process named as the supervisor")
	}
	t.Setenv(SupervisorEnv, "")
	if asked, _ := AskSupervisorToRestart(); asked {
		t.Error("no supervisor named, yet asked")
	}
}

// An instance on its device updates itself only under the supervisor: as a systemd instance it would replace the
// binary of the host's agent (ADR-0273). Under the supervisor neither root nor systemd-run is asked for.
func TestInstanceSelfUpdateNeedsTheSupervisor(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	cfg := parsePolicy(t, "target: {driver: synology-dsm-files, root: "+t.TempDir()+"}\n"+
		"agent_update: {enabled: true, public_key: \""+base64.StdEncoding.EncodeToString(pub)+"\"}")
	t.Setenv(SupervisorEnv, "")
	if u, why := NewSelfUpdate(cfg, "agent.yaml"); u != nil || !strings.Contains(why, "supervise") {
		t.Errorf("outside the supervisor: %v %q", u, why)
	}
	t.Setenv(SupervisorEnv, strconv.Itoa(os.Getppid()))
	if why := selfUpdatePlatform(); why != "" {
		t.Errorf("under the supervisor: %q", why)
	}
	if _, why := NewSelfUpdate(cfg, "agent.yaml"); strings.Contains(why, "supervise") || strings.Contains(why, "root") ||
		strings.Contains(why, "systemd-run") {
		t.Errorf("under the supervisor: %q", why)
	}
}

// A binary that does not answer in time, or that the system cannot start just now, is asked again and stays: it may
// be a newer release on a busy device. One that ran and said no version, or cannot run at all, gives way (ADR-0273).
func TestSupervisorKeepsABinaryThatDoesNotAnswer(t *testing.T) {
	s := testSupervisor(t, "0.70.0")
	_ = os.MkdirAll(filepath.Dir(s.Exe), 0o755)
	fakeBinary(t, s.Exe, "0.75.0", "exit 0")
	asked, late := 0, 100
	s.VersionOf = func(path string) (string, versionAnswer) {
		if asked++; asked <= late {
			return "", versionUnsure
		}
		return binaryVersion(path)
	}
	if did, err := s.Place(); err != nil || !strings.HasPrefix(did, "kept") || asked != versionAttempts || versionAt(s.Exe) != "0.75.0" {
		t.Fatalf("no answer: %q %v, asked %d", did, err, asked)
	}
	asked, late = 0, 1
	if did, _ := s.Place(); !strings.HasPrefix(did, "kept 0.75.0") || asked != 2 {
		t.Fatalf("answers the second time: %q, asked %d", did, asked)
	}
	for name, tc := range map[string]struct {
		script string
		want   versionAnswer
	}{
		"slow":        {"#!/bin/sh\nsleep 20\n", versionUnsure},
		"killed":      {"#!/bin/sh\nkill -9 $$\n", versionUnsure},
		"fails":       {"#!/bin/sh\nexit 1\n", versionNone},
		"no program":  {"\x7fELF cut short", versionNone},
		"no runnable": {"#!/no/such/interpreter\n", versionNone},
	} {
		path := filepath.Join(t.TempDir(), "vordr-agent")
		if err := os.WriteFile(path, []byte(tc.script), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, got := askVersion(path, time.Second); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
}

// The guard ends with the container: the supervisor starts it again, from the image's binary, for an update still
// pending - and only then.
func TestSupervisorResumesTheGuard(t *testing.T) {
	s := testSupervisor(t, "0.70.0")
	state, ran := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	fakeBinary(t, s.Image, "0.70.0", `echo "$VORDR_SUPERVISOR $@" > `+ran+`.tmp; mv `+ran+`.tmp `+ran)
	_ = os.MkdirAll(filepath.Dir(s.Exe), 0o755)
	fakeBinary(t, s.Exe, "0.75.0", "exit 0")
	resume := func(want string) {
		t.Helper()
		if job, err := s.ResumeGuard("/c/agent.yaml", state); err != nil || job != want {
			t.Fatalf("%q %v, want %q", job, err, want)
		}
	}
	resume("") // no update pending
	if err := writeJSON(markerFile(state), updateMarker{JobID: "j1", From: "0.74.0", To: "0.75.0"}); err != nil {
		t.Fatal(err)
	}
	resume("") // no previous binary to go back to
	fakeBinary(t, s.Exe+".old", "0.74.0", "exit 0")
	s.placed = true
	resume("") // the image's binary runs, not the new one
	s.placed = false
	resume("j1")
	want := fmt.Sprintf("%d update-guard --config /c/agent.yaml --job j1 --exe %s\n", os.Getpid(), s.Exe)
	var raw []byte
	for deadline := time.Now().Add(10 * time.Second); len(raw) == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		raw, _ = os.ReadFile(ran)
	}
	if string(raw) != want {
		t.Errorf("guard: %q, want %q", raw, want)
	}
	if err := os.WriteFile(markerFile(state), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if job, err := s.ResumeGuard("/c/agent.yaml", state); err == nil || job != "" {
		t.Errorf("unreadable marker: %q", job)
	}
}
