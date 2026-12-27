//go:build !windows

package inventory

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
)

// returns runs an update and fails the test when it has not come back in time: a read that waits for a pipe's
// writer never does.
func returns(t *testing.T, run func() UpdateResult) UpdateResult {
	t.Helper()
	done := make(chan UpdateResult, 1)
	go func() { done <- run() }()
	select {
	case res := <-done:
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("the update waits for someone to write to a pipe")
		return UpdateResult{}
	}
}

// leavesAPipe stands in for pip: where its report belongs, it leaves a pipe.
type leavesAPipe struct{ t *testing.T }

func (p leavesAPipe) Run(_ context.Context, c Command) runner.Result {
	if i := slices.Index(c.Args, "--report"); i >= 0 {
		if err := syscall.Mkfifo(c.Args[i+1], 0o644); err != nil {
			p.t.Error(err)
		}
	}
	return runner.Result{}
}

// A pipe where the update expects a file holds no run (ADR-0280, which left the update's own reads open;
// ADR-0282): not as the lock file of the location, which its owner writes, and not as the report of pip, which runs
// as that owner. The update ends with a refusal instead of holding the agent's run lock for ever.
func TestAPipeWhereTheUpdateReadsHoldsNoRun(t *testing.T) {
	fakeNpm(t)
	loc, pm, _ := npmFolder(t)
	dloc, dpm := depsFolder(t)
	for _, dir := range []string{loc.Path, dloc.Path} {
		lock := filepath.Join(dir, "package-lock.json")
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		pipe(t, lock)
	}
	res := returns(t, func() UpdateResult {
		return newUpdater(t, pm, vetAll(nil)).Update(context.Background(), loc, "", func() error { return nil })
	})
	if res.Code != protocol.CodeFailedPackageManager || len(pm.calls) != 0 {
		t.Errorf("update of an npm folder: %s %q, started %v", res.Code, res.Detail, pm.calls)
	}
	res = returns(t, func() UpdateResult {
		return depsUpdater(dpm, nil).PlanDeps(context.Background(), dloc, []string{"pkg-a"})
	})
	if res.Code != protocol.CodeFailedPackageManager || len(dpm.calls) != 0 {
		t.Errorf("refresh of dependencies: %s %q, started %v", res.Code, res.Detail, dpm.calls)
	}

	vloc, _ := venvLocation(t)
	u := newUpdater(t, &fakePM{t: t}, vetAll(nil))
	u.Exec = leavesAPipe{t}
	res = returns(t, func() UpdateResult { return u.Plan(context.Background(), vloc, "") })
	if res.Code != protocol.CodeFailedPackageManager {
		t.Errorf("a pipe as pip's report: %s %q", res.Code, res.Detail)
	}
}
