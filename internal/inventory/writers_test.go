package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/protocol"
)

// names: text names the entry at path, as the test wrote the path or as it resolves - the temporary folder of a
// test can stand behind a link or a short name.
func names(text, path string) bool {
	real, _ := resolved(path)
	return strings.Contains(text, path) || (real != "" && strings.Contains(text, real))
}

// An update starts nothing for a location that an account other than the one it runs as can change (ADR-0282):
// neither its interpreter, nor a folder pip loads from, nor the folder above, where the whole location could be
// put aside for another. The refusal comes before the plan, which already starts the interpreter, and names the
// entry. With the right taken away again, the same update runs. openToOthers is the platform's way to let another
// account write.
func TestALocationOthersCanChangeIsNotUpdated(t *testing.T) {
	plan := map[string]string{"requests": "2.32.3", "urllib3": "2.5.0"}
	for _, c := range []struct {
		name string
		at   func(venv, site string) string
	}{
		{"the interpreter", func(venv, _ string) string { return pythonOf(venv) }},
		{"the folder of the interpreter", func(venv, _ string) string { return filepath.Dir(pythonOf(venv)) }},
		{"a folder of packages", func(_, site string) string { return site }},
		{"a file of a package", func(_, site string) string {
			return filepath.Join(site, "requests-2.31.0.dist-info", "METADATA")
		}},
		{"the location itself", func(venv, _ string) string { return venv }},
		{"the folder above", func(venv, _ string) string { return filepath.Dir(venv) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			loc, site := venvLocation(t)
			pm := &fakePM{t: t, site: site, plan: plan, install: true}
			u := newUpdater(t, pm, vetAll(nil))
			journal := 0
			before := func() error { journal++; return nil }
			path := c.at(loc.Path, site)
			closeAgain := openToOthers(t, path)
			for name, res := range map[string]UpdateResult{
				"update":  u.Update(context.Background(), loc, "", before),
				"dry run": u.Plan(context.Background(), loc, ""),
			} {
				if res.Code != protocol.CodePrecheckWritableByOthers || !names(res.Detail, path) {
					t.Errorf("%s: %s %q, want a refusal that names %s", name, res.Code, res.Detail, path)
				}
			}
			if len(pm.calls) != 0 || journal != 0 {
				t.Errorf("started %v, journal %d: nothing may run", pm.calls, journal)
			}
			closeAgain()
			if res := u.Update(context.Background(), loc, "", before); res.Code != protocol.CodeOK || !pm.ran {
				t.Errorf("no other account can write any more: %s %q, installed %v", res.Code, res.Detail, pm.ran)
			}
		})
	}
}

// agent.yaml can name a location that is updated all the same, with the reason (ADR-0282). Then the update runs,
// and the agent's log says what another account can change, as whom the update runs and which reason was given.
// A location nobody else can change is updated without a word.
func TestALocationWithAReasonIsUpdatedAndLogged(t *testing.T) {
	loc, site := venvLocation(t)
	pm := &fakePM{t: t, site: site, plan: map[string]string{"requests": "2.32.3", "urllib3": "2.5.0"}, install: true}
	u := newUpdater(t, pm, vetAll(nil))
	var logged []string
	u.Logf = func(format string, a ...any) { logged = append(logged, fmt.Sprintf(format, a...)) }
	u.Despite = "the host has no account besides its administrator"
	closeAgain := openToOthers(t, site)
	res := u.Update(context.Background(), loc, "", func() error { return nil })
	if res.Code != protocol.CodeOK || !pm.ran {
		t.Fatalf("with a reason: %s %q, installed %v", res.Code, res.Detail, pm.ran)
	}
	if len(logged) != 1 || !names(logged[0], site) || !strings.Contains(logged[0], u.Despite) ||
		!strings.Contains(logged[0], loc.ID) {
		t.Errorf("log %q, want one line with the location, the entry and the reason", logged)
	}
	closeAgain()
	logged = nil
	distInfo(t, site, "requests", "2.31.0") // back to what the registry has a candidate for
	_ = os.RemoveAll(filepath.Join(site, "requests-2.32.3.dist-info"))
	res = u.Update(context.Background(), read(loc.ID, loc.Kind, loc.Path), "", func() error { return nil })
	if res.Code != protocol.CodeOK || len(logged) != 0 {
		t.Errorf("nothing to excuse: %s %q, log %q", res.Code, res.Detail, logged)
	}
}

// npm is judged like pip (ADR-0282): the folder it runs in, with the .npmrc that names the programs npm starts, the
// program found as npm and the folder that holds it, and for a global location npm's configuration under the
// prefix. Both ways to npm are covered: the update, and the refresh of dependencies.
func TestNpmStartsNothingOthersCanChange(t *testing.T) {
	npm := fakeNpm(t)
	t.Run("a file of the folder", func(t *testing.T) {
		loc, pm := depsFolder(t)
		rc := filepath.Join(loc.Path, ".npmrc")
		write(t, rc, "")
		closeAgain := openToOthers(t, rc)
		res := depsUpdater(pm, vetAll(depsFlagged)).RefreshDeps(context.Background(), loc, func() error { return nil })
		if res.Code != protocol.CodePrecheckWritableByOthers || !names(res.Detail, rc) || len(pm.calls) != 0 {
			t.Errorf("refresh: %s %q, started %v", res.Code, res.Detail, pm.calls)
		}
		res = depsUpdater(pm, nil).PlanDeps(context.Background(), loc, []string{"pkg-a"})
		if res.Code != protocol.CodePrecheckWritableByOthers || len(pm.calls) != 0 {
			t.Errorf("dry run: %s %q, started %v", res.Code, res.Detail, pm.calls)
		}
		closeAgain()
		res = depsUpdater(pm, vetAll(depsFlagged)).RefreshDeps(context.Background(), loc, func() error { return nil })
		if res.Code != protocol.CodeOK {
			t.Errorf("no other account can write any more: %s %q", res.Code, res.Detail)
		}
	})
	t.Run("the program", func(t *testing.T) {
		for _, path := range []string{npm, filepath.Dir(npm)} {
			loc, _ := npmGlobal(t)
			pm := &fakePM{t: t, nm: loc.Path, plan: map[string]string{"@example/nodes": "5.0.1"}, install: true}
			u := newUpdater(t, pm, vetAll(nil))
			closeAgain := openToOthers(t, path)
			res := u.Update(context.Background(), loc, "", func() error { return nil })
			if res.Code != protocol.CodePrecheckWritableByOthers || !names(res.Detail, path) || len(pm.calls) != 0 {
				t.Errorf("%s: %s %q, started %v", path, res.Code, res.Detail, pm.calls)
			}
			closeAgain()
			if res := u.Update(context.Background(), loc, "", func() error { return nil }); res.Code != protocol.CodeOK {
				t.Errorf("%s closed again: %s %q", path, res.Code, res.Detail)
			}
		}
	})
	t.Run("the configuration under a global prefix", func(t *testing.T) {
		loc, _ := npmGlobal(t)
		pm := &fakePM{t: t, nm: loc.Path, plan: map[string]string{"@example/nodes": "5.0.1"}, install: true}
		u := newUpdater(t, pm, vetAll(nil))
		etc := filepath.Join(globalPrefixOf(loc.Path), "etc")
		write(t, filepath.Join(etc, "npmrc"), "")
		closeAgain := openToOthers(t, etc)
		res := u.Update(context.Background(), loc, "", func() error { return nil })
		if res.Code != protocol.CodePrecheckWritableByOthers || !names(res.Detail, etc) || len(pm.calls) != 0 {
			t.Errorf("%s %q, started %v", res.Code, res.Detail, pm.calls)
		}
		closeAgain()
		if res := u.Update(context.Background(), loc, "", func() error { return nil }); res.Code != protocol.CodeOK {
			t.Errorf("closed again: %s %q", res.Code, res.Detail)
		}
	})
	t.Run("a name instead of a path", func(t *testing.T) {
		NpmCommand = func() (string, []string, bool) { return "npm", nil, true }
		loc, _ := npmGlobal(t)
		pm := &fakePM{t: t, nm: loc.Path, plan: map[string]string{"@example/nodes": "5.0.1"}}
		res := newUpdater(t, pm, vetAll(nil)).Update(context.Background(), loc, "", func() error { return nil })
		if res.Code != protocol.CodePrecheckWritableByOthers || len(pm.calls) != 0 {
			t.Errorf("%s %q, started %v", res.Code, res.Detail, pm.calls)
		}
	})
}

// The look ends with the job: a run that was cancelled judges nothing more, and no reason from agent.yaml lets it
// start anything.
func TestACancelledLookStartsNothing(t *testing.T) {
	loc, site := venvLocation(t)
	pm := &fakePM{t: t, site: site, plan: map[string]string{"requests": "2.32.3"}}
	u := newUpdater(t, pm, vetAll(nil))
	if res := u.soleWriter(context.Background(), loc); res.Code != "" {
		t.Fatalf("a location nobody else can change: %s %q", res.Code, res.Detail)
	}
	u.Despite = "a reason"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := u.soleWriter(ctx, loc); res.Code != protocol.CodePrecheckWritableByOthers {
		t.Errorf("%s %q", res.Code, res.Detail)
	}
}
