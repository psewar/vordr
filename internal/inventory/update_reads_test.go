package inventory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/protocol"
)

// padded writes content with spaces after it, size bytes in all: a JSON document stays valid, whatever its size.
func padded(t *testing.T, path, content string, size int) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content+strings.Repeat(" ", size-len(content))), 0o644); err != nil {
		t.Fatal(err)
	}
}

// npmFolder is an npm folder with one package of its own that the registry has a candidate for, and a lock file.
func npmFolder(t *testing.T) (Location, *fakePM, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".node-red")
	write(t, filepath.Join(dir, "package.json"), `{"dependencies":{"@example/nodes":"^4"}}`)
	npmPkg(t, filepath.Join(dir, "node_modules", "@example", "nodes"), "@example/nodes", "4.1.0")
	old := map[string]string{"@example/nodes": "4.1.0", "ms": "2.1.3"}
	pk := map[string]any{}
	for n, v := range old {
		pk["node_modules/"+n] = map[string]string{"version": v}
	}
	raw, _ := json.Marshal(map[string]any{"packages": pk})
	write(t, filepath.Join(dir, "package-lock.json"), string(raw))
	pm := &fakePM{t: t, nm: filepath.Join(dir, "node_modules"), plan: map[string]string{"@example/nodes": "5.0.1"},
		lockOld: old, install: true}
	return read("node-red", KindNpmDir, dir), pm, string(raw)
}

// The update reads a lock file whole only up to the bound the inventory has for it (ADR-0280, which left the
// update's own reads open; ADR-0282): at the bound it is read, one byte above it is not, and a location whose own
// lock is larger is refused before npm is started with it.
func TestTheUpdateReadsALockOnlyUpToItsBound(t *testing.T) {
	fakeNpm(t)
	const lock = `{"lockfileVersion":3,"packages":{"node_modules/ms":{"version":"2.1.3","dependencies":{"x":"1"}}}}`
	path := filepath.Join(t.TempDir(), "package-lock.json")
	for _, c := range []struct {
		size int
		read bool
	}{{len(lock), true}, {maxProjectFile, true}, {maxProjectFile + 1, false}} {
		padded(t, path, lock, c.size)
		if got, ok := entries(path); ok != c.read || (ok && got["node_modules/ms"].Version != "2.1.3") {
			t.Errorf("%d bytes: entries %v, read %v", c.size, got, ok)
		}
		if _, ok := fromElsewhere(path, "https://registry.npmjs.org", nil); ok != c.read {
			t.Errorf("%d bytes: origins read %v", c.size, ok)
		}
		if got := lockDependents(path); (len(got["x"]) == 1) != c.read {
			t.Errorf("%d bytes: dependents %v", c.size, got)
		}
	}

	loc, pm, raw := npmFolder(t)
	padded(t, filepath.Join(loc.Path, "package-lock.json"), raw, maxProjectFile+1)
	res := newUpdater(t, pm, vetAll(nil)).Update(context.Background(), loc, "", func() error { return nil })
	if res.Code != protocol.CodeFailedPackageManager || !strings.Contains(res.Detail, "package-lock.json") ||
		len(pm.calls) != 0 {
		t.Errorf("update of a folder with a lock above the bound: %s %q, started %v", res.Code, res.Detail, pm.calls)
	}
	padded(t, filepath.Join(loc.Path, "package-lock.json"), raw, maxProjectFile)
	if res := newUpdater(t, pm, vetAll(nil)).Update(context.Background(), loc, "", func() error { return nil }); res.Code != protocol.CodeOK {
		t.Errorf("update of a folder with a lock at the bound: %s %q", res.Code, res.Detail)
	}

	dloc, dpm := depsFolder(t)
	dlock := filepath.Join(dloc.Path, "package-lock.json")
	draw, err := os.ReadFile(dlock)
	if err != nil {
		t.Fatal(err)
	}
	padded(t, dlock, string(draw), maxProjectFile+1)
	res = depsUpdater(dpm, nil).PlanDeps(context.Background(), dloc, []string{"pkg-a"})
	if res.Code != protocol.CodeFailedPackageManager || !strings.Contains(res.Detail, "package-lock.json") ||
		len(dpm.calls) != 0 {
		t.Errorf("refresh in a folder with a lock above the bound: %s %q, started %v", res.Code, res.Detail, dpm.calls)
	}
}

// A folder without a lock file is still planned: then everything npm resolves counts as new.
func TestAFolderWithoutALockIsPlanned(t *testing.T) {
	fakeNpm(t)
	loc, pm, _ := npmFolder(t)
	if err := os.Remove(filepath.Join(loc.Path, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	res := newUpdater(t, pm, vetAll(nil)).Plan(context.Background(), loc, "")
	if res.Code != protocol.CodeOK || len(res.Plan) != 2 {
		t.Errorf("%s %q, plan %v", res.Code, res.Detail, res.Plan)
	}
}
