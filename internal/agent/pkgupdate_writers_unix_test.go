//go:build !windows

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hub"
	"github.com/psewar/vordr/internal/inventory"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/versions"
	"github.com/psewar/vordr/internal/wire"
)

// npmAt stands in for npm: it resolves every plan to plan, installs under the prefix it is given and counts its
// calls.
type npmAt struct {
	mu    sync.Mutex
	plan  map[string]string
	calls int
}

func (f *npmAt) Run(_ context.Context, c inventory.Command) runner.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	args := strings.Join(c.Args, " ")
	switch {
	case strings.Contains(args, "--package-lock-only"):
		pk := map[string]any{}
		for n, v := range f.plan {
			pk["node_modules/"+n] = map[string]string{"version": v}
		}
		raw, _ := json.Marshal(map[string]any{"packages": pk})
		_ = os.WriteFile(filepath.Join(c.Dir, "package-lock.json"), raw, 0o644)
	case strings.HasPrefix(args, "install --global"):
		nm := filepath.Join(c.Args[slices.Index(c.Args, "--prefix")+1], "lib", "node_modules")
		for n, v := range f.plan {
			_ = os.MkdirAll(filepath.Join(nm, n), 0o755)
			_ = os.WriteFile(filepath.Join(nm, n, "package.json"), []byte(`{"name":"`+n+`","version":"`+v+`"}`), 0o644)
		}
	}
	return runner.Result{}
}

func (f *npmAt) started() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// lines is a log the test reads while the agent writes.
type lines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// Through the hub (ADR-0282): an update of a location that every account may write ends with
// precheck_writable_by_others and starts nothing. The same kind of location, named in
// packages.update_writable_by_others with its reason, is updated, and the agent's log says for which job, what it
// found and which reason agent.yaml gives.
func TestAnUpdateWhereOthersCanWriteThroughTheHub(t *testing.T) {
	npmFile := filepath.Join(t.TempDir(), "npm")
	if err := os.WriteFile(npmFile, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	inventory.NpmCommand = func() (string, []string, bool) { return npmFile, nil, true }
	t.Cleanup(func() { inventory.NpmCommand = inventory.DefaultNpmCommand }) // after the agent has stopped (runAgent)
	h := startHub(t, 5)
	osv := osvServer(t)
	pk, err := hub.NewPackages(t.TempDir(), &hub.OSVConfig{URL: osv.URL, Ecosystems: []string{"npm"}, RefreshHours: 24,
		StaleHours: 72}, time.Now, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if !pk.Refresh(context.Background(), versions.Npm) {
		t.Fatal("no OSV data")
	}
	h.srv.Packages = pk
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		old := time.Now().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
		_ = json.NewEncoder(w).Encode(map[string]any{"dist-tags": map[string]string{"latest": "2.0.1"},
			"time":     map[string]string{"1.4.0": old, "2.0.1": old},
			"versions": map[string]any{"1.4.0": map[string]any{}, "2.0.1": map[string]any{}}})
	}))
	t.Cleanup(reg.Close)

	const reason = "the host has no account besides its administrator"
	configured := []inventory.Configured{}
	paths := map[string]string{}
	for _, id := range []string{"npm-global", "npm-tools"} {
		nm := filepath.Join(t.TempDir(), "lib", "node_modules")
		writeFile(t, filepath.Join(nm, "@example", "nodes", "package.json"), `{"name":"@example/nodes","version":"1.4.0"}`)
		if err := os.Chmod(nm, 0o777); err != nil { // every account may put a package there
			t.Fatal(err)
		}
		configured, paths[id] = append(configured, inventory.Configured{ID: id, Path: nm}), nm
	}
	npm := &npmAt{plan: map[string]string{"@example/nodes": "2.0.1"}}
	c := h.client(t, "echo", &fakeChecker{})
	var logged lines
	c.Log = log.New(&logged, "", 0)
	c.Packages = &PackageUpdates{Exec: npm, Reg: inventory.Registries{Npm: reg.URL, Client: reg.Client()},
		Cfg: policy.Packages{Update: []string{"npm-*"}, MinAgeDays: 7,
			UpdateWritableByOthers: []policy.WriterException{{Location: "npm-tools", Reason: reason}}},
		Collect: func() []inventory.Location {
			return inventory.Collect(inventory.Options{Configured: configured})
		}}
	c.Inventory = func(context.Context, Wants) wire.Inventory {
		locs := c.Packages.Collect()
		for i := range locs {
			locs[i].Update = true
			locs[i].Packages[0].Latest, locs[i].Packages[0].Candidate = "2.0.1", "2.0.1"
		}
		return wire.Inventory{T: wire.TInventory, CheckedAt: time.Now().UTC(), Locations: locs}
	}
	ctx := runAgent(t, c)
	waitFor(t, "pending", func() bool { return state(h.reg, "echo") == wire.StatePendingApproval })
	h.srv.Admin(hub.AdminRequest{Cmd: "approve", Node: "echo", Fingerprint: c.ID.Fingerprint()})
	waitFor(t, "inventory", func() bool { return pk.View("echo") != nil })
	jctx, jcancel := context.WithTimeout(ctx, 20*time.Second)
	defer jcancel()
	send := func(location string) wire.JobStatus {
		t.Helper()
		verb, scope, code := h.srv.Resolve("echo", "install_pkg:"+location+"/@example/nodes")
		if code != hub.AdminOK {
			t.Fatalf("resolve for %s: %s", location, code)
		}
		st, code := h.srv.SendJob(jctx, "echo", verb, scope)
		if code != hub.AdminOK {
			t.Fatalf("job for %s: %s", location, code)
		}
		return st
	}

	st := send("npm-global")
	if st.Code != protocol.CodePrecheckWritableByOthers || !strings.Contains(st.Detail, paths["npm-global"]) {
		t.Errorf("a location every account may write: %+v", st)
	}
	if n := npm.started(); n != 0 || strings.Contains(logged.String(), "is updated although") {
		t.Errorf("npm ran %d times, log %q: nothing may start", n, logged.String())
	}

	st = send("npm-tools")
	if st.Code != protocol.CodeOK || st.Summary == nil || st.Summary.Packages[0] != "@example/nodes 1.4.0 -> 2.0.1" {
		t.Fatalf("the location agent.yaml names with a reason: %+v", st)
	}
	var said string
	for _, line := range strings.Split(logged.String(), "\n") {
		if strings.Contains(line, "is updated although") {
			said += line
		}
	}
	for _, part := range []string{"job " + st.JobID + ": ", "location npm-tools ", paths["npm-tools"], reason} {
		if !strings.Contains(said, part) {
			t.Errorf("log %q, want %q in it", said, part)
		}
	}
}
