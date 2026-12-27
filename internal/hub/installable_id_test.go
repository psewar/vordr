package hub

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/inventory"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/versions"
	"github.com/psewar/vordr/internal/wire"
)

// ADR-0274: the id names the set, not its order, and changes with every member and every target version.
func TestInstallableIDNamesTheSet(t *testing.T) {
	a, b := target{"lib-a", "2"}, target{"lib-b", "3"}
	id := installableID([]target{a, b})
	if len(id) != installableIDLen || id != installableID([]target{b, a}) {
		t.Fatalf("id %q, in another order %q", id, installableID([]target{b, a}))
	}
	for name, other := range map[string][]target{
		"one less":          {a},
		"one more":          {a, b, {"lib-c", "1"}},
		"another version":   {a, {"lib-b", "4"}},
		"another package":   {a, {"lib-c", "3"}},
		"versions swapped":  {{"lib-a", "3"}, {"lib-b", "2"}},
		"separator in name": {{"lib-a\" \"2\"\n\"lib-b", "3"}},
	} {
		if got := installableID(other); got == id || got == "" {
			t.Errorf("%s: id %q, the first set has %q", name, got, id)
		}
	}
	if got := installableID(nil); got != "" {
		t.Errorf("nothing to take: id %q", got)
	}
}

// The system's id follows what the install button takes under the host's policy, from the whole report: also behind
// the packages the view lists, and with the same counts.
func TestSystemInstallableID(t *testing.T) {
	install := []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall}
	id := func(scope string, rep func(time.Time) wire.Report) string {
		t.Helper()
		f := newViewFixture(t)
		f.host(t, "h", install, wire.PolicySummary{AllowedScopes: []string{scope}, DefaultScope: scope}, true)
		if err := f.srv.Reg.SetReport("h", rep(f.now)); err != nil {
			t.Fatal(err)
		}
		v := f.view(t, "h", f.now)
		if v.Installable == nil || (*v.Installable > 0) != (v.InstallableID != "") {
			t.Fatalf("scope %s: installable %v with id %q", scope, v.Installable, v.InstallableID)
		}
		return v.InstallableID
	}
	windows := func(change func(sources []source.Report)) func(time.Time) wire.Report {
		return func(at time.Time) wire.Report {
			rep := windowsReport(at)
			change(rep.Sources)
			return rep
		}
	}
	same := windows(func([]source.Report) {})
	program := windows(func(s []source.Report) { s[0].Packages[0].To = "1.9" })
	system := windows(func(s []source.Report) { s[1].Packages[2].To = "Update 4" })
	security := windows(func(s []source.Report) { s[1].Packages[0].Name = "KB5000009" })
	held := windows(func(s []source.Report) {
		s[0].KeptBack, s[0].Packages[1].KeptBack, s[0].Packages[1].Hold = 1, true, "stays"
	})
	heldNewer := windows(func(s []source.Report) {
		s[0].KeptBack, s[0].Packages[1].KeptBack, s[0].Packages[1].Hold, s[0].Packages[1].To = 1, true, "stays", "3"
	})
	for _, c := range []struct {
		scope   string
		name    string
		a, b    func(time.Time) wire.Report
		changes bool
	}{
		{"all", "the same report", same, same, false},
		{"all", "another program version", same, program, true},
		{"all", "another system update", same, system, true},
		{"all", "one held", same, held, true},
		{"all", "a newer version of what is held", held, heldNewer, false},
		{"programs", "another program version", same, program, true},
		{"programs", "another system update", same, system, false},
		{"security", "another security update", same, security, true},
		{"security", "another program version", same, program, false},
	} {
		if a, b := id(c.scope, c.a), id(c.scope, c.b); (a != b) != c.changes {
			t.Errorf("scope %s, %s: ids %q and %q, want a change: %v", c.scope, c.name, a, b, c.changes)
		}
	}

	many := func(last string) func(time.Time) wire.Report {
		return func(at time.Time) wire.Report {
			rep := aptReport(at, 0, 0, nil)
			for i := range wire.MaxPackages + 5 {
				rep.Sources[0].Packages = append(rep.Sources[0].Packages, source.Package{Name: fmt.Sprintf("pkg%d", i), To: "2"})
			}
			rep.Sources[0].Packages[wire.MaxPackages+4].To = last
			rep.Sources[0].State, rep.Sources[0].Pending = protocol.SourceUpdatesAvailable, wire.MaxPackages+5
			return rep
		}
	}
	if a, b := id("all", many("2")), id("all", many("3")); a == b {
		t.Errorf("a package behind the listed ones moved, the id stayed %q", a)
	}
	if got := id("all", func(at time.Time) wire.Report { return aptReport(at, 0, 0, nil) }); got != "" {
		t.Errorf("nothing pending: id %q", got)
	}
}

// The id of a pip/npm location follows what an update takes now; what is too new or flagged is not part of it, and
// other locations have their own.
func TestLocationInstallableID(t *testing.T) {
	o := newOSVServer(t)
	clk := &clock{t: time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)}
	p := newTestPackages(t, t.TempDir(), o, []string{"PyPI", "npm"}, clk)
	p.Refresh(context.Background(), versions.PyPI)
	p.Refresh(context.Background(), versions.Npm)
	at := clk.now()
	ids := func(change func(npm, venv *inventory.Location)) (npm, venv string) {
		t.Helper()
		inv := testInventory(at)
		inv.OutdatedAt, inv.MinAgeDays = &at, 7
		cli := &inv.Locations[0].Packages[3]
		cli.Latest, cli.Candidate = "2.0.0", "1.1.0"
		change(&inv.Locations[0], &inv.Locations[1])
		if err := p.SetInventory("h", inv); err != nil {
			t.Fatal(err)
		}
		v := p.View("h")
		return v.Locations[0].InstallableID, v.Locations[1].InstallableID
	}
	npm, venv := ids(func(_, _ *inventory.Location) {})
	if npm == "" || venv != "" {
		t.Fatalf("ids %q and %q: only the first location has something to take", npm, venv)
	}
	if got, _ := ids(func(npm, _ *inventory.Location) { npm.Packages[3].Latest = "2.1.0" }); got != npm {
		t.Errorf("a newer release that still waits changed the id from %q to %q", npm, got)
	}
	if got, _ := ids(func(npm, _ *inventory.Location) { npm.Packages[3].Candidate = "1.2.0" }); got == npm || got == "" {
		t.Errorf("another candidate: id %q, before %q", got, npm)
	}
	// chalk 5.6.1 is malware in the test data: as a candidate it is flagged, and no update takes it.
	flagged := func(npm, _ *inventory.Location) {
		npm.Packages = append(slices.Clone(npm.Packages), inventory.Package{Name: "chalk", Version: "5.6.0", Direct: true,
			Latest: "5.6.1", Candidate: "5.6.1"})
	}
	if got, _ := ids(flagged); got != npm {
		t.Errorf("a flagged candidate changed the id from %q to %q", npm, got)
	}
	got, venv := ids(func(_, venv *inventory.Location) {
		venv.Packages[1].Direct, venv.Packages[1].Latest, venv.Packages[1].Candidate = true, "2.3.0", "2.3.0"
	})
	if got != npm || venv == "" || venv == npm {
		t.Errorf("an update in the second location: ids %q and %q, the first had %q", got, venv, npm)
	}
}

// A rebuild keeps its tag: the id of the images follows the build. A newer tag, or an image whose service the host
// does not allow, is not the button's.
func TestImagesInstallableID(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)}
	p := newTestPackages(t, t.TempDir(), newOSVServer(t), []string{"npm"}, clk)
	at := clk.now()
	id := func(change func(db *inventory.Package)) string {
		t.Helper()
		inv := withContainers(testInventory(at), at, &at)
		change(&inv.Locations[len(inv.Locations)-1].Packages[0])
		if err := p.SetInventory("h", inv); err != nil {
			t.Fatal(err)
		}
		return p.Containers("h").InstallableID
	}
	allowed := []string{"stack/db"}
	first := id(func(db *inventory.Package) { db.Updatable = allowed })
	if first == "" {
		t.Fatal("no id for a rebuild the button takes")
	}
	if got := id(func(db *inventory.Package) { db.Updatable, db.Candidate = allowed, "5" }); got != first {
		t.Errorf("a newer tag changed the id from %q to %q", first, got)
	}
	if got := id(func(db *inventory.Package) { db.Updatable, db.Rebuilt = allowed, "sha256:c" }); got == first || got == "" {
		t.Errorf("the next rebuild: id %q, before %q", got, first)
	}
	if got := id(func(*inventory.Package) {}); got != "" {
		t.Errorf("a service the host does not allow: id %q", got)
	}
}
