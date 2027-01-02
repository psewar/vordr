package hub

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/inventory"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/versions"
	"github.com/psewar/vordr/internal/wire"
)

// Synthetic advisories, each for exactly one version of one package. host-side: old-a 1.0.0 (HIGH, EPSS 0.02) and
// old-b 1.0.0 (MODERATE, 0.01) are installed; the others are what plans bring.
type advisory struct{ id, cve, name, version, severity string }

var weighAdvisories = []advisory{
	{"GHSA-old-a", "CVE-2026-0001", "old-a", "1.0.0", "HIGH"},
	{"GHSA-old-b", "CVE-2026-0002", "old-b", "1.0.0", "MODERATE"},
	{"GHSA-old-b2", "CVE-2026-0002", "old-b", "2.0.0", "MODERATE"}, // another source's entry, no alias in common
	{"GHSA-equal", "CVE-2026-0003", "equal", "1.0.0", "HIGH"},      // as bad as the worst installed one
	{"GHSA-milder", "CVE-2026-0004", "milder", "1.0.0", "LOW"},
	{"GHSA-critical", "CVE-2026-0005", "critical", "1.0.0", "CRITICAL"},
	{"GHSA-likely", "CVE-2026-0006", "likely", "1.0.0", "LOW"}, // mild, but a higher EPSS score
	{"GHSA-exploited", "CVE-2026-0007", "exploited", "1.0.0", "LOW"},
	{"GHSA-no-cve", "", "no-cve", "1.0.0", "LOW"},
	{"GHSA-unrated", "CVE-2026-0009", "unrated", "1.0.0", ""},
	{"MAL-2026-1", "", "malware", "1.0.0", ""},
}

func weighDump(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, a := range weighAdvisories {
		rec := map[string]any{"id": a.id, "modified": "2026-11-01T00:00:00Z",
			"affected": []any{map[string]any{"package": map[string]string{"ecosystem": "npm", "name": a.name},
				"versions": []string{a.version}}}}
		if a.cve != "" {
			rec["aliases"] = []string{a.cve}
		}
		if a.severity != "" {
			rec["database_specific"] = map[string]string{"severity": a.severity}
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		w, _ := zw.Create(a.id + ".json")
		_, _ = w.Write(raw)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type weighFixture struct {
	*viewFixture
	p   *Packages
	clk *clock
}

func newWeighFixture(t *testing.T) *weighFixture {
	t.Helper()
	f := newViewFixture(t)
	clk := &clock{t: f.now}
	o := newOSVServer(t)
	o.publish("npm", weighDump(t))
	p := newTestPackages(t, t.TempDir(), o, []string{"npm"}, clk)
	if !p.Refresh(context.Background(), versions.Npm) {
		t.Fatal("no OSV data")
	}
	k := newTestKEV(t, t.TempDir(), newKEVServer(t, kevFeed(t, "1", append(filler(5),
		kevEntry{"CVE-2026-0007", "2026-10-01", "Unknown"})...)), clk)
	e := newTestEPSS(t, t.TempDir(), newEPSSServer(t, epssFile(t, "2026-11-01", append(epssFiller(5),
		epssRow{"CVE-2026-0001", 0.02, 0.5}, epssRow{"CVE-2026-0002", 0.01, 0.4}, epssRow{"CVE-2026-0003", 0.02, 0.5},
		epssRow{"CVE-2026-0004", 0.001, 0.1}, epssRow{"CVE-2026-0005", 0.001, 0.1}, epssRow{"CVE-2026-0006", 0.03, 0.6},
		epssRow{"CVE-2026-0007", 0.001, 0.1}, epssRow{"CVE-2026-0009", 0.001, 0.1})...)), clk)
	if !k.Refresh(context.Background()) || !e.Refresh(context.Background()) {
		t.Fatal("no KEV or EPSS data")
	}
	p.SetKEV(k)
	p.SetEPSS(e)
	f.srv.Packages = p
	f.host(t, "h", []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall}, wire.PolicySummary{}, true)
	w := &weighFixture{f, p, clk}
	w.inventory(t, "1.0.0")
	return w
}

// inventory: app in version v, with two dependencies that have findings.
func (w *weighFixture) inventory(t *testing.T, v string) {
	t.Helper()
	at := w.clk.now()
	if err := w.p.SetInventory("h", wire.Inventory{T: wire.TInventory, CheckedAt: at, Locations: []inventory.Location{
		{ID: "npm-global", Kind: inventory.KindNpmGlobal, Ecosystem: versions.Npm, Path: "/usr/lib/node_modules",
			Update: true, Packages: []inventory.Package{{Name: "app", Version: v, Direct: true},
				{Name: "old-a", Version: "1.0.0", Via: "app"}, {Name: "old-b", Version: "1.0.0", Via: "app"}}}}}); err != nil {
		t.Fatal(err)
	}
}

const weighScope = "pkg:npm-global"

func planOf(names ...string) []protocol.VetPackage {
	plan := []protocol.VetPackage{{Name: "app", Version: "2.0.0"}}
	for _, n := range names {
		name, v, ok := strings.Cut(n, "@")
		if !ok {
			v = "1.0.0"
		}
		plan = append(plan, protocol.VetPackage{Name: name, Version: v})
	}
	return plan
}

func TestWeighVerdicts(t *testing.T) {
	w := newWeighFixture(t)
	for _, c := range []struct {
		name string
		plan []protocol.VetPackage
		want protocol.Verdict // "": not weighed
		why  string
	}{
		{"clean", planOf("fine"), "", ""},
		{"there already, by a shared id", planOf("old-b@2.0.0"), protocol.VerdictNoWorse, ""},
		{"milder", planOf("milder"), protocol.VerdictDecide, "GHSA-milder"},
		{"as bad as the worst", planOf("equal"), protocol.VerdictDecide, "GHSA-equal"},
		{"worse rating", planOf("critical"), protocol.VerdictWorse, worseRating},
		{"higher score", planOf("likely"), protocol.VerdictWorse, worseScore},
		{"exploited", planOf("exploited"), protocol.VerdictWorse, worseExploited},
		{"no score", planOf("no-cve"), protocol.VerdictWorse, worseNoScore},
		{"no rating", planOf("unrated"), protocol.VerdictWorse, worseNoRating},
		{"malware", planOf("malware"), protocol.VerdictWorse, worseMalicious},
		{"one worse among milder ones", planOf("milder", "critical"), protocol.VerdictWorse, worseRating},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, got, why := w.p.VetWeighed("h", weighScope, versions.Npm, c.plan, nil, "")
			switch {
			case why != "":
				t.Fatal(why)
			case got == nil:
				if c.want != "" {
					t.Fatalf("not weighed, want %s", c.want)
				}
			case got.Verdict != c.want || !strings.Contains(strings.Join(got.New, "; "), c.why):
				t.Fatalf("%+v, want %s because of %s", got, c.want, c.why)
			}
			if open := len(w.p.View("h").Decisions); (open == 1) != (c.want == protocol.VerdictDecide) {
				t.Errorf("%d open decisions", open)
			}
		})
	}
}

// Without current KEV or EPSS data nothing new can be compared; what is there already stays no worse.
func TestWeighNeedsCurrentData(t *testing.T) {
	for name, c := range map[string]struct {
		spoil func(w *weighFixture)
		why   string
	}{
		"no kev":  {func(w *weighFixture) { w.p.SetKEV(nil) }, worseNoKEV},
		"no epss": {func(w *weighFixture) { w.p.SetEPSS(nil) }, worseNoScores},
		"stale": {func(w *weighFixture) {
			w.clk.add(100 * time.Hour)
			w.p.meta[versions.Npm].Checked = w.clk.now() // OSV alone is fresh
		}, worseNoKEV},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWeighFixture(t)
			c.spoil(w)
			_, got, _ := w.p.VetWeighed("h", weighScope, versions.Npm, planOf("milder"), nil, "")
			if got == nil || got.Verdict != protocol.VerdictWorse || !strings.Contains(got.New[0], c.why) {
				t.Errorf("%+v, want worse because of %s", got, c.why)
			}
			if _, got, _ := w.p.VetWeighed("h", weighScope, versions.Npm, planOf("old-b@2.0.0"), nil, ""); got == nil ||
				got.Verdict != protocol.VerdictNoWorse {
				t.Errorf("there already: %+v", got)
			}
		})
	}
	// OSV data out of date vouches for nothing at all, and a decision asked for before stays.
	w := newWeighFixture(t)
	w.p.VetWeighed("h", weighScope, versions.Npm, planOf("milder"), nil, "")
	w.clk.add(100 * time.Hour)
	if _, got, why := w.p.VetWeighed("h", weighScope, versions.Npm, planOf("milder"), nil, ""); why != OSVStale || got != nil ||
		len(w.p.View("h").Decisions) != 1 {
		t.Errorf("stale OSV: %q %+v", why, got)
	}
}

func TestDecisionView(t *testing.T) {
	w := newWeighFixture(t)
	gone := []protocol.VetPackage{{Name: "app", Version: "1.0.0"}, {Name: "old-a", Version: "1.0.0"},
		{Name: "old-b", Version: "1.0.0"}, {Name: "critical", Version: "1.0.0"}} // the last one was never installed
	w.p.VetWeighed("h", weighScope, versions.Npm, planOf("milder", "equal", "old-b"), gone, "")
	d := w.p.View("h").Decisions
	if len(d) != 1 || d[0].Location != "npm-global" || d[0].Package != "" || d[0].ID == "" || d[0].NewTotal != 2 ||
		d[0].Installed.Vulnerabilities != 2 || d[0].Installed.Severity != "HIGH" || *d[0].Installed.EPSS != 0.02 ||
		d[0].Closed != 1 { // old-a; old-b stays, as the plan has it
		t.Fatalf("%+v", d)
	}
	if d[0].New[0].Advisory != "GHSA-equal" || d[0].New[1].Advisory != "GHSA-milder" || *d[0].New[1].EPSS != 0.001 {
		t.Errorf("most severe first: %+v", d[0].New)
	}
	// It holds for the packages it was weighed against: after another way to update, nobody is asked any more.
	if w.p.DecisionScope("h", d[0].ID) != weighScope || w.p.DecisionScope("h", "other") != "" {
		t.Error("the id finds its scope, another one none")
	}
	w.inventory(t, "1.5.0")
	if len(w.p.View("h").Decisions) != 0 || w.p.DecisionScope("h", d[0].ID) != "" {
		t.Error("a decision about packages that are gone")
	}
	// One per scope, at most maxDecisions.
	for i := range maxDecisions + 3 {
		w.clk.add(time.Minute)
		w.p.VetWeighed("h", weighScope+"/app-"+string(rune('a'+i)), versions.Npm, planOf("milder"), nil, "")
	}
	if got := w.p.View("h").Decisions; len(got) != maxDecisions || got[0].Package != "app-d" {
		t.Errorf("%d decisions, first %+v", len(got), got[0])
	}
	w.p.Forget("h")
	if len(w.p.decisions) != 0 {
		t.Error("decisions of a forgotten host")
	}
}

// The whole way at the hub: the agent asks, a person accepts, the same plan passes once; a plan with another new
// finding does not.
func TestAcceptFindings(t *testing.T) {
	w := newWeighFixture(t)
	ask := func(job string, weigh bool, scope string, names ...string) protocol.Vet {
		t.Helper()
		w.srv.storeRun("h", Run{JobID: job, Verb: protocol.VerbInstall, Scope: scope, Started: w.now})
		r := w.srv.vet("h", wire.Vet{T: wire.TVet, JobID: job, Ecosystem: "npm", Packages: planOf(names...), Weigh: weigh},
			w.srv.Key.Sign)
		v, ok := protocol.VerifyVet(r.Vet, w.srv.Key.Public(), "h", job, w.clk.now())
		if !ok {
			t.Fatal("unsigned or wrong answer")
		}
		return v
	}
	// An agent that did not ask gets the statement it knows, without a field it would refuse; a refresh is not weighed.
	if v := ask("j0", false, weighScope, "milder"); v.Weighed != nil || len(v.Packages[1].Flagged) != 1 {
		t.Fatalf("not asked for: %+v", v)
	}
	if v := ask("j0", true, "deps:npm-global", "milder"); v.Weighed != nil {
		t.Fatalf("refresh: %+v", v)
	}
	if v := ask("j1", true, weighScope, "milder"); v.Weighed == nil || v.Weighed.Verdict != protocol.VerdictDecide {
		t.Fatalf("%+v", v.Weighed)
	}
	id := w.p.View("h").Decisions[0].ID

	// The command: for a client that may install, for an open decision, and it reaches the job (the host is offline
	// here, so the job does not go out).
	command := func(sess *haSession, id string) string {
		w.srv.storeRun("h", Run{JobID: "j1", Verb: protocol.VerbInstall, Scope: weighScope, Started: w.now,
			Code: protocol.CodePrecheckDecisionNeeded})
		return w.srv.haCommand(sess, wire.Command{T: wire.TCommand, RequestID: "r1", Node: "h",
			Command: "accept_findings:" + id}).Code
	}
	if code := command(w.haClient(t, "viewer", RoleObserve), id); code != string(AdminRoleForbids) {
		t.Errorf("role observe: %s", code)
	}
	sess := w.haClient(t, "ha", RoleOperate)
	for _, other := range []string{"", "0123456789abcdef0123456789abcdef"} {
		if code := command(sess, other); code != string(AdminNotAllowed) {
			t.Errorf("decision %q: %s", other, code)
		}
	}
	if code := command(sess, id); code != string(AdminNotConnected) || w.srv.accepted["h"].id != id {
		t.Fatalf("accept: %s, %+v", code, w.srv.accepted["h"])
	}

	w.srv.setAccepted("h", "j2", id)
	if v := ask("j2", true, weighScope, "milder", "equal"); v.Weighed.Verdict != protocol.VerdictDecide {
		t.Errorf("accepted milder, got equal as well: %+v", v.Weighed)
	}
	if v := ask("j2", true, weighScope, "milder", "critical"); v.Weighed.Verdict != protocol.VerdictWorse {
		t.Errorf("accepted milder, got critical as well: %+v", v.Weighed)
	}
	if v := ask("j3", true, weighScope, "milder"); v.Weighed.Verdict != protocol.VerdictDecide {
		t.Errorf("another job: %+v", v.Weighed)
	}
	if v := ask("j2", true, weighScope, "milder"); v.Weighed.Verdict != protocol.VerdictAccepted ||
		len(w.p.View("h").Decisions) != 0 {
		t.Errorf("accepted: %+v", v.Weighed)
	}
}

// A run of the same update without the decision is not the one the person asked for: the accepted one waits, and takes
// the place of a waiting one without it.
func TestAcceptWaitsForTheRunWithoutIt(t *testing.T) {
	w := newWeighFixture(t)
	w.p.VetWeighed("h", weighScope, versions.Npm, planOf("milder"), nil, "")
	id := w.p.View("h").Decisions[0].ID
	sess := w.haClient(t, "ha", RoleOperate)
	w.srv.storeRun("h", Run{JobID: "j1", Verb: protocol.VerbInstall, Scope: weighScope, Started: w.srv.Now()})
	cmd := wire.Command{T: wire.TCommand, RequestID: "r1", Node: "h", Command: "accept_findings:" + id}
	w.srv.enqueue("h", queuedJob{verb: protocol.VerbInstall, scope: weighScope})
	if res := w.srv.haCommand(sess, cmd); res.Code != string(AdminOK) || res.JobID != "" {
		t.Fatalf("%+v", res)
	}
	if q := w.srv.queues["h"]; len(q) != 1 || q[0].accept != id {
		t.Fatalf("queue %+v", q)
	}
	// Running with this decision already: a second tap is that run.
	w.srv.setAccepted("h", "j1", id)
	if res := w.srv.haCommand(sess, cmd); res.Code != string(AdminOK) || res.JobID != "j1" {
		t.Errorf("second tap: %+v", res)
	}
}

func TestVetGoneIsBounded(t *testing.T) {
	ok := wire.Vet{T: wire.TVet, JobID: "j1", Ecosystem: "npm", Weigh: true, Gone: planOf("old-a")}
	if r := VetNotTaken(ok); r != nil {
		t.Fatalf("refused: %v", r)
	}
	for field, gone := range map[string][]protocol.VetPackage{
		"gone":             slices.Repeat(planOf(), wire.MaxVetPackages+1),
		"gone[].name":      {{Name: strings.Repeat("a", protocol.MaxVetEntryLen+1), Version: "1"}},
		"gone[].version":   {{Name: "a", Version: strings.Repeat("1", protocol.MaxVetEntryLen+1)}},
		"gone[].flagged":   {{Name: "a", Version: "1", Flagged: []string{"x"}}},
		"gone[].malicious": {{Name: "a", Version: "1", Malicious: true}},
	} {
		req := ok
		req.Gone = gone
		if r := VetNotTaken(req); r[field] == "" {
			t.Errorf("%s taken: %v", field, r)
		}
	}
}
