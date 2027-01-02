package hub

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/epss"
	"github.com/psewar/vordr/internal/inventory"
	"github.com/psewar/vordr/internal/kev"
	"github.com/psewar/vordr/internal/osv"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/versions"
	"github.com/psewar/vordr/internal/wire"
)

// Weighing an update's findings against the installed ones (ADR-0292). A plan with known vulnerabilities is no worse
// than what runs when it brings none the location does not have already. When it brings new ones, each must be less than
// or equal to the worst one installed there, by rating and by EPSS score, and none may be known to be exploited; then a
// person decides. Anything the hub cannot compare counts as worse.

// maxDecisions bounds the decisions kept per host; the oldest goes.
const maxDecisions = 10

// maxNewNamed bounds the new findings a statement names to the agent, which puts them in its result.
const maxNewNamed = 10

// decision is one a person has to take, with the packages of the location it was weighed against.
type decision struct {
	view wire.DecisionView
	base string
}

// Why a new finding makes a plan worse, in the statement to the agent and its result.
const (
	worseMalicious = "malware"
	worseUndecided = "version_undecided"
	worseNoKEV     = "no_current_kev_catalog"
	worseExploited = "known_exploited"
	worseNoRating  = "no_rating"
	worseRating    = "rated_worse"
	worseNoScores  = "no_current_epss_scores"
	worseNoScore   = "no_epss_score"
	worseScore     = "higher_epss_score"
)

// vulnerability is one advisory of one package version, as the weighing compares it.
type vulnerability struct {
	name, version string
	finding       osv.Finding
	epss          *float64
}

// key: one vulnerability of a package, in however many copies and versions of it.
func (v vulnerability) key() string { return v.name + "\x00" + v.finding.ID }

// VetWeighed is Vet for an update of packages whose agent asked for the weighing (scope pkg:...): besides the
// statement about every entry, what its findings mean against those of the location. gone: what the update takes away,
// as the agent says; it only tells a person what the update closes. accept: the decision a person took for this job, ""
// without one. The weighing is nil when nothing is flagged and when the hub does not know the location.
func (p *Packages) VetWeighed(node, scope string, eco versions.Ecosystem, plan, gone []protocol.VetPackage,
	accept string) ([]protocol.VetPackage, *protocol.Weighing, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out, unavailable := p.vet(eco, plan)
	if unavailable != "" {
		return out, nil, unavailable // nothing was weighed: a decision asked for before stays
	}
	p.dropDecision(node, scope)
	if !slices.ContainsFunc(out, func(e protocol.VetPackage) bool { return len(e.Flagged) > 0 }) {
		return out, nil, ""
	}
	loc := p.location(node, scope)
	if loc == nil || loc.Ecosystem != eco {
		return out, nil, ""
	}
	w, d := p.weigh(node, scope, loc, out, gone)
	if w.Verdict == protocol.VerdictDecide {
		if accept == d.view.ID {
			w.Verdict = protocol.VerdictAccepted
		} else {
			p.keepDecision(node, scope, d)
		}
	}
	return out, w, ""
}

// location: the location a pkg scope names, as the host last reported it. Called with p.mu held.
func (p *Packages) location(node, scope string) *inventory.Location {
	sc, ok := protocol.ParseScope(scope)
	inv := p.inv[node]
	if !ok || sc.Kind != protocol.ScopePkg || inv == nil {
		return nil
	}
	for i := range inv.Locations {
		if inv.Locations[i].ID == sc.Location {
			return &inv.Locations[i]
		}
	}
	return nil
}

// weigh compares the flagged entries of plan with the findings of loc. Called with p.mu held.
func (p *Packages) weigh(node, scope string, loc *inventory.Location, plan, gone []protocol.VetPackage) (
	*protocol.Weighing, decision) {
	db := p.dbs[loc.Ecosystem]
	var cat *kev.Catalog
	if p.kevs != nil && p.kevs.View().State == OSVOk {
		cat = p.kevs.Catalog()
	}
	var scores *epss.Scores
	if p.epssScores != nil && p.epssScores.View().State == OSVOk {
		scores = p.epssScores.Scores()
	}
	look := func(name, version string) []vulnerability {
		found, _ := db.Lookup(name, version)
		var out []vulnerability
		for _, f := range found {
			v := vulnerability{name: versions.NormalizeName(loc.Ecosystem, name), version: version, finding: f}
			if scores != nil {
				if sc, ok := scores.Highest(f.CVEs()); ok {
					v.epss = &sc.EPSS
				}
			}
			out = append(out, v)
		}
		return out
	}
	entry := func(name, version string) [2]string {
		return [2]string{versions.NormalizeName(loc.Ecosystem, name), version}
	}

	leaves := map[[2]string]bool{}
	for _, g := range gone {
		leaves[entry(g.Name, g.Version)] = true
	}
	// What is there. Malware there is no measure: nothing would be worse than it.
	known := map[string]bool{} // package and any id of the advisory: another source's entry is the same hole
	installed, after := map[string]bool{}, map[string]bool{}
	side := wire.WeighedSide{}
	worst := rank("") + 1
	for _, pkg := range loc.Packages {
		for _, v := range look(pkg.Name, pkg.Version) {
			if v.finding.Malicious {
				continue
			}
			for _, id := range append([]string{v.finding.ID}, v.finding.Aliases...) {
				known[v.name+"\x00"+id] = true
			}
			installed[v.key()] = true
			if !leaves[entry(pkg.Name, pkg.Version)] {
				after[v.key()] = true
			}
			if r := rank(v.finding.Severity); r < worst {
				worst, side.Severity = r, v.finding.Severity
			}
			if v.epss != nil && (side.EPSS == nil || *v.epss > *side.EPSS) {
				side.EPSS = v.epss
			}
		}
	}
	side.Vulnerabilities = len(installed)

	var fresh []vulnerability
	var worse []string
	bad := func(v vulnerability, why string) {
		worse = append(worse, fmt.Sprintf("%s %s %s (%s)", v.name, v.version, v.finding.ID, why))
	}
	for _, e := range plan {
		if slices.Contains(e.Flagged, undecidedVersion) {
			worse = append(worse, fmt.Sprintf("%s %s (%s)", e.Name, e.Version, worseUndecided))
		}
		for _, v := range look(e.Name, e.Version) {
			after[v.key()] = true
			if v.finding.Malicious {
				bad(v, worseMalicious) // there already or not
				continue
			}
			if slices.ContainsFunc(append([]string{v.finding.ID}, v.finding.Aliases...),
				func(id string) bool { return known[v.name+"\x00"+id] }) {
				continue
			}
			fresh = append(fresh, v)
			r := rank(v.finding.Severity)
			switch {
			case cat == nil:
				bad(v, worseNoKEV)
			case cat.Match(v.finding.CVEs()).Listed():
				bad(v, worseExploited)
			case r == rank(""):
				bad(v, worseNoRating)
			case r < worst:
				bad(v, worseRating)
			case scores == nil:
				bad(v, worseNoScores)
			case v.epss == nil:
				bad(v, worseNoScore)
			case side.EPSS == nil || *v.epss > *side.EPSS:
				bad(v, worseScore)
			}
		}
	}
	slices.SortStableFunc(fresh, func(a, b vulnerability) int {
		return cmp.Or(rank(a.finding.Severity)-rank(b.finding.Severity), cmp.Compare(scoreOf(b), scoreOf(a)),
			strings.Compare(a.key()+"\x00"+a.version, b.key()+"\x00"+b.version))
	})
	if len(worse) > 0 {
		return &protocol.Weighing{Verdict: protocol.VerdictWorse, New: named(worse)}, decision{}
	}
	if len(fresh) == 0 {
		return &protocol.Weighing{Verdict: protocol.VerdictNoWorse}, decision{}
	}

	closed := 0
	for k := range installed {
		if !after[k] {
			closed++
		}
	}
	sc, _ := protocol.ParseScope(scope)
	d := decision{base: packagesOf(loc), view: wire.DecisionView{Location: loc.ID, Package: sc.Package, At: p.now().UTC(),
		Installed: side, Closed: closed, NewTotal: len(fresh)}}
	var ids, names []string
	for _, v := range fresh {
		ids = append(ids, v.key()+"\x00"+v.version)
		names = append(names, fmt.Sprintf("%s %s %s", v.name, v.version, v.finding.ID))
		if len(d.view.New) < wire.MaxDecisionFindings {
			d.view.New = append(d.view.New, wire.NewFinding{Name: v.name, Version: v.version, Advisory: v.finding.ID,
				Severity: v.finding.Severity, EPSS: v.epss})
		}
	}
	// The id stands for exactly these new findings of this scope on this host: another one asks anew.
	slices.Sort(ids)
	sum := sha256.Sum256([]byte(strings.Join(append([]string{node, scope}, ids...), "\x01")))
	d.view.ID = hex.EncodeToString(sum[:16])
	return &protocol.Weighing{Verdict: protocol.VerdictDecide, New: named(names)}, d
}

func scoreOf(v vulnerability) float64 {
	if v.epss == nil {
		return -1
	}
	return *v.epss
}

// named: the first maxNewNamed of list, and how many more there are.
func named(list []string) []string {
	if len(list) <= maxNewNamed {
		return list
	}
	return append(slices.Clone(list[:maxNewNamed]), fmt.Sprintf("and %d more", len(list)-maxNewNamed))
}

// packagesOf stands for the packages of a location: a decision holds only for those it was weighed against.
func packagesOf(loc *inventory.Location) string {
	var list []string
	for _, pkg := range loc.Packages {
		list = append(list, pkg.Name+"@"+pkg.Version)
	}
	slices.Sort(list)
	sum := sha256.Sum256([]byte(strings.Join(list, "\x00")))
	return hex.EncodeToString(sum[:])
}

// keepDecision and dropDecision: one per scope of a host. Called with p.mu held.
func (p *Packages) keepDecision(node, scope string, d decision) {
	if p.decisions[node] == nil {
		p.decisions[node] = map[string]decision{}
	}
	p.decisions[node][scope] = d
	for len(p.decisions[node]) > maxDecisions {
		oldest, at := "", time.Time{}
		for s, k := range p.decisions[node] {
			if oldest == "" || k.view.At.Before(at) {
				oldest, at = s, k.view.At
			}
		}
		delete(p.decisions[node], oldest)
	}
	delete(p.views, node)
}

func (p *Packages) dropDecision(node, scope string) {
	if _, ok := p.decisions[node][scope]; ok {
		delete(p.decisions[node], scope)
		delete(p.views, node)
	}
}

// openDecisions: the decisions that still hold - the location has the packages they were weighed against and may
// still be updated. By scope. Called with p.mu held.
func (p *Packages) openDecisions(node string) map[string]wire.DecisionView {
	out := map[string]wire.DecisionView{}
	for scope, d := range p.decisions[node] {
		if loc := p.location(node, scope); loc != nil && loc.Update && packagesOf(loc) == d.base {
			out[scope] = d.view
		}
	}
	return out
}

// decisionViews: openDecisions in the order of their scopes. Called with p.mu held.
func (p *Packages) decisionViews(node string) []wire.DecisionView {
	open := p.openDecisions(node)
	var out []wire.DecisionView
	for _, scope := range slices.Sorted(maps.Keys(open)) {
		out = append(out, open[scope])
	}
	return out
}

// DecisionScope: the scope of the open decision id of a host; "" when there is none (any more).
func (p *Packages) DecisionScope(node, id string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for scope, d := range p.openDecisions(node) {
		if d.ID == id {
			return scope
		}
	}
	return ""
}

// acceptCommand starts the command of a client that took a decision: accept_findings:<id> (ADR-0292).
const acceptCommand = "accept_findings:"

// acceptance is the decision a person took for one job.
type acceptance struct{ jobID, id string }

// setAccepted keeps the decision for the job that is about to go out: one per host, as a host runs one job at a time.
// It lives in memory only: after a restart of the hub the plan is weighed without it, and the person is asked again.
func (s *Server) setAccepted(node, jobID, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accepted == nil {
		s.accepted = map[string]acceptance{}
	}
	s.accepted[node] = acceptance{jobID, id}
}

// acceptedFor: the decision taken for a job, "" without one.
func (s *Server) acceptedFor(node, jobID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.accepted[node]; a.jobID == jobID {
		return a.id
	}
	return ""
}
