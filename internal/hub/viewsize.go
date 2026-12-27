package hub

import (
	"cmp"
	"slices"

	"github.com/psewar/vordr/internal/wire"
)

// What the hub sends a client stays within what a client reads (ADR-0278). Every host's view goes to every client, and
// a snapshot holds them all in one message of at most wire.MaxMessage: a message above it ends the connection, the
// client connects again and gets the same snapshot. The lists a view shows are bounded where they are made; fitViews is
// the bound on what comes of them together, whatever a view holds, so that one host's reports never cost the other
// hosts their view.

// ReasonViewTooLarge: what the host reports makes a view larger than the hub passes on, so the view shows only who the
// host is and what it may be asked to do (ADR-0278).
const ReasonViewTooLarge = "view_too_large"

// snapshotFrame: what a snapshot holds besides the hub's view and the hosts' views - its type, the names of its fields
// and the separators between the views.
const snapshotFrame = 64 << 10

// How much of a view the hub left out.
const (
	cutNone    = ""
	cutReduced = "reduced" // everything the host reports
	cutBare    = "bare"    // and what its policy offers
)

// sentView is a host's view as a client gets it.
type sentView struct {
	view wire.HostView
	json string
	cut  string // cutNone, cutReduced, cutBare
	full int    // bytes of the whole view; what cut left out is the difference to json
}

// reducedView is v without what its host reports: who the host is, whether it is there, what the hub and the host's
// policy say, and that the view is too large. LastReport is nil, which leaves the entities that depend on a report as
// they are (HostView.LastReport); the run keeps what tells a client that it is the same run.
func reducedView(v wire.HostView) wire.HostView {
	r := wire.HostView{Node: v.Node, Device: v.Device, Online: v.Online, Power: v.Power,
		Reboot: wire.RebootView{Checked: []string{}}, Capabilities: v.Capabilities,
		NextInstall: v.NextInstall, RebootWindow: v.RebootWindow, NextReboot: v.NextReboot,
		Backup: v.Backup, AgentRelease: v.AgentRelease, AgentReleaseNoBinary: v.AgentReleaseNoBinary, Queued: v.Queued}
	if run := v.LastRun; run != nil {
		r.LastRun = &wire.RunView{State: run.State, JobID: run.JobID, Verb: run.Verb, Scope: run.Scope, By: run.By,
			Started: run.Started, Finished: run.Finished, Reason: run.Reason}
	}
	r.Problem = &wire.ProblemView{Reason: ReasonViewTooLarge, Reasons: []string{ReasonViewTooLarge}}
	if p := v.Problem; p != nil {
		r.Problem.Reasons = append(r.Problem.Reasons, p.Reasons...)
		r.Problem.CheckFailedCode = p.CheckFailedCode
	}
	return r
}

// bareView is v with nothing but names the hub checked itself: the host's, and of its run the job, the verb and the
// state. For a host whose policy alone is larger than a view may be.
func bareView(v wire.HostView) wire.HostView {
	b := wire.HostView{Node: v.Node, Device: wire.DeviceView{Name: v.Device.Name}, Online: v.Online, Power: v.Power,
		Reboot:  wire.RebootView{Checked: []string{}},
		Problem: &wire.ProblemView{Reason: ReasonViewTooLarge, Reasons: []string{ReasonViewTooLarge}}}
	if run := v.LastRun; run != nil {
		b.LastRun = &wire.RunView{State: run.State, JobID: run.JobID, Verb: run.Verb, Started: run.Started,
			Finished: run.Finished}
	}
	return b
}

// cutMore leaves more of the view out: the next step after what it left out so far. false when there is none.
func (sv *sentView) cutMore(whole wire.HostView) bool {
	switch sv.cut {
	case cutNone:
		sv.view, sv.cut = reducedView(whole), cutReduced
	case cutReduced:
		sv.view, sv.cut = bareView(whole), cutBare
	default:
		return false
	}
	sv.json = mustJSON(sv.view)
	return true
}

// fitViews turns the hosts' views into what a client gets: each within perHost bytes, and all of them together with
// the hub's view (hubBytes) within message bytes, so that a snapshot fits one message. A view above perHost is cut
// (reducedView, then bareView). When all of them together are still too large, the largest are cut first, which
// costs the fewest hosts their view. The result depends only on the views, so a snapshot and the changes after it
// agree. fits is false when even the bare views are too large together: so many hosts need another shape of snapshot
// than one message.
func fitViews(views map[string]wire.HostView, hubBytes, perHost, message int) (sent map[string]*sentView, fits bool) {
	sent = make(map[string]*sentView, len(views))
	nodes := make([]string, 0, len(views))
	total := hubBytes + snapshotFrame
	for node, v := range views {
		sv := &sentView{view: v, json: mustJSON(v)}
		sv.full = len(sv.json)
		for len(sv.json) > perHost && sv.cutMore(v) {
		}
		sent[node] = sv
		nodes = append(nodes, node)
		total += len(sv.json) + 1 // and its comma
	}
	for _, step := range []string{cutNone, cutReduced} {
		if total <= message {
			break
		}
		// The largest first; equal ones by name, so the same views always give the same cut.
		slices.SortFunc(nodes, func(a, b string) int {
			return cmp.Or(cmp.Compare(len(sent[b].json), len(sent[a].json)), cmp.Compare(a, b))
		})
		for _, node := range nodes {
			sv := sent[node]
			if total <= message {
				break
			}
			if sv.cut != step {
				continue
			}
			before := len(sv.json)
			sv.cutMore(views[node])
			total -= before - len(sv.json)
		}
	}
	return sent, total <= message
}

// fitForClients is fitViews with the bounds of /v1/ha, and logs what it cut: host_view_cut per host - with the view's
// bytes, and limit where the view alone is above it (otherwise the hosts' views together were) - and
// snapshot_too_large when the hosts are too many for one message. At most once an hour each (logPerHost): every change
// of any view comes through here.
func (s *Server) fitForClients(views map[string]wire.HostView, hubBytes int) map[string]*sentView {
	sent, fits := fitViews(views, hubBytes, wire.MaxHostView, wire.MaxMessage)
	for node, sv := range sent {
		if sv.cut == cutNone {
			continue
		}
		fields := map[string]any{"cut": sv.cut, "bytes": sv.full, "sent": len(sv.json)}
		if sv.full > wire.MaxHostView {
			fields["limit"] = wire.MaxHostView
		}
		s.logPerHost(node, "host_view_cut", fields)
	}
	if !fits {
		s.logPerHost("", "snapshot_too_large", map[string]any{"hosts": len(views), "limit": wire.MaxMessage})
	}
	return sent
}
