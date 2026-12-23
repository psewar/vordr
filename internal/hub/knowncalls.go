package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/sigma"
	"github.com/psewar/vordr/internal/wire"
)

// Telling a rule's matches apart by what ran (ADR-0259, ADR-0260): exact process starts and exact PowerShell scripts that
// a person can mark as known, and the rest. A mark lives in the call it marks and goes with it: a known call that did not
// happen for keep_days is reported again when it returns.

const (
	// AdminUnknownCall: the host's view has no such call (any more). Also a code of known_call besides ok,
	// client_not_approved, role_forbids, bad_request, already_in_state and store_failed.
	AdminUnknownCall AdminCode = "unknown_call"
	// AdminTooManyKnown: the host has wire.MaxDetectionKnown known calls.
	AdminTooManyKnown AdminCode = "too_many_known"
)

// processFields are the fields of a process start under the names of its event log: what tells one start from another,
// and with the parent's command line what a person needs to judge it.
func processFields(ev detection.Event) (identity, shown []string) {
	switch {
	case ev.Channel == "Security" && ev.ID == 4688:
		identity = []string{"NewProcessName", "CommandLine", "ParentProcessName", "SubjectUserName"}
		return identity, identity
	case ev.Channel == "Microsoft-Windows-Sysmon/Operational" && ev.ID == 1:
		identity = []string{"Image", "CommandLine", "ParentImage", "User"}
		return identity, append(slices.Clone(identity), "ParentCommandLine")
	}
	return nil, nil
}

// isNamedScript says whether ev is an event of a PowerShell script block that the agent read completely.
func isNamedScript(ev detection.Event) bool {
	return ev.IsScriptBlock() && ev.Script != "" && ev.User != ""
}

// keptOf is what the hub keeps of a matched event: what the rule looks at, of a process start also who started it, and of
// a script the agent named its file and the SID it ran as.
func keptOf(r *sigma.Rule, ev detection.Event) map[string]string {
	_, shown := processFields(ev)
	names := append(matchedFields(r, ev), shown...)
	if !isNamedScript(ev) {
		return keptFields(ev.Fields, names)
	}
	fields := map[string]string{}
	maps.Copy(fields, ev.Fields)
	fields["UserID"] = ev.User
	return keptFields(fields, append(names, "Path", "UserID"))
}

// callID names an exact process start or an exact script. It is empty where the event does not say all of it, or where a
// value may be cut: two commands that differ only behind the cut must not pass for one. An older agent cuts at
// detection.MaxFieldLen; of a longer value nothing says whether what logged it, such as Sysmon, wrote all of it (ADR-0262).
func callID(ev detection.Event) string {
	var parts []string
	if isNamedScript(ev) {
		// A script run without a file has no path.
		parts = []string{"script", ev.Script, ev.User, ev.Fields["Path"]}
	} else {
		identity, _ := processFields(ev)
		for _, n := range identity {
			if ev.Fields[n] == "" {
				return ""
			}
			parts = append(parts, ev.Fields[n])
		}
	}
	if len(parts) == 0 {
		return ""
	}
	sum := sha256.New()
	for _, v := range parts {
		if len(v) > detection.MaxFieldLen-utf8.UTFMax {
			return ""
		}
		fmt.Fprintf(sum, "%d:%s", len(v), v)
	}
	return hex.EncodeToString(sum.Sum(nil)[:16])
}

func callOf(r *sigma.Rule, ev detection.Event) wire.DetectionCallView {
	return wire.DetectionCallView{ID: callID(ev), Count: 1, First: ev.Time, Last: ev.Time,
		Fields: keptOf(r, ev)}
}

// addCall counts c in calls: with the call it is the same as, or as a new one.
func addCall(calls []wire.DetectionCallView, c wire.DetectionCallView) []wire.DetectionCallView {
	i := slices.IndexFunc(calls, func(o wire.DetectionCallView) bool { return o.ID == c.ID })
	if i < 0 {
		return append(calls, c)
	}
	o := &calls[i]
	o.Count += c.Count
	if c.First.Before(o.First) {
		o.First = c.First
	}
	if !c.Last.Before(o.Last) {
		o.Last, o.Fields = c.Last, c.Fields
	}
	return calls
}

// splitOldMatch gives a match kept by a hub before ADR-0259 its one call without id.
func splitOldMatch(m *wire.DetectionMatchView) {
	if len(m.Calls) == 0 {
		m.Calls = []wire.DetectionCallView{{Count: m.Count, First: m.First, Last: m.Last, Fields: m.Fields}}
	}
}

// pruneCalls drops the calls older than keep and sorts the rest, newest last first. Beyond wire.MaxDetectionCalls on
// the host the oldest open calls lose their id: they count with the rest of their rule, so no match goes unseen.
func pruneCalls(matches []wire.DetectionMatchView, now time.Time, keep time.Duration) {
	type ref struct {
		match int
		call  wire.DetectionCallView
	}
	var open []ref
	named := 0
	for i := range matches {
		m := &matches[i]
		m.Calls = slices.DeleteFunc(slices.Clone(m.Calls), func(c wire.DetectionCallView) bool { return now.Sub(c.Last) > keep })
		for _, c := range m.Calls {
			if c.ID == "" {
				continue
			}
			named++
			if c.Known == nil {
				open = append(open, ref{i, c})
			}
		}
	}
	slices.SortStableFunc(open, func(a, b ref) int { return a.call.Last.Compare(b.call.Last) })
	for _, r := range open[:min(len(open), max(0, named-wire.MaxDetectionCalls))] {
		m := &matches[r.match]
		m.Calls = slices.DeleteFunc(m.Calls, func(c wire.DetectionCallView) bool { return c.ID == r.call.ID })
		r.call.ID = ""
		m.Calls = addCall(m.Calls, r.call)
	}
	for i := range matches {
		slices.SortStableFunc(matches[i].Calls, func(a, b wire.DetectionCallView) int { return b.Last.Compare(a.Last) })
	}
}

// MarkCall marks a call of node's view as known, or with known nil takes the mark back.
func (d *Detection) MarkCall(node, rule, call string, known *wire.DetectionKnownView) AdminCode {
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.hosts[node]
	if h == nil || call == "" {
		return AdminUnknownCall
	}
	marked := 0
	var m *wire.DetectionMatchView
	at := -1
	for i := range h.View.Matches {
		for j, c := range h.View.Matches[i].Calls {
			if c.Known != nil {
				marked++
			}
			if h.View.Matches[i].Rule == rule && c.ID == call {
				m, at = &h.View.Matches[i], j
			}
		}
	}
	switch {
	case m == nil:
		return AdminUnknownCall
	case (m.Calls[at].Known != nil) == (known != nil):
		return AdminAlready
	case known != nil && marked >= wire.MaxDetectionKnown:
		return AdminTooManyKnown
	}
	before := m.Calls
	m.Calls = slices.Clone(before) // views handed out hold the old slice
	m.Calls[at].Known = known
	if err := saveList(d.file(node), h); err != nil {
		m.Calls = before
		d.log.Printf("detection: %v", err)
		return AdminStoreFailed
	}
	return AdminOK
}

// haKnownCall answers known_call. As for hold_release, the client's approval comes first, then its role and the form.
func (s *Server) haKnownCall(sess *haSession, k wire.KnownCall) wire.KnownCallResult {
	res := wire.KnownCallResult{T: wire.TKnownCallResult, RequestID: k.RequestID}
	fields := map[string]any{"client": sess.name, "request_id": k.RequestID}
	refused := func(code AdminCode) wire.KnownCallResult {
		fields["code"] = code
		s.Events.Log(k.Node, "known_call_refused", fields)
		res.Code = string(code)
		return res
	}
	client, ok := s.approvedClient(sess)
	switch {
	case !ok:
		return refused(AdminClientNotApproved)
	case !RoleAllowsKnownCall(client.Role):
		fields["role"] = EffectiveRole(client.Role)
		return refused(AdminRoleForbids)
	case k.Rule == "" || k.Call == "" || nameText(k.Rule) != "" || nameText(k.Call) != "" || k.Known && !protocol.ValidReason(k.Reason) || !k.Known && k.Reason != "":
		return refused(AdminBadRequest)
	}
	fields["rule"], fields["call"], fields["known"] = k.Rule, k.Call, k.Known
	var known *wire.DetectionKnownView
	if k.Known {
		fields["reason"] = k.Reason
		known = &wire.DetectionKnownView{By: ByHA(sess.name), At: s.Now(), Reason: k.Reason}
	}
	if code := s.Detection.MarkCall(k.Node, k.Rule, k.Call, known); code != AdminOK {
		return refused(code)
	}
	fields["code"] = AdminOK
	s.Events.Log(k.Node, "known_call", fields)
	s.changed(k.Node)
	res.Code = string(AdminOK)
	return res
}
