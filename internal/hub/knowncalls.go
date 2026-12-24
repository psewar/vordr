package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/sigma"
	"github.com/psewar/vordr/internal/wire"
)

// Telling a rule's matches apart by what ran (ADR-0259, ADR-0260): exact process starts and exact PowerShell scripts that
// a person can mark as known, and the rest. A mark holds on every host, for the rules the call had matched when it was set
// (ADR-0267). A script that carries the signature of its publisher needs no mark (ADR-0268). What nobody can tell apart is known
// only until more of it comes (ADR-0270).

// callMark is a call that a person marked as known. It ends when no host ran the call for keep_days: then the call is
// reported again when it returns.
type callMark struct {
	Call  string                  `json:"call"`
	Rules []string                `json:"rules"` // a rule that matches the call later is not among them, and open
	Known wire.DetectionKnownView `json:"known"`
	Seen  time.Time               `json:"seen"` // when a host last ran it, to seenStep
}

const (
	// maxCallMarks bounds the marks of the hub over all hosts.
	maxCallMarks = 500
	// seenStep keeps a call that runs all the time from writing the marks to disk with every batch.
	seenStep = time.Hour
)

// signedBy says of a call why it is known without a mark; clients that know Signer have a text of their own.
var signedBy = map[string]string{detection.SignerMicrosoft: "signed by Microsoft"}

const (
	// AdminUnknownCall: the host's view has no such call (any more). Also a code of known_call besides ok,
	// client_not_approved, role_forbids, bad_request, already_in_state and store_failed.
	AdminUnknownCall AdminCode = "unknown_call"
	// AdminTooManyKnown: the hub has maxCallMarks known calls.
	AdminTooManyKnown AdminCode = "too_many_known"
	// AdminCallChanged: more matches came to the rest than the person saw.
	AdminCallChanged AdminCode = "call_changed"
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

// callID names an exact process start or an exact script, the same on every host; names drawn anew for each run are left
// out of it (steady.go). It is empty where the event does not say all of it, or where a value may be cut: two commands that
// differ only behind the cut must not pass for one. An older agent cuts at detection.MaxFieldLen; of a longer value nothing
// says whether what logged it, such as Sysmon, wrote all of it (ADR-0262).
func callID(ev detection.Event) string {
	var parts []string
	if isNamedScript(ev) {
		// A script run without a file has no path.
		if mayBeCut(ev.Fields["Path"]) {
			return ""
		}
		parts = []string{"script", ev.Script, ev.User, steadyPath(ev.Fields["Path"])}
	} else {
		identity, _ := processFields(ev)
		for _, n := range identity {
			if ev.Fields[n] == "" || mayBeCut(ev.Fields[n]) {
				return ""
			}
			parts = append(parts, steadyField(ev, n))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	sum := sha256.New()
	for _, v := range parts {
		fmt.Fprintf(sum, "%d:%s", len(v), v)
	}
	return hex.EncodeToString(sum.Sum(nil)[:16])
}

func mayBeCut(v string) bool { return len(v) > detection.MaxFieldLen-utf8.UTFMax }

func callOf(r *sigma.Rule, ev detection.Event) wire.DetectionCallView {
	c := wire.DetectionCallView{ID: callID(ev), Count: 1, First: ev.Time, Last: ev.Time, Fields: keptOf(r, ev)}
	// Only with an id: a call without one is counted with others that nobody signed.
	if c.ID != "" && isNamedScript(ev) && signedBy[ev.Signer] != "" {
		c.Signer = ev.Signer
	}
	return c
}

// addCall counts c in calls: with the call it is the same as, or as a new one. The rest is open again with it, since nobody
// has seen c (ADR-0270).
func addCall(calls []wire.DetectionCallView, c wire.DetectionCallView) []wire.DetectionCallView {
	i := slices.IndexFunc(calls, func(o wire.DetectionCallView) bool { return o.ID == c.ID })
	if i < 0 {
		return append(calls, c)
	}
	o := &calls[i]
	o.Count += c.Count
	o.Known = nil
	if c.Signer != "" { // the id holds the whole text: what was signed once is signed
		o.Signer = c.Signer
	}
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

// knownAs says why a call of a rule is known, nil for an open one. The caller holds d.mu.
func (d *Detection) knownAs(rule string, c wire.DetectionCallView) *wire.DetectionKnownView {
	if c.ID == "" {
		return c.Known
	}
	if m := d.marks[c.ID]; m != nil && slices.Contains(m.Rules, rule) && d.now().Sub(m.Seen) <= d.keep() {
		known := m.Known
		return &known
	}
	if why := signedBy[c.Signer]; why != "" {
		return &wire.DetectionKnownView{By: "hub", At: c.First, Reason: why}
	}
	return nil
}

// pruneCalls drops the calls older than keep_days and sorts the rest, newest last first. Of the known calls it keeps the
// newest wire.MaxDetectionKnown on the host; their marks stay. Beyond wire.MaxDetectionCalls the oldest open calls lose
// their id: they count with the rest of their rule, so no open match goes unseen.
func (d *Detection) pruneCalls(matches []wire.DetectionMatchView, now time.Time) {
	type ref struct {
		match int
		call  wire.DetectionCallView
	}
	var open, known []ref
	for i := range matches {
		m := &matches[i]
		m.Calls = slices.DeleteFunc(slices.Clone(m.Calls), func(c wire.DetectionCallView) bool { return now.Sub(c.Last) > d.keep() })
		for _, c := range m.Calls {
			switch {
			case c.ID == "":
			case d.knownAs(m.Rule, c) != nil:
				known = append(known, ref{i, c})
			default:
				open = append(open, ref{i, c})
			}
		}
	}
	oldest := func(a, b ref) int { return a.call.Last.Compare(b.call.Last) }
	remove := func(r ref) *wire.DetectionMatchView {
		m := &matches[r.match]
		m.Calls = slices.DeleteFunc(m.Calls, func(c wire.DetectionCallView) bool { return c.ID == r.call.ID })
		return m
	}
	slices.SortStableFunc(known, oldest)
	surplus := max(0, len(known)-wire.MaxDetectionKnown)
	for _, r := range known[:surplus] {
		remove(r)
	}
	slices.SortStableFunc(open, oldest)
	for _, r := range open[:max(0, len(open)+len(known)-surplus-wire.MaxDetectionCalls)] {
		m := remove(r)
		r.call.ID = ""
		m.Calls = addCall(m.Calls, r.call)
	}
	for i := range matches {
		slices.SortStableFunc(matches[i].Calls, func(a, b wire.DetectionCallView) int { return b.Last.Compare(a.Last) })
	}
}

func (d *Detection) keep() time.Duration { return time.Duration(d.cfg.KeepDays) * 24 * time.Hour }

// loadMarks reads the marks, and takes over those an earlier hub kept with the calls of each host. Without marks every call
// is open, so a damaged file does not keep the hub from starting.
func (d *Detection) loadMarks() error {
	var list []callMark
	raw, err := os.ReadFile(d.marksFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case json.Unmarshal(raw, &list) != nil:
		d.log.Printf("detection: %s unreadable: no call is known until someone marks it again", d.marksFile)
		list = nil
	}
	for _, m := range list {
		d.marks[m.Call] = &m
	}
	found := false
	for _, h := range d.hosts {
		for i := range h.View.Matches {
			m := &h.View.Matches[i]
			for j := range m.Calls {
				c := &m.Calls[j]
				if c.ID == "" || c.Known == nil {
					continue // the rest keeps its own mark (ADR-0270)
				}
				d.setMark(c.ID, []string{m.Rule}, *c.Known, c.Last)
				c.Known, found = nil, true
			}
		}
	}
	if !found {
		return nil
	}
	return d.saveMarks()
}

// setMark adds rules to the mark of a call, or sets a new one.
func (d *Detection) setMark(call string, rules []string, known wire.DetectionKnownView, seen time.Time) {
	m := callMark{Call: call, Known: known, Seen: seen}
	if old := d.marks[call]; old != nil {
		m.Rules = old.Rules
		if old.Known.At.After(known.At) {
			m.Known = old.Known
		}
		if old.Seen.After(seen) {
			m.Seen = old.Seen
		}
	}
	m.Rules = slices.Concat(m.Rules, rules)
	slices.Sort(m.Rules)
	m.Rules = slices.Compact(m.Rules)
	d.marks[call] = &m // a new one: MarkCall puts the old one back when it cannot save
}

func (d *Detection) saveMarks() error {
	list := make([]*callMark, 0, len(d.marks))
	for _, call := range slices.Sorted(maps.Keys(d.marks)) {
		list = append(list, d.marks[call])
	}
	return saveList(d.marksFile, list)
}

// dropOldMarks ends the marks of calls that no host ran for keep_days, and says whether there were any.
func (d *Detection) dropOldMarks(now time.Time) bool {
	before := len(d.marks)
	maps.DeleteFunc(d.marks, func(_ string, m *callMark) bool { return now.Sub(m.Seen) > d.keep() })
	return len(d.marks) != before
}

// MarkCall marks a call as known, or with known nil takes the mark back. node and rule say where the person saw it; the
// mark holds on every host and for every rule the call has matched so far, which it returns.
func (d *Detection) MarkCall(node, rule, call string, known *wire.DetectionKnownView) (AdminCode, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.hosts[node]
	if h == nil || call == "" || !hasCall(h, rule, call) {
		return AdminUnknownCall, nil
	}
	now := d.now()
	d.dropOldMarks(now)
	old := d.marks[call]
	marked := old != nil && slices.Contains(old.Rules, rule)
	if marked == (known != nil) {
		return AdminAlready, nil
	}
	var rules []string
	if known == nil {
		rules = old.Rules
		delete(d.marks, call)
	} else {
		if old == nil && len(d.marks) >= maxCallMarks {
			return AdminTooManyKnown, nil
		}
		for _, h := range d.hosts {
			for _, m := range h.View.Matches {
				if hasCall(h, m.Rule, call) {
					rules = append(rules, m.Rule)
				}
			}
		}
		d.setMark(call, rules, *known, now)
		rules = d.marks[call].Rules
	}
	if err := d.saveMarks(); err != nil {
		if old == nil {
			delete(d.marks, call)
		} else {
			d.marks[call] = old
		}
		d.log.Printf("detection: %v", err)
		return AdminStoreFailed, nil
	}
	return AdminOK, rules
}

// MarkRest marks the matches of a rule on one host that nobody can tell apart, its call without id, as known until another
// one comes; with known nil it takes the mark back. count is how many the person saw: what came since stays open.
func (d *Detection) MarkRest(node, rule string, count int, known *wire.DetectionKnownView) AdminCode {
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.hosts[node]
	if h == nil {
		return AdminUnknownCall
	}
	rest := restOf(h, rule)
	switch {
	case rest == nil || d.now().Sub(rest.Last) > d.keep():
		return AdminUnknownCall
	case (rest.Known != nil) == (known != nil):
		return AdminAlready
	case known != nil && rest.Count != count:
		return AdminCallChanged
	}
	old := rest.Known
	rest.Known = known
	if err := saveList(d.file(node), h); err != nil {
		rest.Known = old
		d.log.Printf("detection: %v", err)
		return AdminStoreFailed
	}
	return AdminOK
}

// restOf is the call without id of a rule, nil where the host has none.
func restOf(h *hostDetection, rule string) *wire.DetectionCallView {
	for i := range h.View.Matches {
		m := &h.View.Matches[i]
		if j := slices.IndexFunc(m.Calls, func(c wire.DetectionCallView) bool { return c.ID == "" }); m.Rule == rule && j >= 0 {
			return &m.Calls[j]
		}
	}
	return nil
}

func hasCall(h *hostDetection, rule, call string) bool {
	return slices.ContainsFunc(h.View.Matches, func(m wire.DetectionMatchView) bool {
		return m.Rule == rule && slices.ContainsFunc(m.Calls, func(c wire.DetectionCallView) bool { return c.ID == call })
	})
}

// validKnownCall says whether k has the form of its kind: a reason to mark and none to take back, and a count only to mark
// the rest, where it is required. A client from before ADR-0270 sends no count, so an empty call of its own is refused.
func validKnownCall(k wire.KnownCall) bool {
	if k.Rule == "" || nameText(k.Rule) != "" || nameText(k.Call) != "" {
		return false
	}
	if !k.Known {
		return k.Reason == "" && k.Count == 0
	}
	if k.Call == "" {
		return protocol.ValidReason(k.Reason) && k.Count > 0
	}
	return protocol.ValidReason(k.Reason) && k.Count == 0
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
	case !validKnownCall(k):
		return refused(AdminBadRequest)
	}
	fields["rule"], fields["call"], fields["known"] = k.Rule, k.Call, k.Known
	var known *wire.DetectionKnownView
	if k.Known {
		fields["reason"] = k.Reason
		known = &wire.DetectionKnownView{By: ByHA(sess.name), At: s.Now(), Reason: k.Reason}
	}
	var code AdminCode
	rules := []string{k.Rule}
	if k.Call == "" {
		if k.Known {
			fields["count"] = k.Count
		}
		code = s.Detection.MarkRest(k.Node, k.Rule, k.Count, known)
	} else {
		code, rules = s.Detection.MarkCall(k.Node, k.Rule, k.Call, known)
	}
	if code != AdminOK {
		return refused(code)
	}
	fields["code"], fields["rules"] = AdminOK, rules
	s.Events.Log(k.Node, "known_call", fields)
	s.changed(k.Node)
	res.Code = string(AdminOK)
	return res
}
