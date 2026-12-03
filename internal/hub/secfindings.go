package hub

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// Security findings through the hub (design/security-findings.md 6, ADR-0216): the agent of a Windows host sends its
// security inventory (system_inventory), an approved client with role operate hands the hub the host's findings list
// (/v1/ha findings), and the hub checks the one against the other with secinv.Match - the function the command on the
// host uses - after every new list and every new inventory. Nothing of the list reaches the agent; the hub reads
// nothing on the host. The host view shows the result (HostView.SecurityFindings).

// Bounds of a system_inventory (ADR-0195), beyond wire.MaxSystemInventory for the whole message. Every field is
// bounded by its kind, so that a field a newer agent adds is bounded too: a text as a path, a list, a map, a number.
// Out of a bound, the whole inventory is refused and the host keeps its last one: a trimmed inventory would make
// findings look fixed or gone that were only cut off.
const (
	maxSecinvList = 10_000 // entries of a list: products, packages, applications, libraries, a runtime's users
	maxSecinvMap  = 1024   // entries of a map: the apps of the policy
	// A file's size in bytes, the only int64 of the inventory (openssl[].size): OpenSSL's libraries are megabytes,
	// beyond maxCount, and refusing them refused the inventory of every host with OpenSSL.
	maxSecinvBytes = 1 << 40
)

// SecurityFindings keeps, per host, its last security inventory and the findings list a client handed the hub, and the
// check of the one against the other. Both are kept on disk (one file per host in <state_dir>/security), so that a
// restart keeps them, as the register keeps the hosts.
type SecurityFindings struct {
	dir string
	now func() time.Time
	log *log.Logger

	mu    sync.Mutex
	hosts map[string]*securityHost
}

// securityHost is what the hub keeps of one host, as its file holds it; view is computed from it.
type securityHost struct {
	InventoryAt *time.Time        `json:"inventory_at,omitempty"`
	Inventory   *secinv.Inventory `json:"inventory,omitempty"`
	ListAt      *time.Time        `json:"list_at,omitempty"`
	List        []secinv.Finding  `json:"list,omitempty"`
	view        *wire.SecurityFindingsView
	gen         uint64 // counts the changes, so that only the newest one's check becomes the view (update)
}

// matchFindings is secinv.Match; a variable so that a test can make a check take as long as at the bounds.
var matchFindings = secinv.Match

// NewSecurityFindings loads what an earlier hub kept in stateDir, bounded as it would be when it came now: what is out
// of bounds is left out, with one line in the service log.
func NewSecurityFindings(stateDir string, now func() time.Time, logger *log.Logger) (*SecurityFindings, error) {
	s := &SecurityFindings{dir: filepath.Join(stateDir, "security"), now: now, log: logger,
		hosts: map[string]*securityHost{}}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(s.dir, "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		node := strings.TrimSuffix(filepath.Base(f), ".json")
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var h securityHost
		if err := json.Unmarshal(raw, &h); err != nil || !nodePattern.MatchString(node) {
			logger.Printf("security findings: %s unreadable, left out: %v", f, err)
			continue
		}
		if h.Inventory != nil {
			if o := boundSystemInventory(h.Inventory); !o.taken() {
				logger.Printf("security findings: stored inventory of %s out of bounds, left out: %v", node, o.notTaken())
				h.Inventory, h.InventoryAt = nil, nil
			}
		}
		if field, why := findingsListBound(h.List); field != "" {
			logger.Printf("security findings: stored list of %s out of bounds, left out: %s %s", node, field, why)
			h.List, h.ListAt = nil, nil
		}
		h.view = securityView(&h, now())
		s.hosts[node] = &h
	}
	return s, nil
}

// SetInventory keeps a host's newest security inventory and checks its list against it.
func (s *SecurityFindings) SetInventory(node string, in secinv.Inventory) error {
	at := s.now().UTC()
	return s.update(node, func(h *securityHost) { h.Inventory, h.InventoryAt = &in, &at })
}

// SetList keeps a host's findings list, replacing the last one, and checks it against the host's inventory; an empty
// list drops the host's list.
func (s *SecurityFindings) SetList(node string, list []secinv.Finding) error {
	at := s.now().UTC()
	return s.update(node, func(h *securityHost) {
		if len(list) == 0 {
			h.List, h.ListAt = nil, nil
			return
		}
		h.List, h.ListAt = list, &at
	})
}

// update changes a host's data and stores it under the lock, and checks the list against the inventory outside it: a
// check takes up to 500 findings with 32 paths each through every entry of the inventory, seconds at the bounds, and the
// views of all other hosts wait for the lock. The view of the newest change is kept; an older check that ends later
// is dropped. Until the check ends, the host shows its last view.
func (s *SecurityFindings) update(node string, change func(h *securityHost)) error {
	s.mu.Lock()
	h := s.hosts[node]
	if h == nil {
		h = &securityHost{}
		s.hosts[node] = h
	}
	change(h)
	h.gen++
	gen, data := h.gen, *h
	path := filepath.Join(s.dir, node+".json")
	if h.Inventory == nil && h.List == nil {
		delete(s.hosts, node)
		err := os.Remove(path)
		s.mu.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	err := saveList(path, h)
	s.mu.Unlock()
	view := securityView(&data, s.now()) // the inventory and the list are replaced, never changed in place
	s.mu.Lock()
	if s.hosts[node] == h && h.gen == gen {
		h.view = view
	}
	s.mu.Unlock()
	return err
}

// Forget drops what the hub keeps of a host (the host was forgotten at the hub).
func (s *SecurityFindings) Forget(node string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.hosts, node)
	_ = os.Remove(filepath.Join(s.dir, node+".json")) // absent already is just as good
}

// View is the check of a host's list against its inventory; nil while either is missing. The caller does not change it.
func (s *SecurityFindings) View(node string) *wire.SecurityFindingsView {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.hosts[node]; h != nil {
		return h.view
	}
	return nil
}

// securityView checks h's list against its inventory, as of now (the support of a .NET major version ends by date).
func securityView(h *securityHost, now time.Time) *wire.SecurityFindingsView {
	if h.Inventory == nil || h.List == nil {
		return nil
	}
	v := &wire.SecurityFindingsView{ListAt: *h.ListAt, InventoryAt: *h.InventoryAt,
		Findings: []wire.SecurityFindingView{}, Runtimes: []wire.SecurityRuntimeView{}}
	for _, c := range matchFindings(*h.Inventory, h.List, now) {
		switch c.Status {
		case secinv.StatusPresent:
			v.Counts.Present++
		case secinv.StatusFixed:
			v.Counts.Fixed++
		case secinv.StatusNotFound:
			v.Counts.NotFound++
		default:
			v.Counts.Unknown++
		}
		if len(v.Findings) < wire.MaxSecurityFindings {
			v.Findings = append(v.Findings, wire.SecurityFindingView{Software: c.Software, Vendor: c.Vendor,
				Version: c.Version, CVECount: c.CVECount, TaskIDs: c.TaskIDs, Status: c.Status, Product: c.Product,
				Remedy: c.Remedy})
		}
	}
	for _, r := range h.Inventory.Dotnet.Runtimes {
		if len(v.Runtimes) == wire.MaxSecurityRuntimes {
			break
		}
		v.Runtimes = append(v.Runtimes, wire.SecurityRuntimeView{Name: r.Name, Version: r.Version,
			Architecture: r.Architecture, Assessment: r.Assessment, Support: r.Support, SupportEnds: r.SupportEnds,
			UsedBy: firstOf(r.UsedBy, wire.MaxSecurityRuntimeUsers), LoadedBy: firstOf(r.LoadedBy, wire.MaxSecurityRuntimeUsers)})
	}
	fitView(v)
	return v
}

func firstOf(list []string, n int) []string {
	return append([]string{}, list[:min(len(list), n)]...)
}

// shortDetail: how much of a remedy's text a view keeps when it has to shrink.
const shortDetail = 200

// fitView keeps a view within wire.MaxSecurityFindingsBytes: every host view goes to every client, a snapshot holds
// them all, and a client reads at most wire.MaxMessage. When it is larger, the remedies' texts are shortened, the
// runtimes keep 3 users and processes each, then the last findings are left out, then the last runtimes - Cut says so,
// the counts stay complete.
func fitView(v *wire.SecurityFindingsView) {
	size := func(x any) int {
		raw, _ := json.Marshal(x)
		return len(raw)
	}
	total := size(v)
	if total <= wire.MaxSecurityFindingsBytes {
		return
	}
	v.Cut = true
	for i := range v.Findings {
		if r := v.Findings[i].Remedy; r != nil && utf8.RuneCountInString(r.Detail) > shortDetail {
			r.Detail = string([]rune(r.Detail)[:shortDetail]) + "…" // the remedy is this view's own (Match)
		}
	}
	for i := range v.Runtimes {
		v.Runtimes[i].UsedBy, v.Runtimes[i].LoadedBy = firstOf(v.Runtimes[i].UsedBy, 3), firstOf(v.Runtimes[i].LoadedBy, 3)
	}
	total = size(v)
	for total > wire.MaxSecurityFindingsBytes && len(v.Findings) > 0 {
		total -= size(v.Findings[len(v.Findings)-1]) + 1 // and its comma
		v.Findings = v.Findings[:len(v.Findings)-1]
	}
	// The runtimes come from the agent, each text up to maxPathLen: they alone can be larger than the view may be.
	for total > wire.MaxSecurityFindingsBytes && len(v.Runtimes) > 0 {
		total -= size(v.Runtimes[len(v.Runtimes)-1]) + 1
		v.Runtimes = v.Runtimes[:len(v.Runtimes)-1]
	}
}

// findingsListBound: the field of a findings list out of its bound and why (the codes of secinv.ListError), "" when
// the list is within them: at most wire.MaxSecurityFindings findings, each within wire.FindingBounds.
func findingsListBound(list []secinv.Finding) (field, why string) {
	if len(list) > wire.MaxSecurityFindings {
		return "findings", dropTooMany
	}
	for i, f := range list {
		var le *secinv.ListError
		if err := secinv.CheckFinding(fmt.Sprintf("findings[%d]", i), f, wire.FindingBounds); errors.As(err, &le) {
			return le.Field, le.Code
		}
	}
	return "", ""
}

// boundSystemInventory checks every field of an inventory by its kind - texts as paths (maxPathLen bytes, UTF-8, no
// control character), lists and maps by their entries, numbers from 0 - and the format. It refuses the whole
// inventory at the first field out of its bound; it changes nothing.
func boundSystemInventory(in *secinv.Inventory) *outOfBounds {
	o := newOutOfBounds()
	if in.Format != secinv.Format {
		o.refuse("format", dropValue)
		return o
	}
	boundValue(reflect.ValueOf(in).Elem(), "", o)
	return o
}

func boundValue(v reflect.Value, field string, o *outOfBounds) {
	if !o.taken() {
		return
	}
	switch v.Kind() {
	case reflect.String:
		s := v.String()
		switch {
		case len(s) > maxPathLen:
			o.refuse(field, dropTooLong)
		case !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl):
			o.refuse(field, dropCharacters)
		}
	case reflect.Int:
		o.refuse(field, rangeBound(int(v.Int()), maxCount))
	case reflect.Int64:
		if n := v.Int(); n < 0 || n > maxSecinvBytes {
			o.refuse(field, dropValue)
		}
	case reflect.Float64:
		if f := v.Float(); math.IsNaN(f) || f < 0 || f > maxCount {
			o.refuse(field, dropValue)
		}
	case reflect.Bool:
	case reflect.Pointer:
		if !v.IsNil() {
			boundValue(v.Elem(), field, o)
		}
	case reflect.Slice:
		if o.refuse(field, entriesBound(v.Len(), maxSecinvList)) {
			return
		}
		for i := range v.Len() {
			boundValue(v.Index(i), field+"[]", o)
		}
	case reflect.Map:
		if o.refuse(field, entriesBound(v.Len(), maxSecinvMap)) {
			return
		}
		for it := v.MapRange(); it.Next(); {
			boundValue(it.Key(), field+"{}", o)
			boundValue(it.Value(), field+"{}", o)
		}
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if field != "" {
				name = field + "." + name
			}
			boundValue(v.Field(i), name, o)
		}
	default:
		o.refuse(field, dropValue) // a kind the inventory does not hold; a test keeps it so
	}
}

// findingsMessage is wire.Findings as the hub reads it: the list stays raw until takeFindings decodes it.
type findingsMessage struct {
	RequestID string          `json:"request_id"`
	Node      string          `json:"node"`
	Findings  json.RawMessage `json:"findings"`
}

// decodeFindings decodes a raw findings list one finding at a time and stops after wire.MaxSecurityFindings (true):
// 4 MiB of empty findings would be some hundred MiB in memory. Absent or null is the empty list.
func decodeFindings(raw json.RawMessage) ([]secinv.Finding, bool, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil, false, errors.New("findings: not a list")
	}
	list := []secinv.Finding{}
	for dec.More() {
		if len(list) == wire.MaxSecurityFindings {
			return nil, true, nil
		}
		var f secinv.Finding
		if err := dec.Decode(&f); err != nil {
			return nil, false, err
		}
		list = append(list, f)
	}
	return list, false, nil
}

// haFindings takes a client's findings list that is decoded already (takeFindings).
func (s *Server) haFindings(sess *haSession, f wire.Findings) wire.FindingsResult {
	res, _ := s.takeFindings(sess, f.RequestID, f.Node, func() ([]secinv.Finding, bool, error) {
		return f.Findings, false, nil
	})
	return res
}

// takeFindings takes a client's findings list for a host: only from an approved client with role operate or admin, for
// an approved host, within the bounds, whole or not at all (ADR-0216). decode is called only after the client and the
// host are checked, so that a client that may not hand in a list makes the hub hold none of it; it reports a list
// beyond wire.MaxSecurityFindings (true) before it holds more. The answer comes at once; the host's view follows.
// false: the list is no list of findings, a protocol violation.
func (s *Server) takeFindings(sess *haSession, requestID, node string,
	decode func() ([]secinv.Finding, bool, error)) (wire.FindingsResult, bool) {
	res := wire.FindingsResult{T: wire.TFindingsResult, RequestID: requestID}
	fields := map[string]any{"client": sess.name, "request_id": requestID}
	refused := func(code AdminCode) (wire.FindingsResult, bool) {
		fields["code"] = code
		s.Events.Log(node, "findings_refused", fields)
		res.Code = string(code)
		return res, true
	}
	client, ok := s.approvedClient(sess)
	switch {
	case !ok:
		return refused(AdminClientNotApproved)
	case !RoleAllowsFindings(client.Role):
		fields["role"] = EffectiveRole(client.Role)
		return refused(AdminRoleForbids)
	}
	if e, ok := s.Reg.Get(node); !ok || e.State != wire.StateApproved {
		return refused(AdminUnknownNode)
	}
	list, tooMany, err := decode()
	if err != nil {
		return res, false
	}
	field, why := "findings", dropTooMany
	if !tooMany {
		field, why = findingsListBound(list)
	}
	if field != "" {
		fields["field"], fields["why"] = field, why
		return refused(AdminBadRequest)
	}
	if err := s.Security.SetList(node, list); err != nil {
		s.Log.Printf("security findings: %v", err)
		return refused(AdminStoreFailed)
	}
	fields["findings"] = len(list)
	s.Events.Log(node, "findings", fields)
	s.changed(node)
	res.Code = string(AdminOK)
	return res, true
}
