package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/sigma"
	"github.com/psewar/vordr/internal/wire"
)

// DetectionConfig is the detection section of hub.yaml (ADR-0251). Without it the hub announces no detection, and
// agents send no events.
type DetectionConfig struct {
	// Rules: the folder of Sigma rules, read with all its subfolders.
	Rules string `yaml:"rules"`
	// MinLevel: rules below this level are left out; default medium.
	MinLevel string `yaml:"min_level"`
	// KeepDays: a rule whose last match on a host is older than this is gone from its view; default 30.
	KeepDays int `yaml:"keep_days"`
	// ReloadHours: how often the hub reads the rules folder again; default 24.
	ReloadHours int `yaml:"reload_hours"`
}

const (
	defaultDetectionMinLevel = string(sigma.Medium)
	defaultDetectionKeepDays = 30
	defaultDetectionReloadH  = 24
	// maxDetectionFieldLen: what the hub keeps of one field of a matched event; a script block is cut to its start.
	maxDetectionFieldLen = 512
	maxDetectionTags     = 16
	maxKeywordFields     = 16
)

func (d *DetectionConfig) applyDefaults() {
	if d.MinLevel == "" {
		d.MinLevel = defaultDetectionMinLevel
	}
	if d.KeepDays == 0 {
		d.KeepDays = defaultDetectionKeepDays
	}
	if d.ReloadHours == 0 {
		d.ReloadHours = defaultDetectionReloadH
	}
}

func (d *DetectionConfig) check() []string {
	var out []string
	if d.Rules == "" {
		out = append(out, "detection.rules: required (the folder of Sigma rules)")
	} else if fi, err := os.Stat(d.Rules); err != nil || !fi.IsDir() {
		out = append(out, fmt.Sprintf("detection.rules: %s is not a readable folder", d.Rules))
	}
	if _, ok := sigma.ParseLevel(d.MinLevel); !ok {
		out = append(out, "detection.min_level: must be informational, low, medium, high or critical")
	}
	if d.KeepDays < 1 || d.KeepDays > 365 {
		out = append(out, "detection.keep_days: must be between 1 and 365")
	}
	if d.ReloadHours < 1 || d.ReloadHours > 168 {
		out = append(out, "detection.reload_hours: must be between 1 and 168")
	}
	return out
}

// Detection evaluates the Sigma rules on the events the hosts send and keeps, per host, one entry per matching rule in
// <state_dir>/detection, and the calls marked as known in <state_dir>/detection-known.json. The events themselves are not
// kept.
type Detection struct {
	cfg DetectionConfig
	dir string
	now func() time.Time
	log *log.Logger

	rulesMu  sync.RWMutex
	rules    *sigma.Set
	loadedAt time.Time
	skipped  sigma.Skipped

	mu        sync.Mutex
	hosts     map[string]*hostDetection
	marks     map[string]*callMark // by call
	marksFile string
}

// hostDetection is what the hub keeps of one host; Drops counts dropped events per hour for the last 24 hours.
type hostDetection struct {
	View  wire.DetectionView `json:"view"`
	Drops []dropHour         `json:"drops,omitempty"`
}

type dropHour struct {
	Hour time.Time `json:"hour"`
	N    int       `json:"n"`
}

// DetectionMatch is one rule that matched in a batch, for the event log.
type DetectionMatch struct {
	Rule, Level string
	Count       int
	// Known: how many of Count are known, by a person's mark (ADR-0259) or a signature (ADR-0268).
	Known int
}

// NewDetection loads the rules and what an earlier hub kept in stateDir. A rules folder that cannot be read stops the
// hub: check-config says so beforehand.
func NewDetection(stateDir string, cfg DetectionConfig, now func() time.Time, logger *log.Logger) (*Detection, error) {
	d := &Detection{cfg: cfg, dir: filepath.Join(stateDir, "detection"), now: now, log: logger,
		hosts: map[string]*hostDetection{}, marks: map[string]*callMark{},
		marksFile: filepath.Join(stateDir, "detection-known.json")} // beside the folder: in it, a host could have that name
	if err := d.Reload(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(d.dir, "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		node := strings.TrimSuffix(filepath.Base(f), ".json")
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var h hostDetection
		if err := json.Unmarshal(raw, &h); err != nil || !nodePattern.MatchString(node) {
			logger.Printf("detection: %s unreadable, left out: %v", f, err)
			continue
		}
		if len(h.View.Matches) > wire.MaxDetectionMatches {
			h.View.Matches = h.View.Matches[:wire.MaxDetectionMatches]
		}
		for i := range h.View.Matches {
			splitOldMatch(&h.View.Matches[i])
		}
		d.hosts[node] = &h
	}
	if err := d.loadMarks(); err != nil {
		return nil, err
	}
	return d, nil
}

// Reload reads the rules folder again; on an error the rules loaded before stay.
func (d *Detection) Reload() error {
	min, _ := sigma.ParseLevel(d.cfg.MinLevel)
	set, skipped, err := sigma.Load(d.cfg.Rules, min)
	if err != nil {
		return err
	}
	d.rulesMu.Lock()
	d.rules, d.skipped, d.loadedAt = set, skipped, d.now()
	d.rulesMu.Unlock()
	return nil
}

// Run reloads the rules every reload_hours until ctx ends; changed tells the views.
func (d *Detection) Run(ctx context.Context, changed func()) {
	t := time.NewTicker(time.Duration(d.cfg.ReloadHours) * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := d.Reload(); err != nil {
				d.log.Printf("detection: rules not reloaded, the loaded ones stay: %v", err)
			}
			changed()
		}
	}
}

// Take evaluates a host's batch, which the caller has bounded (boundEvents), and keeps its matches. It returns each
// rule that matched, with how often in this batch.
func (d *Detection) Take(node string, b detection.Batch) ([]DetectionMatch, error) {
	now := d.now()
	d.rulesMu.RLock()
	rules := d.rules
	d.rulesMu.RUnlock()
	type hit struct {
		rule  *sigma.Rule
		ev    detection.Event
		n     int
		first time.Time
		at    time.Time
		calls []wire.DetectionCallView
		// script is the last script that matched. A record number counts in its channel alone.
		script struct {
			channel string
			record  uint64
		}
	}
	hits := map[string]*hit{}
	var order []string
	for _, ev := range b.Events {
		for _, r := range rules.Match(ev) {
			k := ruleKey(r)
			h := hits[k]
			if h == nil {
				h = &hit{rule: r}
				hits[k] = h
				order = append(order, k)
			}
			if ev.IsScriptBlock() {
				if h.script.channel == ev.Channel && h.script.record == ev.Record {
					continue // another piece of the same script: it ran once
				}
				h.script.channel, h.script.record = ev.Channel, ev.Record
			}
			h.n++
			if h.n == 1 || ev.Time.Before(h.first) {
				h.first = ev.Time
			}
			if h.n == 1 || !ev.Time.Before(h.at) {
				h.ev, h.at = ev, ev.Time
			}
			h.calls = addCall(h.calls, callOf(r, ev))
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.hosts[node]
	if h == nil {
		h = &hostDetection{}
		d.hosts[node] = h
	}
	h.View.LastEvents = now
	h.View.Channels = slices.Clone(b.Channels)
	if b.Dropped > 0 {
		at := now
		h.View.DroppedAt = &at
		hour := now.Truncate(time.Hour)
		if n := len(h.Drops); n > 0 && h.Drops[n-1].Hour.Equal(hour) {
			h.Drops[n-1].N += b.Dropped
		} else {
			h.Drops = append(h.Drops, dropHour{Hour: hour, N: b.Dropped})
		}
	}
	h.Drops = slices.DeleteFunc(h.Drops, func(x dropHour) bool { return now.Sub(x.Hour) > 24*time.Hour })
	marksChanged := d.dropOldMarks(now) // first: a known call that returns after keep_days must not find its old mark
	d.prune(h, now)
	var out []DetectionMatch
	for _, k := range order {
		x := hits[k]
		i := slices.IndexFunc(h.View.Matches, func(m wire.DetectionMatchView) bool { return m.Rule == k })
		m := wire.DetectionMatchView{Rule: k, First: x.first}
		if i >= 0 {
			m = h.View.Matches[i]
			h.View.Matches = slices.Delete(h.View.Matches, i, i+1)
		}
		m.Title, m.Level, m.Author, m.Path = x.rule.Title, string(x.rule.Level), x.rule.Author, x.rule.Path
		m.Tags = attackTags(x.rule.Tags)
		m.Channel, m.EventID, m.Count = x.ev.Channel, x.ev.ID, m.Count+x.n
		if x.at.After(m.Last) {
			m.Last = x.at
		}
		if x.first.Before(m.First) {
			m.First = x.first
		}
		m.Fields = keptOf(x.rule, x.ev)
		// A new slice: views handed out hold the old one.
		m.Calls = slices.Clone(m.Calls)
		known := 0
		for _, c := range x.calls {
			m.Calls = addCall(m.Calls, c)
			if d.knownAs(k, c) != nil {
				known += c.Count
			}
			if mark := d.marks[c.ID]; mark != nil && now.Sub(mark.Seen) >= seenStep {
				mark.Seen, marksChanged = now, true
			}
		}
		h.View.Matches = append(h.View.Matches, m)
		out = append(out, DetectionMatch{Rule: k, Level: m.Level, Count: x.n, Known: known})
	}
	d.prune(h, now)
	err := saveList(d.file(node), h)
	if marksChanged {
		err = errors.Join(err, d.saveMarks())
	}
	return out, err
}

// prune drops the matches older than keep_days and keeps the newest MaxDetectionMatches, newest first.
func (d *Detection) prune(h *hostDetection, now time.Time) {
	h.View.Matches = slices.DeleteFunc(h.View.Matches, func(m wire.DetectionMatchView) bool {
		return now.Sub(m.Last) > d.keep()
	})
	slices.SortStableFunc(h.View.Matches, func(a, b wire.DetectionMatchView) int { return b.Last.Compare(a.Last) })
	if len(h.View.Matches) > wire.MaxDetectionMatches {
		h.View.Matches = h.View.Matches[:wire.MaxDetectionMatches]
	}
	d.pruneCalls(h.View.Matches, now)
}

// View is a host's detection as Home Assistant and other clients see it; nil before its first events.
func (d *Detection) View(node string) *wire.DetectionView {
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.hosts[node]
	if h == nil {
		return nil
	}
	v := h.View
	v.Matches = slices.DeleteFunc(slices.Clone(v.Matches), func(m wire.DetectionMatchView) bool {
		return now.Sub(m.Last) > d.keep()
	})
	for i := range v.Matches {
		m := &v.Matches[i]
		m.Calls = slices.Clone(m.Calls)
		for j := range m.Calls {
			m.Calls[j].Known = d.knownAs(m.Rule, m.Calls[j])
		}
	}
	v.Dropped = 0
	for _, x := range h.Drops {
		if now.Sub(x.Hour) <= 24*time.Hour {
			v.Dropped += x.N
		}
	}
	return &v
}

// RulesView is what the hub evaluates.
func (d *Detection) RulesView() *wire.DetectionRulesView {
	d.rulesMu.RLock()
	defer d.rulesMu.RUnlock()
	v := &wire.DetectionRulesView{Rules: d.rules.Len(), LoadedAt: d.loadedAt}
	if len(d.skipped) > 0 {
		v.Skipped = map[string]int{}
		for k, n := range d.skipped {
			v.Skipped[k] = n
		}
	}
	return v
}

// Forget drops what the hub keeps of a host.
func (d *Detection) Forget(node string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.hosts, node)
	_ = os.Remove(d.file(node)) // absent already is just as good
}

func (d *Detection) file(node string) string { return filepath.Join(d.dir, node+".json") }

// ruleKey names a rule in the views: its id, or its path below the rules folder when it has none.
func ruleKey(r *sigma.Rule) string {
	if r.ID != "" {
		return r.ID
	}
	return r.Path
}

// matchedFields: the fields the rule looks at; a keyword rule searches all of them, so the first maxKeywordFields by
// name are kept.
func matchedFields(r *sigma.Rule, ev detection.Event) []string {
	if !r.Keywords() {
		return r.Fields(ev)
	}
	names := slices.Sorted(maps.Keys(ev.Fields))
	if len(names) > maxKeywordFields {
		names = names[:maxKeywordFields]
	}
	return names
}

func attackTags(tags []string) []string {
	var out []string
	for _, t := range tags {
		if strings.HasPrefix(t, "attack.") && len(out) < maxDetectionTags {
			out = append(out, t)
		}
	}
	return out
}

// keptFields are the named fields of a matched event, cut to maxDetectionFieldLen, without control characters but line
// breaks and tabs.
func keptFields(fields map[string]string, names []string) map[string]string {
	out := map[string]string{}
	for _, n := range names {
		v, ok := fields[n]
		if !ok {
			continue
		}
		v = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
				return unicode.ReplacementChar
			}
			return r
		}, strings.ToValidUTF8(v, string(unicode.ReplacementChar)))
		if len(v) > maxDetectionFieldLen {
			cut := maxDetectionFieldLen
			for cut > 0 && !utf8RuneStart(v[cut]) {
				cut--
			}
			v = v[:cut]
		}
		out[n] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// boundEvents checks an events message before anything of it is evaluated. It is refused whole at the first field out
// of its bound: an event left out could be the one a rule needs, and the agent's own bounds keep it within them.
func boundEvents(b *detection.Batch) *outOfBounds {
	o := newOutOfBounds()
	if o.refuse("events", entriesBound(len(b.Events), detection.MaxEventsPerMessage)) ||
		o.refuse("channels", entriesBound(len(b.Channels), detection.MaxChannels)) ||
		o.refuse("dropped", rangeBound(b.Dropped, detection.MaxDropped)) {
		return o
	}
	for _, c := range b.Channels {
		if o.refuse("channels[].name", textBound(c.Name, detection.MaxChannelLen)) ||
			o.refuse("channels[].state", keyBound(string(c.State))) {
			return o
		}
	}
	for _, e := range b.Events {
		if o.refuse("events[].channel", textBound(e.Channel, detection.MaxChannelLen)) ||
			o.refuse("events[].id", rangeBound(e.ID, 65535)) ||
			o.refuse("events[].provider", optional(e.Provider, func(s string) string {
				return textBound(s, detection.MaxProviderLen)
			})) ||
			o.refuse("events[].script", textBound(e.Script, detection.MaxScriptLen)) ||
			o.refuse("events[].user", textBound(e.User, detection.MaxUserLen)) ||
			o.refuse("events[].signer", optional(e.Signer, keyBound)) ||
			o.refuse("events[].fields", entriesBound(len(e.Fields), detection.MaxFields)) {
			return o
		}
		for k, v := range e.Fields {
			limit := detection.MaxLongFieldLen
			if k == detection.ScriptText && e.IsScriptBlock() {
				limit = detection.MaxScriptTextLen
			}
			if o.refuse("events[].fields.name", textBound(k, detection.MaxFieldNameLen)) ||
				o.refuse("events[].fields.value", lenBound(v, limit)) {
				return o
			}
		}
	}
	return o
}

// lenBound: a value that may hold line breaks (a command line, a script block), bounded only in length.
func lenBound(s string, max int) string {
	if len(s) > max {
		return dropTooLong
	}
	return ""
}

func detectionFields(matches []DetectionMatch) map[string]any {
	rules := map[string]any{}
	for _, m := range matches {
		rule := map[string]any{"level": m.Level, "count": m.Count}
		if m.Known > 0 {
			rule["known"] = m.Known
		}
		rules[m.Rule] = rule
	}
	return map[string]any{"rules": rules}
}
