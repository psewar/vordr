// Package sigma evaluates Sigma rules (https://github.com/SigmaHQ/sigma, specification
// https://github.com/SigmaHQ/sigma-specification) on the Windows events the agents forward (ADR-0251). It reads the
// rule format itself instead of translating rules into a query language: the hub sees each event once and keeps only
// those a rule matches. A rule it cannot evaluate with the meaning its author wrote is skipped with a reason code, so
// no rule matches by a different meaning.
package sigma

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/psewar/vordr/internal/detection"
)

// Bounds of what Load reads. A Sigma rule has a few KiB and the public rule set some thousand Windows rules; both
// bounds leave room for own rules without letting a stray directory fill the hub's memory.
const (
	MaxRuleSize = 256 << 10
	MaxRules    = 20000
)

// Reasons a rule is skipped; Skipped counts them.
const (
	ReasonUnparsable  = "unparsable"  // not YAML, not a mapping, or a field of the wrong type
	ReasonUnreadable  = "unreadable"  // a file below the rules directory could not be read
	ReasonTooLarge    = "too_large"   // above MaxRuleSize
	ReasonLimit       = "limit"       // beyond MaxRules
	ReasonDuplicate   = "duplicate"   // the id of a rule loaded before
	ReasonNotRule     = "not_rule"    // a correlation or filter document, or a collection of several documents
	ReasonNotWindows  = "not_windows" // logsource product is not windows
	ReasonStatus      = "status"      // deprecated or unsupported
	ReasonLevel       = "level"       // no known level, or below the minimum
	ReasonLogsource   = "logsource"   // a service or category without a channel mapping
	ReasonAggregation = "aggregation" // counts or time frames over several events
	ReasonCondition   = "condition"   // a condition that does not parse or names no selection
	ReasonDetection   = "detection"   // a selection of a shape the specification does not define
	ReasonModifier    = "modifier"    // a modifier, or a combination of them, that is not supported
	ReasonRegex       = "regex"       // a regular expression Go's RE2 syntax does not take, e.g. a lookahead
	ReasonNotCovered  = "not_covered" // none of the rule's events is in detection.Catalog
)

// ErrNotDir is returned by Load for a path that exists but is not a directory.
var ErrNotDir = errors.New("sigma: the rules path is not a directory")

// Level is the severity a rule declares.
type Level string

const (
	Informational Level = "informational"
	Low           Level = "low"
	Medium        Level = "medium"
	High          Level = "high"
	Critical      Level = "critical"
)

// Rank orders the levels from 0 (informational) to 4 (critical); an unknown level is -1.
func (l Level) Rank() int {
	switch l {
	case Informational:
		return 0
	case Low:
		return 1
	case Medium:
		return 2
	case High:
		return 3
	case Critical:
		return 4
	}
	return -1
}

func ParseLevel(s string) (Level, bool) {
	l := Level(s)
	return l, l.Rank() >= 0
}

// Rule is one usable rule. Path is set by Load: the slash path relative to the rules directory.
type Rule struct {
	ID, Title, Author, Status, Path string
	Level                           Level
	Tags                            []string

	cond     node
	keys     []key
	fields   []string // named as the events of keys name them
	keywords bool
}

// Fields are the fields of e the rule looks at, under their names in e.Fields; Data stands for every value without a
// name. The hub keeps only these of a matched event. EventID, Channel and Provider_Name are left out: they are not part
// of Event.Fields.
func (r *Rule) Fields(e detection.Event) []string {
	var out []string
	for _, n := range r.fields {
		if _, ok := e.Fields[n]; ok {
			out = append(out, n)
		}
		out = append(out, unnamedOf(n, e.Fields)...)
	}
	return out
}

// Keywords says the rule searches the values of all fields, so Fields cannot name what it looked at.
func (r *Rule) Keywords() bool { return r.keywords }

// Skipped counts skipped rules by reason code.
type Skipped map[string]int

type key struct {
	channel string
	id      int
}

type bucket struct {
	rules []*Rule
	alias map[string]string
}

// Set is a collection of rules indexed by channel and event id: an event no rule targets costs one map lookup.
type Set struct {
	index map[key]*bucket
	n     int
}

func New(rules []*Rule) *Set {
	s := &Set{index: map[key]*bucket{}}
	for _, r := range rules {
		if r == nil {
			continue
		}
		s.n++
		for _, k := range r.keys {
			b := s.index[k]
			if b == nil {
				b = &bucket{alias: aliases[k]}
				s.index[k] = b
			}
			b.rules = append(b.rules, r)
		}
	}
	return s
}

func (s *Set) Len() int { return s.n }

// Match returns the rules that match e, in the order they were given to New.
func (s *Set) Match(e detection.Event) []*Rule {
	b, ok := s.index[key{e.Channel, e.ID}]
	if !ok {
		return nil
	}
	c := &evalCtx{fields: e.Fields, channel: e.Channel, provider: e.Provider, id: e.ID, alias: b.alias}
	var out []*Rule
	for _, r := range b.rules {
		if r.cond.eval(c) {
			out = append(out, r)
		}
	}
	return out
}

type rawRule struct {
	Title     string `yaml:"title"`
	ID        string `yaml:"id"`
	Status    string `yaml:"status"`
	Level     string `yaml:"level"`
	Author    string `yaml:"author"`
	Tags      []string
	Logsource struct {
		Product  string `yaml:"product"`
		Service  string `yaml:"service"`
		Category string `yaml:"category"`
	} `yaml:"logsource"`
	Detection   yaml.Node  `yaml:"detection"`
	Correlation *yaml.Node `yaml:"correlation"`
	Filter      *yaml.Node `yaml:"filter"`
	Action      *yaml.Node `yaml:"action"`
}

// Parse reads one rule. It returns the rule and "", or nil and the reason it is skipped. min is the lowest level kept.
func Parse(raw []byte, min Level) (*Rule, string) {
	if len(raw) > MaxRuleSize {
		return nil, ReasonTooLarge
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, ReasonUnparsable
	}
	var next yaml.Node
	switch err := dec.Decode(&next); {
	case err == nil:
		return nil, ReasonNotRule
	case !errors.Is(err, io.EOF):
		return nil, ReasonUnparsable
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, ReasonUnparsable
	}
	var rr rawRule
	if err := doc.Content[0].Decode(&rr); err != nil {
		return nil, ReasonUnparsable
	}
	switch {
	case rr.Correlation != nil || rr.Filter != nil || rr.Action != nil:
		return nil, ReasonNotRule
	case rr.Status == "deprecated" || rr.Status == "unsupported":
		return nil, ReasonStatus
	case !strings.EqualFold(rr.Logsource.Product, "windows"):
		return nil, ReasonNotWindows
	}
	level, ok := ParseLevel(strings.ToLower(rr.Level))
	if !ok || level.Rank() < min.Rank() {
		return nil, ReasonLevel
	}
	if rr.Detection.Kind == 0 {
		return nil, ReasonDetection
	}
	targets, reason := logsourceTargets(strings.ToLower(rr.Logsource.Service), strings.ToLower(rr.Logsource.Category))
	if reason != "" {
		return nil, reason
	}
	comp := compiler{fields: map[string]bool{}}
	cond, reason := comp.detection(&rr.Detection)
	if reason != "" {
		return nil, reason
	}
	keys := coveredKeys(targets, cond)
	if len(keys) == 0 {
		return nil, ReasonNotCovered
	}
	return &Rule{
		ID: rr.ID, Title: rr.Title, Author: rr.Author, Status: rr.Status, Level: level, Tags: rr.Tags,
		cond: cond, keys: keys, fields: eventFields(comp.fields, keys), keywords: comp.keywords,
	}, ""
}

// Load reads every *.yml and *.yaml below dir. A file that cannot be read or used is counted in Skipped; the error is
// only for dir itself.
func Load(dir string, min Level) (*Set, Skipped, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, ErrNotDir
	}
	skipped := Skipped{}
	var rules []*Rule
	ids := map[string]bool{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir {
				return err
			}
			skipped[ReasonUnreadable]++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if ext := strings.ToLower(filepath.Ext(p)); ext != ".yml" && ext != ".yaml" {
			return nil
		}
		r, reason := loadFile(p, d, min)
		switch {
		case reason != "":
			skipped[reason]++
			return nil
		case len(rules) >= MaxRules:
			skipped[ReasonLimit]++
			return nil
		case r.ID != "" && ids[r.ID]:
			skipped[ReasonDuplicate]++
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		r.Path = filepath.ToSlash(rel)
		ids[r.ID] = true
		rules = append(rules, r)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return New(rules), skipped, nil
}

func loadFile(p string, d fs.DirEntry, min Level) (*Rule, string) {
	if !d.Type().IsRegular() {
		return nil, ReasonUnreadable
	}
	info, err := d.Info()
	if err != nil {
		return nil, ReasonUnreadable
	}
	if info.Size() > MaxRuleSize {
		return nil, ReasonTooLarge
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, ReasonUnreadable
	}
	defer f.Close()
	// The file may have grown since Info.
	raw, err := io.ReadAll(io.LimitReader(f, MaxRuleSize+1))
	if err != nil {
		return nil, ReasonUnreadable
	}
	return Parse(raw, min)
}
