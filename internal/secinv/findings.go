package secinv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The findings list: a neutral list of what a vulnerability scan reported per host (shared format 1, kind
// "security-findings"). Its values are data only. Nothing of it becomes an argument, a path to act on or a command;
// paths are compared with the inventory, and only a local file's metadata is read (ADR-0216). The list is taken whole
// or refused whole, never trimmed: a trimmed list would report findings as gone that were only cut off.

// Bounds of a findings list. They lie well above a scan's output for one host and keep a list from making the
// inventory read without end.
const (
	MaxListBytes         = 16 << 20
	MaxServers           = 10000
	MaxFindingsPerServer = 2000
	MaxPathsPerFinding   = 64
	MaxCVEsPerFinding    = 2000
	MaxTaskIDs           = 64
	MaxTextLen           = 256 // software, vendor, version, task id, server name
	MaxPathLen           = 1024
)

// ListKind is the kind of a findings list.
const ListKind = "security-findings"

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,12}$`)

// List is a findings list as the file holds it. Unknown fields are ignored: the format only grows.
type List struct {
	Format     int           `json:"format"`
	Kind       string        `json:"kind"`
	ExportedAt string        `json:"exportedAt"`
	Servers    []ServerEntry `json:"servers"`
}

// ServerEntry: the findings of one host.
type ServerEntry struct {
	Server   string    `json:"server"`
	Findings []Finding `json:"findings"`
}

// Finding is one piece of software at one version that a scan reported, with the paths it saw it at.
type Finding struct {
	Software string   `json:"software"`
	Vendor   string   `json:"vendor"`
	Version  string   `json:"version"`
	CVECount int      `json:"cveCount"`
	CVEs     []CVE    `json:"cves"`
	Paths    []string `json:"paths"`
	TaskIDs  []string `json:"taskIds"`
}

// CVE of a finding; the risk score is the scanner's and passes through.
type CVE struct {
	ID        string   `json:"id"`
	RiskScore *float64 `json:"riskScore"`
}

// ListError says which field refused a list, with a fixed code.
type ListError struct {
	Field string
	Code  string // too_large, not_json, format, kind, too_many, too_long, characters, value
}

func (e *ListError) Error() string { return e.Field + ": " + e.Code }

// ParseList reads a findings list and checks every bound before anything of it is used.
func ParseList(raw []byte) (*List, error) {
	if len(raw) > MaxListBytes {
		return nil, &ListError{"list", "too_large"}
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	var l List
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, &ListError{"list", "not_json"}
	}
	if l.Format != 1 {
		return nil, &ListError{"format", "format"}
	}
	if l.Kind != ListKind {
		return nil, &ListError{"kind", "kind"}
	}
	if err := checkText("exportedAt", l.ExportedAt, true, len(l.ExportedAt) > MaxTextLen); err != nil {
		return nil, err
	}
	if len(l.Servers) > MaxServers {
		return nil, &ListError{"servers", "too_many"}
	}
	for i, s := range l.Servers {
		f := fmt.Sprintf("servers[%d]", i)
		if err := checkText(f+".server", s.Server, false, len(s.Server) > MaxTextLen); err != nil {
			return nil, err
		}
		if len(s.Findings) > MaxFindingsPerServer {
			return nil, &ListError{f + ".findings", "too_many"}
		}
		for j, fd := range s.Findings {
			if err := CheckFinding(fmt.Sprintf("%s.findings[%d]", f, j), fd, ListBounds); err != nil {
				return nil, err
			}
		}
	}
	return &l, nil
}

// FindingBounds are the bounds of one finding. Texts are software, vendor, version and task ids; Chars counts their
// length and that of a path in characters instead of bytes.
type FindingBounds struct {
	Paths, CVEs, TaskIDs, Text, Path int
	Chars                            bool
}

// ListBounds: a finding of a findings list (ADR-0216).
var ListBounds = FindingBounds{Paths: MaxPathsPerFinding, CVEs: MaxCVEsPerFinding, TaskIDs: MaxTaskIDs,
	Text: MaxTextLen, Path: MaxPathLen}

// CheckFinding checks one finding against b; field names it in the error.
func CheckFinding(f string, fd Finding, b FindingBounds) error {
	length := func(s string) int { return len(s) }
	if b.Chars {
		length = utf8.RuneCountInString
	}
	for _, t := range []struct {
		name, value string
		empty       bool
	}{{"software", fd.Software, false}, {"vendor", fd.Vendor, true}, {"version", fd.Version, false}} {
		if err := checkText(f+"."+t.name, t.value, t.empty, length(t.value) > b.Text); err != nil {
			return err
		}
	}
	switch {
	case fd.CVECount < 0 || fd.CVECount > MaxCVEsPerFinding:
		return &ListError{f + ".cveCount", "value"}
	case len(fd.CVEs) > b.CVEs:
		return &ListError{f + ".cves", "too_many"}
	case len(fd.Paths) > b.Paths:
		return &ListError{f + ".paths", "too_many"}
	case len(fd.TaskIDs) > b.TaskIDs:
		return &ListError{f + ".taskIds", "too_many"}
	}
	for k, c := range fd.CVEs {
		if !cvePattern.MatchString(c.ID) {
			return &ListError{fmt.Sprintf("%s.cves[%d].id", f, k), "value"}
		}
	}
	for k, p := range fd.Paths {
		field := fmt.Sprintf("%s.paths[%d]", f, k)
		switch {
		case length(p) > b.Path:
			return &ListError{field, "too_long"}
		case !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl) || strings.TrimSpace(p) == "":
			return &ListError{field, "characters"}
		}
	}
	for k, id := range fd.TaskIDs {
		if err := checkText(fmt.Sprintf("%s.taskIds[%d]", f, k), id, false, length(id) > b.Text); err != nil {
			return err
		}
	}
	return nil
}

func checkText(field, s string, empty, long bool) error {
	switch {
	case long:
		return &ListError{field, "too_long"}
	case !empty && strings.TrimSpace(s) == "", !utf8.ValidString(s), strings.ContainsFunc(s, unicode.IsControl):
		return &ListError{field, "characters"}
	}
	return nil
}

// For returns the findings the list has for this host: every entry whose server is one of names, compared without
// regard to case and without the domain. A finding that two entries both report (same software, vendor and version)
// counts once, with the paths and task ids of both. matched names the entries' servers.
func (l *List) For(names ...string) (findings []Finding, matched []string) {
	want := map[string]bool{}
	for _, n := range names {
		if n = shortName(n); n != "" {
			want[n] = true
		}
	}
	index := map[string]int{}
	for _, s := range l.Servers {
		if !want[shortName(s.Server)] {
			continue
		}
		matched = append(matched, s.Server)
		for _, f := range s.Findings {
			key := strings.ToLower(f.Software + "\x00" + f.Vendor + "\x00" + f.Version)
			i, seen := index[key]
			if !seen {
				index[key] = len(findings)
				f.Paths = append([]string(nil), f.Paths...)
				f.TaskIDs = append([]string(nil), f.TaskIDs...)
				findings = append(findings, f)
				continue
			}
			findings[i].Paths = unionPaths(findings[i].Paths, f.Paths)
			findings[i].TaskIDs = union(findings[i].TaskIDs, f.TaskIDs)
			findings[i].CVECount = max(findings[i].CVECount, f.CVECount)
		}
	}
	return findings, matched
}

func shortName(n string) string {
	n, _, _ = strings.Cut(strings.TrimSpace(n), ".")
	return strings.ToLower(n)
}

// union adds what b has and a has not.
func union(a, b []string) []string {
	for _, s := range b {
		if !slices.Contains(a, s) {
			a = append(a, s)
		}
	}
	return a
}

// unionPaths is union for paths, which Windows compares without regard to case.
func unionPaths(a, b []string) []string {
	for _, p := range b {
		if !slices.ContainsFunc(a, func(x string) bool { return samePath(x, p) }) {
			a = append(a, p)
		}
	}
	return a
}
