package hub

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/psewar/vordr/internal/software"
)

// ReasonSoftwareNotRunning: a container or service of the host is down, and its agent.yaml says that this is a problem
// (software.problem, ADR-0288).
const ReasonSoftwareNotRunning = "software_not_running"

// HostSoftware keeps the last software report of each host (ADR-0288), one file per host in <state_dir>/software, so
// that a restart of the hub does not leave its clients without the list until the next check. No history.
type HostSoftware struct {
	dir string

	mu    sync.Mutex
	hosts map[string]*software.Report // replaced, never changed in place
}

// NewHostSoftware loads what an earlier hub kept in stateDir, bounded as it would be when it came now.
func NewHostSoftware(stateDir string, logger *log.Logger) (*HostSoftware, error) {
	s := &HostSoftware{dir: filepath.Join(stateDir, "software"), hosts: map[string]*software.Report{}}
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
		var r software.Report
		if err := json.Unmarshal(raw, &r); err != nil || !nodePattern.MatchString(node) {
			logger.Printf("software: %s unreadable, left out: %v", f, err)
			continue
		}
		if o := boundSoftware(&r); !o.taken() {
			logger.Printf("software: what is stored of %s is out of bounds, left out: %v", node, o.notTaken())
			continue
		}
		s.hosts[node] = &r
	}
	return s, nil
}

// Set keeps a host's newest report; the caller has bounded it (boundSoftware).
func (s *HostSoftware) Set(node string, r software.Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts[node] = &r
	return saveList(s.file(node), r)
}

// Forget drops what the hub keeps of a host (the host was forgotten at the hub).
func (s *HostSoftware) Forget(node string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.hosts, node)
	_ = os.Remove(s.file(node)) // absent already is just as good
}

// View is a host's last report, nil before the first. The caller does not change it.
func (s *HostSoftware) View(node string) *software.Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts[node]
}

func (s *HostSoftware) file(node string) string { return filepath.Join(s.dir, node+".json") }

// boundSoftware checks every field and refuses the report whole at the first one out of its bound: with an entry left
// out, a container would look as if it were gone. A state, health or reason this hub does not know is kept.
func boundSoftware(r *software.Report) *outOfBounds {
	o := newOutOfBounds()
	if o.refuse("kinds", listBound(r.Kinds, maxSoftwareKinds, func(k software.Kind) string { return keyBound(string(k)) })) ||
		o.refuse("unread", entriesBound(len(r.Unread), maxSoftwareKinds)) ||
		o.refuse("entries", entriesBound(len(r.Entries), software.MaxEntries)) {
		return o
	}
	for _, u := range r.Unread {
		if o.refuse("unread[].kind", keyBound(string(u.Kind))) ||
			o.refuse("unread[].reason", keyBound(string(u.Reason))) {
			return o
		}
	}
	text := func(s string) string { return textBound(s, software.MaxTextLen) }
	for _, e := range r.Entries {
		if o.refuse("entries[].kind", keyBound(string(e.Kind))) ||
			o.refuse("entries[].name", nameBound(e.Name, software.MaxTextLen, func(s string) bool { return s != "" && text(s) == "" })) ||
			o.refuse("entries[].description", text(e.Description)) ||
			o.refuse("entries[].project", text(e.Project)) ||
			o.refuse("entries[].service", text(e.Service)) ||
			o.refuse("entries[].image", text(e.Image)) ||
			o.refuse("entries[].state", keyBound(string(e.State))) ||
			o.refuse("entries[].health", optional(string(e.Health), keyBound)) ||
			o.refuse("entries[].start", keyBound(string(e.Start))) {
			return o
		}
	}
	return o
}

// maxSoftwareKinds: containers and services today; room for those of a newer agent.
const maxSoftwareKinds = 16

// softwareFields is what the event log keeps of a report: counts and codes, no name.
func softwareFields(r software.Report) map[string]any {
	f := map[string]any{"entries": len(r.Entries), "down": r.Down()}
	if len(r.Unread) > 0 {
		unread := map[string]string{}
		for _, u := range r.Unread {
			unread[string(u.Kind)] = string(u.Reason)
		}
		f["unread"] = unread
	}
	if r.Cut {
		f["cut"] = true
	}
	return f
}
