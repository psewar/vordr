package software

import (
	"strings"

	"github.com/psewar/vordr/internal/live"
)

// serviceList is the part of live.Host that lists services (ADR-0256).
type serviceList interface {
	Services() ([]live.Service, error)
	ServiceStart(name string) (start live.Start, protected bool)
}

// listedServices takes the named services out of the system's whole list. Windows does not record since when a service is
// in its state.
func listedServices(host serviceList, patterns []string) ([]Entry, bool) {
	all, err := host.Services()
	if err != nil {
		return nil, false
	}
	var out []Entry
	n := naming{patterns, make([]bool, len(patterns))}
	for _, s := range all {
		if !n.names(s.Name, s.Display) {
			continue
		}
		start, _ := host.ServiceStart(s.Name)
		e := Entry{Name: s.Name, State: listedState(s.State), Start: listedStart(start)}
		if s.Display != s.Name {
			e.Description = s.Display
		}
		out = append(out, e)
	}
	return append(out, n.missing()...), true
}

// Named takes the services the patterns name out of an appliance's whole list (ADR-0290).
func Named(all []Entry, patterns []string) []Entry {
	var out []Entry
	n := naming{patterns, make([]bool, len(patterns))}
	for _, e := range all {
		if n.names(e.Name, e.Description) {
			out = append(out, e)
		}
	}
	return append(out, n.missing()...)
}

// naming matches services by name or display name, and remembers which patterns found one.
type naming struct {
	patterns []string
	found    []bool
}

func (n naming) names(name, display string) bool {
	named := false
	for i, p := range n.patterns {
		if live.Match(p, name) || display != "" && live.Match(p, display) {
			named, n.found[i] = true, true
		}
	}
	return named
}

// missing: what is named in full and not in the list.
func (n naming) missing() []Entry {
	var out []Entry
	for i, p := range n.patterns {
		if !n.found[i] && !strings.Contains(p, "*") {
			out = append(out, Entry{Name: p, State: StateMissing, Start: StartUnknown})
		}
	}
	return out
}

func listedState(s live.State) State {
	switch s {
	case live.StateRunning:
		return StateRunning
	case live.StateStopped:
		return StateStopped
	case live.StateStarting:
		return StateStarting
	case live.StateStopping:
		return StateStopping
	case live.StatePaused:
		return StatePaused
	}
	return StateUnknown
}

func listedStart(s live.Start) Start {
	switch s {
	case live.StartAuto:
		return StartAuto
	case live.StartManual:
		return StartManual
	case live.StartDisabled:
		return StartDisabled
	}
	return StartUnknown
}
