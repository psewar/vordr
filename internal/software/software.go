// Package software is which containers and named services of a host run (ADR-0288): the present state, no values, no
// history. It only reads.
package software

import (
	"time"

	"github.com/psewar/vordr/internal/images"
	"github.com/psewar/vordr/internal/protocol"
)

// Kind is what an entry is.
type Kind string

const (
	KindContainer Kind = "container"
	KindService   Kind = "service" // a systemd service unit, or a Windows service
)

// State is what an entry does now. The words are the same for every kind where the meaning is.
type State string

const (
	StateRunning    State = "running"
	StateStarting   State = "starting"
	StateStopping   State = "stopping"
	StateRestarting State = "restarting" // it ended by itself and is started again
	StatePaused     State = "paused"
	StateStopped    State = "stopped"   // a service that does not run
	StateFailed     State = "failed"    // a service that ended with an error
	StateExited     State = "exited"    // a container that ended
	StateCreated    State = "created"   // a container that never started
	StateDead       State = "dead"      // a container the engine could not remove
	StateSkipped    State = "skipped"   // a condition of its unit was not met, so systemd did not start it
	StateCompleted  State = "completed" // it did its work, ended without an error and is not meant to stay
	StateMissing    State = "missing"   // agent.yaml names it, and the host has no such service
	StateUnknown    State = "unknown"
)

// Health is what a container's own health check says.
type Health string

const (
	HealthHealthy   Health = "healthy"
	HealthUnhealthy Health = "unhealthy"
	HealthStarting  Health = "starting"
	HealthUnread    Health = "unread" // behind an allowlist proxy (ADR-0272) nobody can tell whether there is a check
)

// Start is whether an entry starts by itself: with the host, and a container also after it ended.
type Start string

const (
	StartAuto     Start = "auto"
	StartManual   Start = "manual" // something else starts it: a person, a timer, another unit
	StartDisabled Start = "disabled"
	StartUnknown  Start = "unknown"
)

// Entry is one container or service. There is no field for an environment, a command line, mounts, ports, networks or
// further labels, and none may come.
type Entry struct {
	Kind        Kind   `json:"kind"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"` // of a service, where it differs from the name
	Project     string `json:"project,omitempty"`     // the Compose project and service of a container
	Service     string `json:"service,omitempty"`
	Image       string `json:"image,omitempty"`
	State       State  `json:"state"`
	Health      Health `json:"health,omitempty"` // absent without a health check
	// Since: when it came into this state; absent where that is not known, and while it restarts again and again.
	Since time.Time `json:"since,omitzero"`
	Start Start     `json:"start"`
	// Down: it should run and does not, or its health check fails (down).
	Down bool `json:"down,omitempty"`
}

// down: a service agent.yaml names and the host does not have, what starts by itself and does not run, and a container
// whose health check fails, whoever started it. What is starting or stopping is on its way.
func (e Entry) down() bool {
	switch e.State {
	case StateMissing:
		return true
	case StateRunning:
		return e.Health == HealthUnhealthy
	case StateStarting, StateStopping, StateCompleted, StateSkipped, StateUnknown:
		return false
	}
	return e.Start == StartAuto
}

// Reason is why a kind could not be read.
type Reason string

const (
	ReasonNoEngine          Reason = images.CodeNoEngine
	ReasonEngineUnreachable Reason = images.CodeEngineUnreachable
	ReasonServices          Reason = "services_unreadable" // the service manager did not answer
)

// Unread is a kind agent.yaml asks for that could not be read. It then has no entries, which does not mean there are
// none.
type Unread struct {
	Kind   Kind   `json:"kind"`
	Reason Reason `json:"reason"`
}

// Report is what a host sends.
type Report struct {
	ReadAt  time.Time `json:"read_at"` // the look it comes from
	Kinds   []Kind    `json:"kinds"`   // those agent.yaml asks for
	Unread  []Unread  `json:"unread,omitempty"`
	Entries []Entry   `json:"entries"` // those that are down first
	// RunningOnly: only running containers can be seen here (behind an allowlist proxy, ADR-0272). One that is missing may
	// have ended, and nothing says that none did.
	RunningOnly bool `json:"running_only,omitempty"`
	// Cut: there are more entries than MaxEntries, or than fit the message.
	Cut bool `json:"cut,omitempty"`
	// Problem: agent.yaml says that an entry that is down is a problem of the host.
	Problem bool `json:"problem,omitempty"`
}

// Down counts the entries that are down.
func (r Report) Down() int {
	n := 0
	for _, e := range r.Entries {
		if e.Down {
			n++
		}
	}
	return n
}

// The bounds of a report; the hub takes none beyond them.
const (
	MaxEntries = 500
	MaxTextLen = 1024 // bytes of a name, description, image, project or service
)

// clean leaves out what the hub would refuse the whole report for; false: the name itself.
func clean(e Entry) (Entry, bool) {
	fits := func(s string) bool { return len(s) <= MaxTextLen && protocol.PlainText(s) }
	if e.Name == "" || !fits(e.Name) {
		return Entry{}, false
	}
	for _, s := range []*string{&e.Description, &e.Project, &e.Service, &e.Image} {
		if !fits(*s) {
			*s = ""
		}
	}
	return e, true
}
