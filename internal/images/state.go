package images

import (
	"context"
	"strings"
	"time"
)

// ContainerState is what a host reports of one container (ADR-0288). An answer of the engine also carries the
// environment, the command line, mounts, ports and networks: neither this type nor those it is read through have a field
// for them.
type ContainerState struct {
	Name    string
	Service Service // empty for a container Compose did not create for one
	Image   string  // as the container was created with; from the list alone: "" once the tag moved
	State   string  // the engine's word: running, exited, restarting, ...
	// Inspected: the fields below were read. Behind an allowlist proxy only the list is (ADR-0272).
	Inspected  bool
	Health     string // "" without a health check
	Restart    string // the restart policy: no, always, unless-stopped, on-failure
	ExitCode   int
	StartedAt  time.Time
	FinishedAt time.Time
}

type listedState struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	Labels map[string]string `json:"Labels"`
	State  string            `json:"State"`
	// Status is the engine's text for people ("Up 3 hours (healthy)"). It is never read, only compared: a container
	// that started again since the last look has another one.
	Status string `json:"Status"`
}

func (l listedState) same(o listedState) bool {
	return l.State == o.State && l.Status == o.Status && l.Image == o.Image && strings.Join(l.Names, " ") == strings.Join(o.Names, " ")
}

type inspectedState struct {
	Name   string `json:"Name"`
	Config struct {
		Image string `json:"Image"`
	} `json:"Config"`
	State struct {
		Status     string    `json:"Status"`
		ExitCode   int       `json:"ExitCode"`
		StartedAt  time.Time `json:"StartedAt"`
		FinishedAt time.Time `json:"FinishedAt"`
		Health     *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	HostConfig struct {
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
}

// StateReader reads the containers again and again. It inspects only those whose list entry changed since the look
// before and those with a health check, whose state the list does not have as a field. Not for concurrent use.
type StateReader struct {
	Engine Engine
	seen   map[string]seenState
}

type seenState struct {
	listed listedState
	state  ContainerState
}

// Read is every container, running or not, but for those of a single "docker compose run"; behind an allowlist proxy
// only the running ones, since it refuses the list of all (ADR-0272). code says why there is no list (CodeNoEngine,
// CodeEngineUnreachable).
func (r *StateReader) Read(ctx context.Context) (states []ContainerState, code string) {
	if !r.Engine.present() {
		return nil, CodeNoEngine
	}
	path := "/containers/json?all=1"
	if r.Engine.ListOnly {
		path = "/containers/json"
	}
	var list []listedState
	if r.Engine.get(ctx, path, &list) != engineOK {
		return nil, CodeEngineUnreachable
	}
	seen := make(map[string]seenState, len(list))
	states = make([]ContainerState, 0, len(list))
	for _, l := range list {
		if !containerID.MatchString(l.ID) || len(l.Names) == 0 || l.Labels[labelOneoff] == "True" {
			continue
		}
		before, known := r.seen[l.ID]
		if !known || !before.listed.same(l) || before.state.Health != "" {
			st, ans := r.state(ctx, l)
			switch ans {
			case engineGone: // removed between the list and now
				continue
			case engineFailed:
				return nil, CodeEngineUnreachable
			}
			before = seenState{listed: l, state: st}
		}
		seen[l.ID] = before
		states = append(states, before.state)
	}
	r.seen = seen
	return states, ""
}

func (r *StateReader) state(ctx context.Context, l listedState) (ContainerState, engineAnswer) {
	st := ContainerState{Name: strings.TrimPrefix(l.Names[0], "/"), Image: l.Image, State: l.State}
	labels := containerDoc{}
	labels.Config.Labels = l.Labels
	st.Service, _ = labels.service()
	if r.Engine.ListOnly {
		if imageID.MatchString(st.Image) || bareImageID.MatchString(st.Image) {
			st.Image = ""
		}
		return st, engineOK
	}
	var d inspectedState
	if ans := r.Engine.get(ctx, "/containers/"+l.ID+"/json", &d); ans != engineOK {
		return ContainerState{}, ans
	}
	st.Inspected = true
	st.Name, st.Image, st.State = strings.TrimPrefix(d.Name, "/"), d.Config.Image, d.State.Status
	st.Restart, st.ExitCode = d.HostConfig.RestartPolicy.Name, d.State.ExitCode
	st.StartedAt, st.FinishedAt = d.State.StartedAt, d.State.FinishedAt
	if d.State.Health != nil && d.State.Health.Status != "none" { // "none": the check was turned off
		st.Health = d.State.Health.Status
	}
	return st, engineOK
}
