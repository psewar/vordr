package software

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/images"
)

// Services reads the services the patterns of agent.yaml name; ok is false when the service manager did not answer.
type Services func(ctx context.Context, patterns []string) (entries []Entry, ok bool)

// Reader looks at the host. Not for concurrent use.
type Reader struct {
	Config     Config
	Containers *images.StateReader
	Services   Services
}

func NewReader(cfg Config, engine images.Engine) *Reader {
	return &Reader{Config: cfg, Containers: &images.StateReader{Engine: engine}, Services: hostServices}
}

// Look is what one look found: per kind the entries by name, or why there are none.
type Look map[Kind]Found

type Found struct {
	Entries     map[string]Entry
	Unread      Reason
	RunningOnly bool // Report.RunningOnly
}

// Look reads the kinds agent.yaml asks for.
func (r *Reader) Look(ctx context.Context) Look {
	out := Look{}
	for _, k := range r.Config.Kinds() {
		var entries []Entry
		var unread Reason
		if k == KindContainer {
			entries, unread = r.containers(ctx)
		} else if found, ok := r.Services(ctx, r.Config.Services); ok {
			entries = found
		} else {
			unread = ReasonServices
		}
		f := Found{Entries: map[string]Entry{}, Unread: unread,
			RunningOnly: k == KindContainer && r.Containers.Engine.ListOnly}
		for _, e := range entries {
			e.Kind = k
			if e, ok := clean(e); ok {
				e.Since = e.Since.UTC().Truncate(time.Second)
				e.Down = e.down()
				f.Entries[e.Name] = e
			}
		}
		out[k] = f
	}
	return out
}

func (r *Reader) containers(ctx context.Context) ([]Entry, Reason) {
	states, code := r.Containers.Read(ctx)
	if code != "" {
		return nil, Reason(code)
	}
	out := make([]Entry, 0, len(states))
	for _, s := range states {
		out = append(out, container(s))
	}
	return out, ""
}

func container(s images.ContainerState) Entry {
	e := Entry{Name: s.Name, Project: s.Service.Project, Service: s.Service.Service, Image: s.Image,
		State: containerState(s.State), Start: StartUnknown, Health: HealthUnread}
	if !s.Inspected {
		return e
	}
	e.Health = containerHealth(s.Health)
	switch s.Restart {
	case "always", "unless-stopped", "on-failure":
		e.Start = StartAuto
	default:
		e.Start = StartManual
	}
	if e.State == StateExited && s.Restart == "on-failure" && s.ExitCode == 0 {
		e.State = StateCompleted
	}
	switch e.State {
	case StateRunning, StatePaused:
		e.Since = s.StartedAt
	case StateExited, StateCompleted, StateDead:
		e.Since = s.FinishedAt
	}
	if e.State != StateRunning {
		e.Health = "" // the last answer of a check that no longer runs
	}
	return e
}

func containerState(s string) State {
	switch s {
	case "running":
		return StateRunning
	case "restarting":
		return StateRestarting
	case "paused":
		return StatePaused
	case "exited", "stopped": // "stopped" is Podman's word between running and exited
		return StateExited
	case "created", "configured", "initialized":
		return StateCreated
	case "removing", "stopping":
		return StateStopping
	case "dead":
		return StateDead
	}
	return StateUnknown
}

func containerHealth(s string) Health {
	switch h := Health(s); h {
	case HealthHealthy, HealthUnhealthy, HealthStarting:
		return h
	}
	return ""
}

// report puts the entries in order - those that are down first, so that a cut leaves out others - and bounds them.
func report(cfg Config, look Look, at time.Time) Report {
	r := Report{ReadAt: at.UTC().Truncate(time.Second), Kinds: cfg.Kinds(), Entries: []Entry{}, Problem: cfg.Problem}
	for _, k := range r.Kinds {
		f := look[k]
		if f.Unread != "" {
			r.Unread = append(r.Unread, Unread{Kind: k, Reason: f.Unread})
			continue
		}
		r.RunningOnly = r.RunningOnly || f.RunningOnly
		for _, e := range f.Entries {
			r.Entries = append(r.Entries, e)
		}
	}
	slices.SortFunc(r.Entries, func(a, b Entry) int {
		if a.Down != b.Down {
			if a.Down {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
			cmp.Compare(a.Name, b.Name))
	})
	if len(r.Entries) > MaxEntries {
		r.Entries, r.Cut = r.Entries[:MaxEntries], true
	}
	return r
}

// Once is the report of a single look, without waiting for a second one.
func (r *Reader) Once(ctx context.Context, now time.Time) Report {
	return report(r.Config, r.Look(ctx), now)
}
