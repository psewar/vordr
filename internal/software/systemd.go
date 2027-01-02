package software

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/runner"
)

// unitProperties are what is asked of a unit. ExecStart and Environment are properties too: they are not asked for.
const unitProperties = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,Type,Result,ActiveEnterTimestamp," +
	"InactiveEnterTimestamp,ConditionResult,ConditionTimestamp"

// systemdServices reads the units with one call. A pattern with * finds the units systemd has loaded: those that run,
// failed or start with the host. One that is disabled and stopped is found by its whole name.
func systemdServices(run runner.Runner) Services {
	return func(ctx context.Context, patterns []string) ([]Entry, bool) {
		args := []string{"show", "--all", "--no-pager", "--property=" + unitProperties, "--"}
		for _, p := range patterns {
			args = append(args, strings.TrimSuffix(p, unitSuffix)+unitSuffix)
		}
		// Timestamps are written in the time zone and language of the caller.
		res := run.Run(ctx, []string{"LC_ALL=C", "TZ=UTC"}, "systemctl", args...)
		if !res.Ran() || res.ExitCode != 0 {
			return nil, false
		}
		// Systemd also keeps units it knows from a reference alone. A pattern finds those too, and none of them is missing:
		// only a service agent.yaml names in full is.
		return slices.DeleteFunc(parseUnits(string(res.Stdout)), func(e Entry) bool {
			return e.State == StateMissing && !slices.Contains(args, e.Name+unitSuffix)
		}), true
	}
}

// parseUnits reads blocks of Key=value lines, one block per unit with an empty line in between.
func parseUnits(out string) []Entry {
	var entries []Entry
	for _, block := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n\n") {
		p := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				p[k] = v
			}
		}
		if p["Id"] != "" {
			entries = append(entries, unit(p))
		}
	}
	return entries
}

func unit(p map[string]string) Entry {
	e := Entry{Name: strings.TrimSuffix(p["Id"], unitSuffix), Start: unitStart(p["UnitFileState"])}
	if p["LoadState"] == "not-found" {
		e.State, e.Start = StateMissing, StartUnknown
		return e
	}
	if d := p["Description"]; d != p["Id"] && d != e.Name {
		e.Description = d
	}
	since := ""
	switch p["ActiveState"] {
	case "active", "reloading", "refreshing", "maintenance":
		e.State, since = StateRunning, p["ActiveEnterTimestamp"]
	case "activating":
		e.State = StateStarting
		if strings.HasPrefix(p["SubState"], "auto-restart") {
			e.State = StateRestarting
		}
	case "deactivating":
		e.State = StateStopping
	case "failed":
		e.State, since = StateFailed, p["InactiveEnterTimestamp"]
	case "inactive":
		e.State, since = StateStopped, p["InactiveEnterTimestamp"]
		// Asked and answered no: the unit says itself that this host is not one to run it on.
		if p["ConditionResult"] == "no" && p["ConditionTimestamp"] != "" {
			e.State = StateSkipped
		} else if p["Type"] == "oneshot" && p["Result"] == "success" && since != "" {
			e.State = StateCompleted
		}
	default:
		e.State = StateUnknown
	}
	e.Since = unitTime(since)
	return e
}

func unitStart(fileState string) Start {
	switch fileState {
	case "enabled", "enabled-runtime":
		return StartAuto
	case "disabled", "masked", "masked-runtime":
		return StartDisabled
	case "static", "indirect", "alias", "linked", "linked-runtime", "generated", "transient":
		return StartManual
	}
	return StartUnknown
}

// unitTime reads "Tue 2026-12-30 01:00:00 UTC"; the zero time for "" and "n/a", which stand for never.
func unitTime(s string) time.Time {
	if s == "" || s == "n/a" {
		return time.Time{}
	}
	t, err := time.Parse("Mon 2006-01-02 15:04:05 MST", s)
	if err != nil {
		return time.Time{}
	}
	return t
}
