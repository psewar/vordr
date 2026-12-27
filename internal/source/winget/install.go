package winget

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/source"
)

// Progress of a run in percent of the whole: prechecks and plan up to pctPlan, the packages up to pctInstall, the
// verification the rest. winget downloads and installs one package after the other, so there is no download phase.
const (
	pctPlan       = 5
	pctInstall    = 95
	verifyTimeout = 10 * time.Minute

	// installerBusyCode: ERROR_INSTALL_ALREADY_RUNNING, the exit code of an MSI that found another installation going.
	installerBusyCode = 1618
	// installerHashMismatch: winget's APPINSTALLER_CLI_ERROR_INSTALLER_HASH_MISMATCH (0x8A150011, as the signed 32-bit
	// value winget reports), "the installer file's hash does not match the manifest" (ADR-0151).
	installerHashMismatch = -1978335215
)

type upgradeEvent struct {
	Event              string `json:"event"`
	ID                 string `json:"id"`
	Status             string `json:"status"`
	RebootRequired     bool   `json:"reboot_required"`
	InstallerErrorCode int64  `json:"installer_error_code"`
	ExtendedErrorCode  int64  `json:"extended_error_code"`
	ErrorType          string `json:"error_type"`
	Detail             string `json:"detail"`
}

// Install carries out one install run: prechecks, a plan from winget's list for the scope, the upgrades one after the
// other with winget's status per package, then the verification against a fresh list. Scope security finds nothing:
// winget does not classify updates. What agent.yaml holds (Held) is in no plan. Where agent.yaml allows it, the MSIX
// updates of the signed-in users follow in their sessions (ADR-0276), after everything the service installs itself.
//
// ctx bounds the run until the first package is being upgraded. An installer is never stopped half way, so the
// upgrades themselves only end at installTimeout.
func (w *Winget) Install(ctx context.Context, req source.InstallRequest, installTimeout time.Duration,
	progress func(source.Progress)) source.InstallResult {
	say := func(ph protocol.Phase, pct int, item string) {
		progress(source.Progress{Phase: ph, Percent: pct, Item: item})
	}
	timedOut := source.InstallResult{Code: protocol.CodeTimeout, Detail: "install.timeout_min reached before installing"}

	say(protocol.PhasePrechecking, 0, "")
	switch {
	case w.needsPowerShell7():
		return source.InstallResult{Code: protocol.CodeRejectedUnsupported, Detail: needsPowerShell7Detail}
	case !w.Elevated && req.Scope.Kind != protocol.ScopeApp:
		// Without elevation every machine-wide installer would ask through UAC, and nobody is there to answer.
		return source.InstallResult{Code: protocol.CodeRejectedUnsupported,
			Detail: "not elevated: only apps that agent.yaml names one by one can be upgraded (run the agent as a service)"}
	case w.Busy():
		return source.InstallResult{Code: protocol.CodeRejectedBusy, Detail: "Windows Installer is in another installation"}
	}
	if free, known := w.FreeBytes(); known && free < MinFree {
		return source.InstallResult{Code: protocol.CodePrecheckDiskSpace,
			Detail: "system drive: " + mib(free) + " free, a run needs " + mib(MinFree)}
	}
	l, res, code := w.list(ctx)
	switch {
	case ctx.Err() != nil:
		return timedOut
	case code != "":
		return source.InstallResult{Code: code, Detail: detail(l, res)}
	}
	inScope := func(id string) bool {
		if _, held := w.held(id); held {
			return false // agent.yaml holds it: no scope takes it (ADR-0229)
		}
		return req.Scope.Kind == protocol.ScopeAll || req.Scope.Kind == protocol.ScopePrograms ||
			(req.Scope.Kind == protocol.ScopeApp && strings.EqualFold(id, req.Package))
	}
	var plan []string
	own := map[string]bool{}
	for _, p := range l.Packages {
		if !IDPattern.MatchString(p.ID) || unknownVersion(p.Installed) || p.Beside != "" {
			continue // nothing an upgrade could name, compare or bring
		}
		if w.System && p.MSIX {
			continue // Windows refuses to register it for LocalSystem (ADR-0275)
		}
		own[strings.ToLower(p.ID)] = true
		if inScope(p.ID) {
			plan = append(plan, p.ID)
		}
	}
	steps := []*step{{lines: w.Lines, ids: plan}}
	if w.mayUseSessions() && req.Scope.Kind != protocol.ScopeSecurity {
		sessions, _ := w.askSessions(ctx, own)
		defer closeSessions(sessions)
		if ctx.Err() != nil {
			return timedOut
		}
		for _, s := range sessions {
			st := &step{lines: s.Lines, session: &s.Session}
			for _, p := range s.Packages {
				if !inScope(p.ID) {
					continue
				}
				st.ids = append(st.ids, p.ID)
				if !slices.ContainsFunc(plan, func(have string) bool { return strings.EqualFold(have, p.ID) }) {
					plan = append(plan, p.ID)
				}
			}
			steps = append(steps, st)
		}
	}
	steps = slices.DeleteFunc(steps, func(s *step) bool { return len(s.ids) == 0 })
	if len(steps) == 0 {
		say(protocol.PhaseVerifying, 100, "")
		return source.InstallResult{Code: protocol.CodeOK} // nothing in this scope is pending
	}
	if req.BeforeChange != nil {
		if err := req.BeforeChange(); err != nil {
			// Without the journal an interrupted run would go unnoticed; better not start.
			return source.InstallResult{Code: protocol.CodeFailedPackageManager, Detail: "run journal not written: " + err.Error()}
		}
	}
	result := source.InstallResult{Planned: len(plan), Packages: plan}

	var log strings.Builder
	started, total := 0, 0
	for _, s := range steps {
		total += len(s.ids)
	}
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), installTimeout)
	defer cancel()
	reboot := false
	var failures []string
	upgraded := 0
	for _, s := range steps {
		s.results = map[string]upgradeEvent{}
		clientMissing := false
		onLine := func(line string) {
			log.WriteString(line + "\n")
			var ev upgradeEvent
			if json.Unmarshal([]byte(line), &ev) != nil {
				return
			}
			switch ev.Event {
			case "start":
				if s.has(ev.ID) && started < total {
					say(protocol.PhaseInstalling, pctPlan+(pctInstall-pctPlan)*started/total, ev.ID)
					started++
				}
			case "result":
				s.results[strings.ToLower(ev.ID)] = ev
			case "client_missing":
				clientMissing = true
			}
		}
		up := s.lines.Lines(runCtx, onLine, w.PowerShell, w.args(withIDs(s.ids))...)
		if len(up.Stderr) > 0 {
			log.WriteString(string(up.Stderr))
		}
		result.Log = []byte(log.String())
		missing := slices.ContainsFunc(s.ids, func(id string) bool { return !s.answered(id) })
		switch {
		case clientMissing && s.session == nil:
			result.Code, result.Detail = protocol.CodeFailedPackageManager, detail(listed{Status: "client_missing", User: l.User}, up)
			return result
		case runCtx.Err() != nil && missing:
			result.Code, result.Detail = protocol.CodeTimeout, "install timeout reached while upgrading"
			return result
		case !up.Ran() && s.session == nil:
			result.Code, result.Detail = protocol.CodeFailedPackageManager, up.Err.Error()
			return result
		}
		// A session that broke off, e.g. because the user signed out, leaves its packages without a result.
		for _, id := range s.ids {
			if !s.answered(id) {
				failures = append(failures, id+": no result"+s.where())
				result.Code = first(result.Code, protocol.CodeFailedPackageManager)
				continue
			}
			ev := s.results[strings.ToLower(id)]
			// What the user's process says about a reboot counts for nothing: Windows' own signs do (Pending).
			reboot = reboot || ev.RebootRequired && s.session == nil
			if c := statusCode(ev); c != protocol.CodeOK {
				result.Code = first(result.Code, c)
				failures = append(failures, describe(ev)+s.where())
			} else if ev.Status == "Ok" { // NoApplicableUpgrade changed nothing
				upgraded++
			}
		}
	}
	// A precheck code says "nothing changed". Once other packages of the run went through, one package that could not
	// even be downloaded is a failure of the run (five upgraded, one CatalogError).
	if upgraded > 0 && strings.HasPrefix(string(result.Code), "precheck_") {
		result.Code = protocol.CodeFailedPackageManager
	}
	if result.Code != "" {
		result.Detail = clip(strings.Join(failures, "\n"))
		return result
	}

	say(protocol.PhaseVerifying, pctInstall, "")
	vctx, vcancel := context.WithTimeout(context.WithoutCancel(ctx), verifyTimeout)
	defer vcancel()
	var still []string
	for _, s := range steps {
		var after listed
		if s.session != nil {
			var ok bool
			if after, ok = w.listIn(vctx, *s.session); !ok {
				result.Code, result.Detail = protocol.CodeFailedVerification, "verification: no answer"+s.where()
				return result
			}
		} else {
			var vres runner.Result
			if after, vres, code = w.list(vctx); code != "" {
				result.Code, result.Detail = protocol.CodeFailedVerification, "verification: "+detail(after, vres)
				return result
			}
		}
		for _, p := range after.Packages {
			if p.Beside != "" {
				continue // the newest version is there; its installer left the older copy in place (ADR-0235)
			}
			if s.has(p.ID) {
				still = append(still, clip(p.ID+" "+p.Installed+" -> "+p.Available)+s.where())
			}
		}
	}
	if len(still) > 0 {
		result.Code, result.Detail = protocol.CodeFailedVerification, clip("still pending after the run: "+strings.Join(still, ", "))
		return result
	}
	say(protocol.PhaseVerifying, 100, "")
	result.Code = protocol.CodeOK
	if reboot {
		result.Code = protocol.CodeOKRebootRequired
	}
	return result
}

// step is one call of the upgrade script: the service's own (session nil) or the one in a user's session.
type step struct {
	lines   LineRunner
	session *Session
	ids     []string
	results map[string]upgradeEvent
}

func (s *step) has(id string) bool {
	return slices.ContainsFunc(s.ids, func(have string) bool { return strings.EqualFold(have, id) })
}

func (s *step) answered(id string) bool { _, ok := s.results[strings.ToLower(id)]; return ok }

// where ends a line about a package of a user's session. It names no user.
func (s *step) where() string {
	if s.session == nil {
		return ""
	}
	return " (in the user's session)"
}

// RebootRequired: what Windows records about a pending reboot.
func (w *Winget) RebootRequired() bool { return w.Pending().Required }

// statusCode maps winget's PSInstallResultStatus to a result code. A failure whose extended error code says the
// installer does not match its manifest's hash gets its own code (ADR-0151), whatever status winget files it under
// (seen: DownloadError); decided on the number, never on a text.
func statusCode(ev upgradeEvent) protocol.Code {
	switch ev.Status {
	case "Ok", "NoApplicableUpgrade":
		return protocol.CodeOK
	}
	if ev.ExtendedErrorCode == installerHashMismatch {
		return protocol.CodePrecheckHashMismatch // nothing of this package was installed
	}
	switch ev.Status {
	case "DownloadError", "CatalogError":
		return protocol.CodePrecheckRepoUnreachable // nothing of this package was installed
	case "InstallError":
		if ev.InstallerErrorCode == installerBusyCode {
			return protocol.CodeRejectedBusy
		}
	}
	return protocol.CodeFailedPackageManager
}

func describe(ev upgradeEvent) string {
	s := ev.ID + ": " + ev.Status
	if ev.InstallerErrorCode != 0 {
		s += ", installer exit code " + strconv.FormatInt(ev.InstallerErrorCode, 10)
	}
	if ev.ExtendedErrorCode != 0 {
		s += ", " + fmtCode(ev.ExtendedErrorCode)
	}
	if ev.Detail != "" {
		s += " (" + ev.ErrorType + ": " + ev.Detail + ")"
	}
	return s
}

// first keeps the first failure of a run: it says best where the run went wrong.
func first(have, next protocol.Code) protocol.Code {
	if have != "" {
		return have
	}
	return next
}

func mib(b uint64) string { return strconv.FormatUint(b>>20, 10) + " MiB" }
