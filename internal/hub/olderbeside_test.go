package hub

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/wire"
)

// Installed copies with the newest version beside them (ADR-0235): the view names them beside the counts, at most
// MaxOlderBeside, and they are no pending update, so they neither turn the install button on nor raise a problem.
func TestOlderCopiesAreShownAndNotPending(t *testing.T) {
	f := windowsFixture(t)
	older := func(n int) wire.Report {
		src := source.Report{Source: "winget", State: protocol.SourceUpToDate, CheckedAt: f.now}
		for i := range n {
			src.OlderBeside = append(src.OlderBeside, source.OlderVersion{Name: fmt.Sprintf("Example.App%d", i), Version: "4.1.0",
				Newest: "4.1.1"})
		}
		return wire.Report{T: wire.TReport, CheckedAt: f.now, Sources: []source.Report{src}}
	}
	_ = f.srv.Reg.SetReport("pc", older(1))
	v := f.view(t, "pc", f.now)
	if want := []wire.OlderVersionView{{Name: "Example.App0", Version: "4.1.0", Newest: "4.1.1"}}; !reflect.DeepEqual(v.OlderBeside, want) {
		t.Fatalf("older copies: %+v", v.OlderBeside)
	}
	if *v.Pending != 0 || *v.Installable != 0 || v.KeptBack != nil || v.Problem != nil {
		t.Fatalf("pending %d installable %d kept back %v problem %+v", *v.Pending, *v.Installable, v.KeptBack, v.Problem)
	}
	if late := f.view(t, "pc", f.now.Add(f.srv.Limits.StaleAfter*2)); late.Problem != nil &&
		slices.Contains(late.Problem.Reasons, ReasonStale) {
		t.Fatalf("an older copy makes the host stale: %+v", late.Problem)
	}
	_ = f.srv.Reg.SetReport("pc", older(wire.MaxOlderBeside+1))
	if v := f.view(t, "pc", f.now); len(v.OlderBeside) != wire.MaxOlderBeside {
		t.Fatalf("%d older copies in the view", len(v.OlderBeside))
	}
	_ = f.srv.Reg.SetReport("pc", older(0))
	if v := f.view(t, "pc", f.now); v.OlderBeside != nil {
		t.Fatalf("none: %+v", v.OlderBeside)
	}
}

// What the last inventory says about the older copies goes with them, and what the host may uninstall is offered to a
// command (ADR-0236): nothing without the verb or against the host's policy, and no copy a job could not name.
func TestTheHubOffersToUninstallAnOlderCopy(t *testing.T) {
	f, _ := securityFixture(t)
	f.host(t, "win", removeVerbs, wire.PolicySummary{OutsideWindow: true}, true)
	older := func(name, version string) source.OlderVersion {
		return source.OlderVersion{Name: name, Version: version, Newest: "9.0"}
	}
	_ = f.srv.Reg.SetReport("win", wire.Report{T: wire.TReport, CheckedAt: f.now, Sources: []source.Report{{Source: "winget",
		State: protocol.SourceUpToDate, CheckedAt: f.now, OlderBeside: []source.OlderVersion{older("Example.App", "4.1.0"),
			older("Example.App", "4.1.0"), older("Example.Used", "1.0"), older("Example.New", "1.0"), older("Example.Odd", "1 (x)")}}}})
	copies := func(allowed bool) secinv.Inventory {
		in := winInventory()
		in.Scopes.RemoveOlder = allowed
		in.OlderCopies = []secinv.OlderCopy{
			{ID: "Example.App", Version: "4.1.0", Blocked: []string{secinv.BlockNotMSI}},
			{ID: "Example.App", Version: "4.1.0", Removable: true},
			{ID: "Example.Used", Version: "1.0", Blocked: []string{secinv.BlockInUse}, UsedBy: []string{"service Example"}},
			{ID: "Example.Odd", Version: "1 (x)", Removable: true},
		}
		return in
	}
	if err := f.srv.Security.SetInventory("win", copies(true)); err != nil {
		t.Fatal(err)
	}
	v := f.view(t, "win", f.now)
	want := []wire.OlderVersionView{{Name: "Example.App", Version: "4.1.0", Newest: "9.0", Removable: true},
		{Name: "Example.Used", Version: "1.0", Newest: "9.0", Blocked: []string{secinv.BlockInUse}, UsedBy: []string{"service Example"}},
		{Name: "Example.New", Version: "1.0", Newest: "9.0"}, // the inventory after this report has not come yet
		{Name: "Example.Odd", Version: "1 (x)", Newest: "9.0", Removable: true}}
	if !reflect.DeepEqual(v.OlderBeside, want) {
		t.Errorf("older copies: %+v", v.OlderBeside)
	}
	if !slices.Equal(v.Capabilities.RemoveOlder, []string{"Example.App/4.1.0"}) || v.Capabilities.RemoveDotnet != nil {
		t.Errorf("capabilities: %+v", v.Capabilities)
	}
	for cmd, want := range map[string]AdminCode{
		"remove_older:Example.App/4.1.0": AdminOK,
		"remove_older:Example.Used/1.0":  AdminNotAllowed,
		"remove_older:Example.App/9.0":   AdminNotAllowed, // the newest stays
		"remove_older:Example.App":       AdminBadRequest,
		"remove_older:Example.Odd/1 (x)": AdminBadRequest,
		"remove_older:":                  AdminBadRequest,
	} {
		verb, scope, code := f.srv.Resolve("win", cmd)
		if code != want || code == AdminOK && (verb != protocol.VerbRemove || scope != "older:Example.App/4.1.0") {
			t.Errorf("%s: %s %s %s, want %s", cmd, verb, scope, code, want)
		}
	}
	// The policy does not allow it: the view still says what could go, no command may.
	if err := f.srv.Security.SetInventory("win", copies(false)); err != nil {
		t.Fatal(err)
	}
	if v := f.view(t, "win", f.now); v.Capabilities.RemoveOlder != nil || !v.OlderBeside[0].Removable {
		t.Errorf("against the policy: %+v %+v", v.Capabilities, v.OlderBeside)
	}
	// An agent that does not announce remove.
	f.host(t, "older", []protocol.Verb{protocol.VerbCheck, protocol.VerbInstall}, wire.PolicySummary{}, true)
	if err := f.srv.Security.SetInventory("older", copies(true)); err != nil {
		t.Fatal(err)
	}
	if c := f.view(t, "older", f.now).Capabilities; c.RemoveOlder != nil {
		t.Errorf("offered without the verb: %+v", c)
	}
	if _, _, code := f.srv.Resolve("older", "remove_older:Example.App/4.1.0"); code != AdminVerbUnsupported {
		t.Errorf("without the verb: %s", code)
	}
}

// What one host claims stays within the view's bounds.
func TestOlderCopiesOfAnAgentAreBounded(t *testing.T) {
	f, _ := securityFixture(t)
	f.host(t, "win", removeVerbs, wire.PolicySummary{}, true)
	in := winInventory()
	in.Scopes.RemoveOlder = true
	for i := range wire.MaxOlderBeside + 5 {
		in.OlderCopies = append(in.OlderCopies, secinv.OlderCopy{ID: fmt.Sprintf("Example.App%d", i), Version: "1", Removable: true})
	}
	long := "process " + strings.Repeat("ä", wire.MaxOlderUser)
	blocked := []string{secinv.BlockInUse, "Not a code", strings.Repeat("x", maxCodeLen+1)}
	for i := range maxBlocks {
		blocked = append(blocked, fmt.Sprintf("code_%d", i))
	}
	in.OlderCopies[0] = secinv.OlderCopy{ID: "Example.App0", Version: "1", Blocked: blocked, UsedBy: []string{long, long, long, long}}
	if err := f.srv.Security.SetInventory("win", in); err != nil {
		t.Fatal(err)
	}
	_ = f.srv.Reg.SetReport("win", wire.Report{T: wire.TReport, CheckedAt: f.now, Sources: []source.Report{{Source: "winget",
		CheckedAt: f.now, OlderBeside: []source.OlderVersion{{Name: "Example.App0", Version: "1", Newest: "2"}}}}})
	v := f.view(t, "win", f.now)
	if len(v.Capabilities.RemoveOlder) != wire.MaxOlderBeside || len(v.OlderBeside) != 1 {
		t.Fatalf("offered %d, %+v", len(v.Capabilities.RemoveOlder), v.OlderBeside)
	}
	o := v.OlderBeside[0]
	if len(o.Blocked) != maxBlocks || o.Blocked[1] != "code_0" || len(o.UsedBy) != wire.MaxOlderUsers {
		t.Errorf("%+v", o)
	}
	for _, u := range o.UsedBy {
		if len(u) > wire.MaxOlderUser+len("…") || !utf8.ValidString(u) || !strings.HasSuffix(u, "ä…") {
			t.Errorf("%d bytes: %q", len(u), u)
		}
	}
}

// An appliance's own state (ADR-0271) is a problem with its code, but the updates it offers stay known beside it.
func TestDeviceHealthKeepsTheUpdatesKnown(t *testing.T) {
	f := windowsFixture(t)
	report := func(health protocol.Code) wire.Report {
		fw := source.Report{Source: "synology-dsm-files", State: protocol.SourceUpdatesAvailable, Pending: 2,
			CheckedAt: f.now, Packages: []source.Package{{Name: "DSM", From: "7.2.1-69057", To: "7.2.1-69059"},
				{Name: "package ExampleSync", From: "4.0.2-0050", To: "4.0.3-0051"}}}
		h := source.Report{Source: source.DeviceHealth, State: protocol.SourceUpToDate, CheckedAt: f.now}
		if health != "" {
			h.State, h.Code, h.Detail = protocol.SourceCheckFailed, health, "array md2: 2 of 3 members"
		}
		return wire.Report{T: wire.TReport, CheckedAt: f.now, Sources: []source.Report{fw, h}}
	}
	_ = f.srv.Reg.SetReport("pc", report(""))
	if v := f.view(t, "pc", f.now); v.Pending == nil || *v.Pending != 2 || v.Problem != nil {
		t.Fatalf("healthy device: pending %v problem %+v", v.Pending, v.Problem)
	}
	_ = f.srv.Reg.SetReport("pc", report(protocol.CodeRaidDegraded))
	v := f.view(t, "pc", f.now)
	if v.Pending == nil || *v.Pending != 2 || v.System == nil || len(v.System.Packages) != 2 {
		t.Fatalf("degraded array hides the updates: pending %v system %+v", v.Pending, v.System)
	}
	if v.Problem == nil || v.Problem.Reason != ReasonCheckFailed || v.Problem.CheckFailedCode != protocol.CodeRaidDegraded {
		t.Fatalf("problem: %+v", v.Problem)
	}
}

// A disk or an array goes before a source whose updates could not be read; its other findings do not.
func TestDeviceHealthCodeComesFirst(t *testing.T) {
	fw := source.Report{Source: "synology-dsm-files", State: protocol.SourceCheckFailed, Code: protocol.CodeDeviceFormatUnknown}
	for health, want := range map[protocol.Code]protocol.Code{
		protocol.CodeRaidDegraded:     protocol.CodeRaidDegraded,
		protocol.CodeDiskWarning:      protocol.CodeDiskWarning,
		protocol.CodeDeviceCheckStale: protocol.CodeDeviceFormatUnknown,
	} {
		h := source.Report{Source: source.DeviceHealth, State: protocol.SourceCheckFailed, Code: health}
		if got := checkFailedCode(wire.Report{Sources: []source.Report{fw, h}}); got != want {
			t.Errorf("%s: %s, want %s", health, got, want)
		}
	}
	if got := checkFailedCode(wire.Report{Sources: []source.Report{{State: protocol.SourceUpToDate}}}); got != "" {
		t.Errorf("nothing failed: %s", got)
	}
}
