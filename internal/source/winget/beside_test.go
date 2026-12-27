package winget_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/source/winget"
	"github.com/psewar/vordr/internal/source/winget/wingettest"
)

// inPowerShell runs the list script for real, with a stand-in for winget's module.
type inPowerShell struct{ t *testing.T }

func (p inPowerShell) Run(_ context.Context, _ []string, _ string, args ...string) runner.Result {
	return wingettest.Answer(p.t, wingettest.ScriptOf(args))
}

// The list script tells an older copy with the newest version beside it from a pending update, by asking winget as an
// upgrade does (ADR-0235). Without a single clear answer the update stays pending.
func TestTheListScriptFindsOlderCopies(t *testing.T) {
	w := &winget.Winget{Run: inPowerShell{t}, PowerShell: "powershell.exe", Elevated: true, Now: time.Now,
		Pending: func() source.Reboot { return source.Reboot{} }}
	rep := w.Check(t.Context())
	var pending []string
	for _, p := range rep.Packages {
		pending = append(pending, p.Name)
	}
	if want := []string{"Example.Single", "Example.Behind", "Example.Two", "Example.Error",
		"Example.Msix", "Example.MsixInZip"}; !slices.Equal(pending, want) ||
		rep.Pending != len(want) || rep.State != protocol.SourceUpdatesAvailable {
		t.Errorf("pending: %v (%d, %s %s), want %v", pending, rep.Pending, rep.State, rep.Detail, want)
	}
	if want := []source.OlderVersion{{Name: "Example.Copies", Version: "4.1.0", Newest: "4.1.1"},
		{Name: "Example.Ahead", Version: "5.0", Newest: "5.2"}}; !slices.Equal(rep.OlderBeside, want) {
		t.Errorf("older copies: %+v, want %+v", rep.OlderBeside, want)
	}
	if got := rep.Facts["winget_unknown_version"]; got != "Example.Unknown" {
		t.Errorf("unknown version: %q", got)
	}
	if got, ok := rep.Facts[winget.FactMSIXNotByService]; ok {
		t.Errorf("a signed-in user installs MSIX packages, the report names %q", got)
	}
}

// As the service the same list leaves out what would come as an MSIX package, also one inside an archive. Where winget
// does not say what the installer is, the update stays pending (ADR-0275).
func TestTheListScriptFindsMSIXPackages(t *testing.T) {
	w := &winget.Winget{Run: inPowerShell{t}, PowerShell: `C:\Program Files\PowerShell\7\pwsh.exe`, Elevated: true, System: true,
		Now: time.Now, Pending: func() source.Reboot { return source.Reboot{} }}
	rep := w.Check(t.Context())
	var pending []string
	for _, p := range rep.Packages {
		pending = append(pending, p.Name)
	}
	if want := []string{"Example.Single", "Example.Behind", "Example.Two", "Example.Error"}; !slices.Equal(pending, want) ||
		rep.Pending != len(want) {
		t.Errorf("pending: %v (%d, %s %s), want %v", pending, rep.Pending, rep.State, rep.Detail, want)
	}
	if got := rep.Facts[winget.FactMSIXNotByService]; got != "Example.Msix, Example.MsixInZip" {
		t.Errorf("MSIX packages: %q", got)
	}
}
