package secinv

import (
	"context"
	_ "embed"
	"encoding/json"
	"strings"

	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/source/winget"
)

//go:embed winget.ps1
var wingetScript string

// MaxWingetPackages bounds the packages taken from winget's answer.
const MaxWingetPackages = 5000

// listWinget asks winget for every installed package, through the same PowerShell and module as the winget source.
// Package ids that winget could not name in an install (ARP\..., MSIX\...) are left out.
func listWinget(ctx context.Context, w *winget.Winget) WingetList {
	switch {
	case w == nil || w.Detect() != source.Present:
		return WingetList{State: WingetNotAsked}
	case w.System && !strings.HasSuffix(strings.ToLower(w.PowerShell), "pwsh.exe"):
		// As LocalSystem the module works only in PowerShell 7 (ADR-0053).
		return WingetList{State: WingetNeedsPowerShell7}
	}
	res := w.Run.Run(ctx, nil, w.PowerShell, winget.ScriptArgs(wingetScript)...)
	return parseWinget(res)
}

func parseWinget(res runner.Result) WingetList {
	var answer struct {
		Status   string `json:"status"`
		Packages []struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			Installed string `json:"installed"`
			Available string `json:"available"`
			Source    string `json:"source"`
		} `json:"packages"`
	}
	lines := strings.Split(strings.TrimSpace(string(res.Stdout)), "\n")
	switch {
	case !res.Ran() || res.ExitCode != 0:
		return WingetList{State: WingetFailed}
	case json.Unmarshal([]byte(strings.TrimSpace(lines[len(lines)-1])), &answer) != nil:
		return WingetList{State: WingetFailed}
	case answer.Status == "client_missing":
		return WingetList{State: WingetClientMissing}
	case answer.Status != "ok":
		return WingetList{State: WingetFailed}
	}
	out := WingetList{State: WingetOK, Packages: []WingetPackage{}}
	for _, p := range answer.Packages {
		if len(out.Packages) == MaxWingetPackages {
			break
		}
		if !winget.IDPattern.MatchString(p.ID) || len(p.Name) > MaxTextLen {
			continue
		}
		out.Packages = append(out.Packages, WingetPackage{ID: p.ID, Name: p.Name, Installed: p.Installed,
			Available: p.Available, Source: p.Source})
	}
	return out
}
