package secinv

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// .NET: which shared frameworks are installed, which application asks for which, and which release .NET would give it
// by its documented roll-forward rules (https://learn.microsoft.com/dotnet/core/versions/selection).

// BaseFramework is the framework every other shared framework runs on.
const BaseFramework = "Microsoft.NETCore.App"

// maxConfigBytes bounds a runtimeconfig.json; real ones have a few hundred bytes.
const maxConfigBytes = 1 << 20

// fxVersion is a framework version as .NET reads it: two to four numbers, optionally a prerelease after "-".
type fxVersion struct {
	Text       string
	Num        [4]int // a missing part is -1, as in System.Version
	Prerelease bool
}

func parseFx(text string) (fxVersion, bool) {
	v := fxVersion{Text: text, Num: [4]int{-1, -1, -1, -1}}
	numeric, pre, _ := strings.Cut(text, "-")
	v.Prerelease = pre != "" || strings.Contains(text, "-")
	parts := strings.Split(numeric, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return v, false
	}
	for i, p := range parts {
		if p == "" || len(p) > 9 || strings.Trim(p, "0123456789") != "" {
			return v, false
		}
		v.Num[i], _ = strconv.Atoi(p)
	}
	return v, true
}

func (v fxVersion) major() int { return v.Num[0] }
func (v fxVersion) minor() int { return v.Num[1] }

// compareFx orders by the numbers; for equal numbers a prerelease comes first.
func compareFx(a, b fxVersion) int {
	for i := range a.Num {
		if a.Num[i] != b.Num[i] {
			if a.Num[i] < b.Num[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.Prerelease == b.Prerelease:
		return strings.Compare(a.Text, b.Text)
	case a.Prerelease:
		return -1
	}
	return 1
}

// framework is one installed release of a shared framework.
type framework struct {
	Name    string
	Version fxVersion
	Path    string
	Arch    string
}

// dotnetRoot is a .NET installation folder; Program Files (x86)\dotnet serves 32-bit processes.
type dotnetRoot struct {
	Path string
	Arch string
}

// installedFrameworks lists <root>\shared\<framework>\<version> of every root.
func installedFrameworks(sys System, roots []dotnetRoot) []framework {
	var out []framework
	for _, r := range roots {
		shared := joinPath(r.Path, "shared")
		fxs, err := sys.ReadDir(shared)
		if err != nil {
			continue
		}
		for _, fx := range fxs {
			if !fx.Dir || fx.Reparse {
				continue
			}
			releases, err := sys.ReadDir(joinPath(shared, fx.Name))
			if err != nil {
				continue
			}
			for _, rel := range releases {
				v, ok := parseFx(rel.Name)
				if !rel.Dir || !ok {
					continue
				}
				out = append(out, framework{Name: fx.Name, Version: v, Path: joinPath(shared, fx.Name, rel.Name),
					Arch: r.Arch})
			}
		}
	}
	slices.SortFunc(out, func(a, b framework) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if c := compareFx(a.Version, b.Version); c != 0 {
			return c
		}
		return strings.Compare(a.Arch, b.Arch)
	})
	return out
}

// runtimeConfig is what a runtimeconfig.json says about the frameworks it needs.
type runtimeConfig struct {
	RollForward   string // "" when it names none (then Minor)
	SelfContained bool   // includedFrameworks: the application brings its runtime
	Frameworks    []fxRef
}

type fxRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// legacyRollForward maps rollForwardOnNoCandidateFx (before .NET Core 3.0) onto rollForward.
var legacyRollForward = map[string]string{"0": "LatestPatch", "1": "Minor", "2": "Major"}

func parseRuntimeConfig(raw []byte) (runtimeConfig, bool) {
	var doc struct {
		RuntimeOptions *struct {
			RollForward    string          `json:"rollForward"`
			Legacy         json.RawMessage `json:"rollForwardOnNoCandidateFx"`
			Framework      *fxRef          `json:"framework"`
			Frameworks     []fxRef         `json:"frameworks"`
			IncludedFrames json.RawMessage `json:"includedFrameworks"`
		} `json:"runtimeOptions"`
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if err := json.Unmarshal(raw, &doc); err != nil || doc.RuntimeOptions == nil {
		return runtimeConfig{}, false
	}
	o := doc.RuntimeOptions
	cfg := runtimeConfig{RollForward: o.RollForward}
	if cfg.RollForward == "" && len(o.Legacy) > 0 {
		cfg.RollForward = legacyRollForward[strings.Trim(string(o.Legacy), `"`)]
	}
	cfg.SelfContained = len(o.IncludedFrames) > 0 && string(o.IncludedFrames) != "null"
	if o.Framework != nil {
		cfg.Frameworks = append(cfg.Frameworks, *o.Framework)
	}
	cfg.Frameworks = append(cfg.Frameworks, o.Frameworks...)
	return cfg, true
}

func readConfig(sys System, path string) (runtimeConfig, bool) {
	f, err := sys.Open(path)
	if err != nil {
		return runtimeConfig{}, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil || len(raw) > maxConfigBytes {
		return runtimeConfig{}, false
	}
	return parseRuntimeConfig(raw)
}

// resolve: the installed release .NET would bind a request to, by its roll-forward policy; nil when none fits.
// Within a major version it takes the lowest minor version that is there, and of that the latest patch; a
// prerelease only for a request that is one, and none earlier than the one requested.
func resolve(installed []framework, name, requested, rollForward string) *framework {
	want, ok := parseFx(requested)
	if !ok {
		return nil
	}
	var candidates []*framework
	for i := range installed {
		f := &installed[i]
		if f.Name == name && compareFx(f.Version, want) >= 0 && (want.Prerelease || !f.Version.Prerelease) {
			candidates = append(candidates, f)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	var sameMajor, sameMinor []*framework
	for _, f := range candidates {
		if f.Version.major() == want.major() {
			sameMajor = append(sameMajor, f)
			if f.Version.minor() == want.minor() {
				sameMinor = append(sameMinor, f)
			}
		}
	}
	minor := latest(sameMinor)
	if minor == nil {
		minor = lowestFeature(sameMajor)
	}
	switch strings.ToLower(rollForward) {
	case "disable":
		for _, f := range candidates {
			if strings.EqualFold(f.Version.Text, requested) {
				return f
			}
		}
		return nil
	case "latestpatch":
		return latest(sameMinor)
	case "latestminor":
		return latest(sameMajor)
	case "major":
		if len(sameMajor) > 0 {
			return minor
		}
		return lowestFeature(candidates)
	case "latestmajor":
		return latest(candidates)
	}
	return minor // Minor, the default
}

func latest(fs []*framework) *framework {
	var best *framework
	for _, f := range fs {
		if best == nil || compareFx(f.Version, best.Version) > 0 {
			best = f
		}
	}
	return best
}

// lowestFeature: the lowest major.minor among the releases, in its latest patch.
func lowestFeature(fs []*framework) *framework {
	var low *framework
	for _, f := range fs {
		if low == nil || compareFx(f.Version, low.Version) < 0 {
			low = f
		}
	}
	if low == nil {
		return nil
	}
	var same []*framework
	for _, f := range fs {
		if f.Version.major() == low.Version.major() && f.Version.minor() == low.Version.minor() {
			same = append(same, f)
		}
	}
	return latest(same)
}

// maxChain bounds how deep frameworks may name each other (ASP.NET Core names Microsoft.NETCore.App, which names
// none); a deeper chain is a loop.
const maxChain = 4

// resolveChain: the release and every framework it runs on - an ASP.NET Core release names the
// Microsoft.NETCore.App release in its own runtimeconfig.json.
func resolveChain(sys System, installed []framework, name, requested, rollForward string, depth int) []*framework {
	f := resolve(installed, name, requested, rollForward)
	if f == nil || depth >= maxChain {
		return nil
	}
	chain := []*framework{f}
	own := joinPath(f.Path, f.Name+".runtimeconfig.json")
	if cfg, ok := readConfig(sys, own); ok {
		for _, base := range cfg.Frameworks {
			chain = append(chain, resolveChain(sys, installed, base.Name, base.Version, cfg.RollForward, depth+1)...)
		}
		return chain
	}
	if f.Name != BaseFramework {
		// Without its own runtimeconfig a shared framework runs on the base framework of the same release.
		if base := resolve(installed, BaseFramework, f.Version.Text, "LatestPatch"); base != nil {
			chain = append(chain, base)
		}
	}
	return chain
}

// productFamily: the names the uninstall list gives the products that bring a framework.
var productFamily = map[string]*regexp.Regexp{
	"Microsoft.NETCore.App":        regexp.MustCompile(`\.NET( Core)? Runtime|Windows Server Hosting`),
	"Microsoft.AspNetCore.App":     regexp.MustCompile(`ASP\.NET Core.*Shared Framework|Windows Server Hosting`),
	"Microsoft.WindowsDesktop.App": regexp.MustCompile(`Windows Desktop Runtime`),
}

// installedBy: the products of the uninstall list that bring this release, such as the Hosting Bundle.
func installedBy(f framework, products []InstalledProduct) []string {
	family := productFamily[f.Name]
	if family == nil {
		return []string{}
	}
	out := []string{}
	other := map[string]string{"x64": "(x86)", "x86": "(x64)"}[f.Arch] // a product that names the other architecture
	for _, p := range products {
		if family.MatchString(p.Name) && strings.Contains(p.Name, f.Version.Text) && !slices.Contains(out, p.Name) &&
			(other == "" || !strings.Contains(p.Name, other)) {
			out = append(out, p.Name)
		}
	}
	slices.Sort(out)
	return out
}

// supportEnds: the day Microsoft ships the last fix of a major version of .NET (.NET Core and .NET 5 and later),
// from https://dotnet.microsoft.com/platform/support/policy/dotnet-core. A new major version is added here when it is
// released; a major version not listed is SupportUnknown, those before 5 have ended.
var supportEnds = map[int]string{
	5:  "2022-05-10",
	6:  "2024-11-12",
	7:  "2024-05-14",
	8:  "2026-11-10",
	9:  "2026-11-10",
	10: "2028-11-14",
	11: "2028-11-14",
}

// support says whether a major version still gets fixes at now.
func support(major int, now time.Time) (state, ends string) {
	ends, known := supportEnds[major]
	switch {
	case major < 5:
		return SupportEnded, ""
	case !known:
		return SupportUnknown, ""
	}
	end, _ := time.Parse(time.DateOnly, ends)
	if !now.Before(end) {
		return SupportEnded, ends
	}
	return SupportSupported, ends
}
