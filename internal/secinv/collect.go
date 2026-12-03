package secinv

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"slices"
	"strings"
	"time"
)

// Options of one inventory.
type Options struct {
	Node         string
	AgentVersion string
	// Roots: further folders with applications, searched with their subfolders (absolute local paths).
	Roots []string
	// Findings: the findings the list has for this host, nil without a list. List describes the list.
	Findings []Finding
	List     *ListInfo
	Scopes   Scopes
	Now      func() time.Time
}

// Scopes: what this host's policy lets an install job do, so that a remedy says whether Vördr can carry it out.
type Scopes struct {
	Allowed []string          `json:"allowed"` // install.allowed_scopes
	Apps    map[string]string `json:"apps"`    // winget package id in lower case -> id of the app with source winget-package
}

// environment: the folders the inventory starts from.
type environment struct {
	programFiles, programFiles86, programData, systemDrive, windows string
}

func readEnvironment(sys System) environment {
	e := environment{programFiles: sys.Getenv("ProgramFiles"), programFiles86: sys.Getenv("ProgramFiles(x86)"),
		programData: sys.Getenv("ProgramData"), systemDrive: sys.Getenv("SystemDrive"), windows: sys.Getenv("SystemRoot")}
	if e.systemDrive == "" {
		e.systemDrive = "C:"
	}
	if e.windows == "" {
		e.windows = e.systemDrive + `\Windows`
	}
	return e
}

// inventory is everything the checks of findings look at.
type inventory struct {
	// remote: an inventory the host reported, checked at the hub; sys is nil and nothing is read (Match).
	remote     bool
	sys        System
	env        environment
	roots      []dotnetRoot
	starters   []Starter
	modules    []Module
	products   []InstalledProduct
	frameworks []framework
	apps       []appInfo
	runtimes   []Runtime // in the order of frameworks
	libraries  []Library
	winget     WingetList
	warnings   []string
	scan       Scan
}

type appInfo struct {
	Application
	uses map[string]bool // useKey of every release it would run on
}

// Run reads the inventory and checks the findings against it.
func Run(ctx context.Context, sys System, opt Options) Report {
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	inv := collect(ctx, sys, opt.Roots, opt.Findings)
	in := inv.export(opt, started)
	rep := Report{Format: Format, Host: in.Host, Scan: in.Scan, FindingsList: opt.List, Dotnet: in.Dotnet,
		OpenSSL: in.OpenSSL, Winget: in.Winget, Findings: []FindingCheck{}, Warnings: in.Warnings}
	for _, f := range opt.Findings {
		rep.Findings = append(rep.Findings, inv.check(f, opt.Scopes, started))
	}
	rep.Scan.Seconds = math.Round(now().Sub(started).Seconds()*10) / 10
	return rep
}

// Collect reads the inventory without a list, with what a check of findings needs (Inventory): what the agent sends
// the hub, which checks a client's list against it with Match (ADR-0216).
func Collect(ctx context.Context, sys System, opt Options) Inventory {
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	inv := collect(ctx, sys, opt.Roots, nil)
	in := inv.export(opt, started)
	in.Scan.Seconds = math.Round(now().Sub(started).Seconds()*10) / 10
	return in
}

// export is the inventory as it is reported, with the support of every runtime as of started.
func (inv *inventory) export(opt Options, started time.Time) Inventory {
	in := Inventory{
		Format: Format,
		Host: Host{Name: inv.sys.Getenv("COMPUTERNAME"), Node: opt.Node, AgentVersion: opt.AgentVersion,
			Elevated: inv.sys.Elevated(), At: started.UTC().Format(time.RFC3339)},
		Scan:           inv.scan,
		Dotnet:         Dotnet{Runtimes: inv.runtimes, Applications: make([]Application, 0, len(inv.apps))},
		OpenSSL:        inv.libraries,
		Winget:         WingetState{State: inv.winget.State, Packages: len(inv.winget.Packages)},
		Warnings:       append([]string{}, inv.warnings...),
		Products:       append([]InstalledProduct{}, inv.products...),
		WingetPackages: append([]WingetPackage{}, inv.winget.Packages...),
		Folders:        Folders{Windows: inv.env.windows, Dotnet: []DotnetRoot{}},
		Scopes:         opt.Scopes,
	}
	for _, r := range inv.roots {
		in.Folders.Dotnet = append(in.Folders.Dotnet, DotnetRoot{Path: r.Path, Architecture: r.Arch})
	}
	if in.Scopes.Allowed == nil {
		in.Scopes.Allowed = []string{}
	}
	if in.Scopes.Apps == nil {
		in.Scopes.Apps = map[string]string{}
	}
	for _, a := range inv.apps {
		in.Dotnet.Applications = append(in.Dotnet.Applications, a.Application)
	}
	if v := inv.aspNetCoreModule(); v != "" {
		in.Dotnet.AspNetCoreModule = &v
	}
	for i := range inv.runtimes {
		inv.runtimes[i].Support, inv.runtimes[i].SupportEnds = support(inv.frameworks[i].Version.major(), started)
	}
	return in
}

func (inv *inventory) warn(code string) {
	if !slices.Contains(inv.warnings, code) {
		inv.warnings = append(inv.warnings, code)
	}
}

func collect(ctx context.Context, sys System, roots []string, findings []Finding) *inventory {
	inv := &inventory{sys: sys, env: readEnvironment(sys), scan: Scan{Method: "known-locations"}}
	env := inv.env
	expand := func(s string) string { return expandPercent(s, sys.Getenv) }
	if !sys.Elevated() {
		inv.warn(WarnNotElevated)
	}
	if sys.MachineEnv("DOTNET_ROLL_FORWARD") != "" {
		inv.warn(WarnMachineRollForward)
	}

	// What starts applications. What lies in Windows itself or on a drive root says nothing about one application.
	var starters []Starter
	iisConfig := joinPath(env.windows, "System32", "inetsrv", "config", "applicationHost.config")
	if raw, found, err := readSmall(sys, iisConfig, maxTaskBytes*16); found {
		if s, perr := iisStarters(raw, expand); err == nil && perr == nil {
			starters = append(starters, s...)
		} else {
			inv.warn(WarnIISConfigUnreadable)
		}
	}
	for _, svc := range sys.Services() {
		if exe, dll, ok := splitCommandLine(svc.ImagePath, expand); ok {
			starters = append(starters, Starter{Kind: "service", Name: svc.Name, Dir: commandDir(exe, dll)})
		}
	}
	tasks, unreadable := taskStarters(sys, joinPath(env.windows, "System32", "Tasks"), expand)
	if unreadable {
		inv.warn(WarnTasksUnreadable)
	}
	starters = append(starters, tasks...)
	for _, s := range starters {
		s.Dir = cleanPath(s.Dir)
		if localPath(s.Dir) && !under(s.Dir, env.windows) {
			inv.starters = append(inv.starters, s)
		}
	}
	var denied int
	inv.modules, denied = sys.Modules()
	if denied > 0 {
		inv.warn(WarnModulesUnreadable)
		inv.scan.UnreadableProcesses = denied
	}
	inv.products = sys.Products()

	// Where to look: the program folders, ProgramData and inetpub with their subfolders, the folders of the starters,
	// and without subfolders System32, SysWOW64 and the folders of the findings' paths.
	var recursive, flat []string
	for _, r := range roots {
		if r = cleanPath(r); localPath(r) {
			recursive = append(recursive, r)
		}
	}
	for _, s := range inv.starters {
		recursive = append(recursive, s.Dir)
	}
	for _, d := range []string{env.programFiles, env.programFiles86, env.programData, joinPath(env.systemDrive, "inetpub")} {
		if d != "" {
			recursive = append(recursive, d)
		}
	}
	flat = append(flat, joinPath(env.windows, "System32"), joinPath(env.windows, "SysWOW64"))
	for _, f := range findings {
		for _, p := range f.Paths {
			if p = cleanPath(p); localPath(p) && sys.FixedDrive(p) {
				flat = append(flat, dirOf(p))
			}
		}
	}
	exclude := []string{env.windows, joinPath(env.systemDrive, "$Recycle.Bin"),
		joinPath(env.systemDrive, "System Volume Information"), joinPath(env.systemDrive, "Users")}
	s := &search{sys: sys, files: map[string]string{}, seen: map[string]bool{}}
	for _, d := range recursive {
		s.walk(ctx, d, true, exclude)
	}
	for _, d := range flat {
		s.walk(ctx, d, false, nil)
	}
	if ctx.Err() != nil {
		inv.warn(WarnScanIncomplete) // the time ran out: what the search did not reach is missing from the report
	}
	inv.scan.UnreadableDirectories = s.unreadable

	inv.roots = []dotnetRoot{{Path: joinPath(env.programFiles, "dotnet"), Arch: "x64"}}
	if env.programFiles86 != "" {
		inv.roots = append(inv.roots, dotnetRoot{Path: joinPath(env.programFiles86, "dotnet"), Arch: "x86"})
	}
	if env.programFiles == "" {
		inv.roots = inv.roots[1:]
	}
	inv.frameworks = installedFrameworks(sys, inv.roots)
	inv.readApplications(s.ordered())
	inv.readRuntimes()
	inv.readLibraries(s.ordered(), findings)
	inv.winget = sys.Winget(ctx)
	if inv.winget.State != WingetOK && inv.winget.State != WingetNotAsked {
		inv.warn(WarnWingetUnavailable)
	}
	return inv
}

// readSmall reads a file up to max bytes. found is false when it does not exist.
func readSmall(sys System, path string, max int64) (raw []byte, found bool, err error) {
	f, err := sys.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	raw, err = io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(raw)) > max {
		err = errors.New("too large")
	}
	return raw, true, err
}

// search collects the files of interest: OpenSSL by name, and runtimeconfig.json of applications.
type search struct {
	sys        System
	files      map[string]string // pathKey -> path
	order      []string
	seen       map[string]bool
	unreadable int
}

func wanted(name string) bool {
	return opensslName.MatchString(name) || strings.HasSuffix(strings.ToLower(name), ".runtimeconfig.json")
}

// walk searches start, with its subfolders when recurse is set. A folder named explicitly is searched in full, also
// below an excluded one (a service under the user profiles); junctions and links are not followed. Only a folder on a
// local fixed disk is searched: a network drive would make the agent connect as the machine account.
func (s *search) walk(ctx context.Context, start string, recurse bool, exclude []string) {
	start = cleanPath(start)
	if start == "" || !s.sys.FixedDrive(start) {
		return
	}
	var skip []string
	for _, x := range exclude {
		if x != "" && !under(start, x) {
			skip = append(skip, x)
		}
	}
	stack := []string{start}
	for len(stack) > 0 && ctx.Err() == nil {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		key := pathKey(dir) + "|" + map[bool]string{true: "r", false: "f"}[recurse]
		if s.seen[key] {
			continue
		}
		s.seen[key] = true
		entries, err := s.sys.ReadDir(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			s.unreadable++
			continue
		}
		for _, e := range entries {
			path := joinPath(dir, e.Name)
			switch {
			case e.Reparse:
			case e.Dir && recurse && !slices.ContainsFunc(skip, func(x string) bool { return under(path, x) }):
				stack = append(stack, path)
			case !e.Dir && wanted(e.Name):
				if k := pathKey(path); s.files[k] == "" {
					s.files[k] = path
					s.order = append(s.order, path)
				}
			}
		}
	}
}

// ordered: the files found, sorted by path.
func (s *search) ordered() []string {
	out := slices.Clone(s.order)
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(pathKey(a), pathKey(b)) })
	return out
}

func (inv *inventory) underDotnet(path string) bool {
	return slices.ContainsFunc(inv.roots, func(r dotnetRoot) bool { return under(path, r.Path) })
}

// hostedBy: the starters whose folder holds dir.
func (inv *inventory) hostedBy(dir string) []string {
	out := []string{}
	for _, s := range inv.starters {
		if l := s.Label(); under(dir, s.Dir) && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return out
}

func (inv *inventory) readApplications(files []string) {
	for _, file := range files {
		name := baseOf(file)
		if !strings.HasSuffix(strings.ToLower(name), ".runtimeconfig.json") || inv.underDotnet(file) {
			continue // the SDK and the shared frameworks bring their own; they are no application of this host
		}
		cfg, ok := readConfig(inv.sys, file)
		dir := dirOf(file)
		a := appInfo{Application: Application{Name: name[:len(name)-len(".runtimeconfig.json")], Directory: dir,
			RuntimeConfig: file, Readable: ok, SelfContained: cfg.SelfContained, Frameworks: []Requested{},
			HostedBy: inv.hostedBy(dir)}, uses: map[string]bool{}}
		if ok && cfg.RollForward != "" {
			rf := cfg.RollForward
			a.RollForward = &rf
		}
		if ok && !cfg.SelfContained {
			for _, fx := range cfg.Frameworks {
				r := Requested{Name: fx.Name, Requested: fx.Version}
				// A runtimeconfig does not say 32 or 64 bit: each architecture resolves the request among its own
				// releases, and the application counts for what it would take in either. ResolvesTo names the first,
				// 64-bit where there is one.
				for _, root := range inv.roots {
					chain := resolveChain(inv.sys, inv.frameworksOf(root.Arch), fx.Name, fx.Version, cfg.RollForward, 0)
					if len(chain) > 0 && r.ResolvesTo == nil {
						v := chain[0].Version.Text
						r.ResolvesTo = &v
					}
					for _, f := range chain {
						a.uses[useKey(*f)] = true
					}
				}
				a.Frameworks = append(a.Frameworks, r)
			}
		}
		inv.apps = append(inv.apps, a)
	}
}

// frameworksOf: the installed releases of one architecture.
func (inv *inventory) frameworksOf(arch string) []framework {
	var out []framework
	for _, f := range inv.frameworks {
		if f.Arch == arch {
			out = append(out, f)
		}
	}
	return out
}

// useKey: how an application remembers a release it would run on.
func useKey(f framework) string { return f.Name + "|" + f.Version.Text + "|" + f.Arch }

func (inv *inventory) readRuntimes() {
	inv.runtimes = make([]Runtime, 0, len(inv.frameworks))
	for _, f := range inv.frameworks {
		r := Runtime{Name: f.Name, Version: f.Version.Text, Architecture: f.Arch, Path: f.Path,
			InstalledBy: installedBy(f, inv.products), UsedBy: []string{}, UnhostedApplications: []string{},
			LoadedBy: []string{}}
		users := 0
		for _, a := range inv.apps {
			if !a.uses[useKey(f)] {
				continue
			}
			users++
			if len(a.HostedBy) > 0 {
				r.UsedBy = append(r.UsedBy, a.Name+" ("+strings.Join(a.HostedBy, "; ")+")")
			} else {
				r.UnhostedApplications = append(r.UnhostedApplications, a.RuntimeConfig)
			}
		}
		for _, m := range inv.modules {
			if under(m.Path, f.Path) && !slices.Contains(r.LoadedBy, m.Label) {
				r.LoadedBy = append(r.LoadedBy, m.Label)
			}
		}
		slices.Sort(r.LoadedBy)
		switch {
		case len(r.UsedBy) > 0 || len(r.LoadedBy) > 0:
			r.Assessment = AssessInUse
		case users > 0:
			r.Assessment = AssessOnlyUnhosted
		default:
			r.Assessment = AssessNoUse
		}
		inv.runtimes = append(inv.runtimes, r)
	}
}

// owner: the installed product whose folder holds path, the innermost one.
func (inv *inventory) owner(path string) *InstalledProduct {
	var best *InstalledProduct
	for i := range inv.products {
		p := &inv.products[i]
		if p.Location != "" && localPath(cleanPath(p.Location)) && under(path, p.Location) &&
			(best == nil || len(cleanPath(p.Location)) > len(cleanPath(best.Location))) {
			best = p
		}
	}
	return best
}

// belongsTo: the starters and applications whose folder holds path.
func (inv *inventory) belongsTo(path string) []string {
	out := inv.hostedBy(dirOf(path))
	for _, a := range inv.apps {
		if l := "application " + a.Name; under(path, a.Directory) && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return out
}

// loadedBy: the processes that have loaded exactly this file.
func (inv *inventory) loadedBy(path string) []string {
	out := []string{}
	for _, m := range inv.modules {
		if samePath(m.Path, path) && !slices.Contains(out, m.Label) {
			out = append(out, m.Label)
		}
	}
	slices.Sort(out)
	return out
}

func (inv *inventory) readLibraries(files []string, findings []Finding) {
	inv.libraries = []Library{}
	for _, file := range files {
		if !opensslName.MatchString(baseOf(file)) {
			continue
		}
		st, err := inv.sys.Stat(file)
		if err != nil || st.Dir {
			continue // gone since the folder was listed
		}
		vi := inv.sys.FileVersion(file)
		l := Library{Path: file, FileVersion: opt(vi.FileVersion), ProductVersion: opt(vi.ProductVersion),
			ProductName: opt(vi.ProductName), Company: opt(vi.Company), Size: st.Size,
			ModifiedUTC: st.Modified.UTC().Format(time.RFC3339), SHA256: opt(hashFile(inv.sys, file)),
			BelongsTo: inv.belongsTo(file), LoadedBy: inv.loadedBy(file), IdenticalTo: []string{}}
		if vi.FileVersion == "" {
			l.EmbeddedVersion = opt(embeddedOf(inv.sys, file))
		}
		owner := inv.owner(file)
		if owner != nil {
			l.Owner = opt(strings.TrimSpace(owner.Name + " " + owner.Version))
		}
		for _, f := range findings {
			if slices.ContainsFunc(f.Paths, func(p string) bool { return samePath(p, file) }) {
				l.FindingPath = true
			}
		}
		switch {
		case len(l.LoadedBy) > 0:
			l.Assessment = AssessLoaded
		case len(l.BelongsTo) > 0:
			l.Assessment = AssessInAppFolder
		case owner != nil:
			l.Assessment = AssessPartOfProduct
		default:
			l.Assessment = AssessNoOwner
		}
		inv.libraries = append(inv.libraries, l)
	}
	// The same file in several places: often an installer that copied it into System32 as well.
	for i := range inv.libraries {
		for j := range inv.libraries {
			a, b := inv.libraries[i], inv.libraries[j]
			if i != j && a.SHA256 != nil && b.SHA256 != nil && *a.SHA256 == *b.SHA256 {
				inv.libraries[i].IdenticalTo = append(inv.libraries[i].IdenticalTo, b.Path)
			}
		}
	}
}

func (inv *inventory) aspNetCoreModule() string {
	path := joinPath(inv.env.programFiles, "IIS", "Asp.Net Core Module", "V2", "aspnetcorev2.dll")
	if inv.env.programFiles == "" {
		return ""
	}
	if _, err := inv.sys.Stat(path); err != nil {
		return ""
	}
	return inv.sys.FileVersion(path).FileVersion
}

// opt: nil for "", so that the report says null where nothing was found.
func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
