package secinv

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/psewar/vordr/internal/protocol"
)

// Checking a finding: what the host says about each of its paths (evidence), what product it belongs to, whether it
// is still there (status), and what fixes it (remedy). The paths are compared with the inventory; of a local file the
// inventory does not cover, only its existence, version resource and owner are read (ADR-0216).

// pathState is what one path says about the finding's version.
type pathState int

const (
	pathGone      pathState = iota // the file is not there
	pathOld                        // the reported version or an older one
	pathNewer                      // a newer version
	pathUndecided                  // not checked, or no version to compare
)

// pathFacts: one path of a finding as the inventory sees it.
type pathFacts struct {
	ev      Evidence
	state   pathState
	fx      *framework // a shared .NET runtime the path lies in
	runtime *Runtime
	family  string // the shared framework of a path below a dotnet folder whose release is gone
	lib     *Library
	owner   *InstalledProduct
	exists  bool
	runner  *runnerPlace // where it lies in a runner's folder (ADR-0238)
}

var peExtensions = []string{".exe", ".dll", ".sys", ".ocx"}

func (inv *inventory) check(fd Finding, scopes Scopes, now time.Time) FindingCheck {
	out := FindingCheck{Software: fd.Software, Vendor: fd.Vendor, Version: fd.Version, CVECount: fd.CVECount,
		TaskIDs: append([]string{}, fd.TaskIDs...), Evidence: []Evidence{}}
	if out.CVECount == 0 {
		out.CVECount = len(fd.CVEs)
	}
	var facts []pathFacts
	for _, p := range fd.Paths {
		if slices.ContainsFunc(facts, func(f pathFacts) bool { return samePath(f.ev.Path, p) }) {
			continue
		}
		pf := inv.evidence(p, fd.Version)
		facts = append(facts, pf)
		out.Evidence = append(out.Evidence, pf.ev)
	}
	product, own := inv.product(fd, facts)
	if product != nil {
		out.Product = &Product{Name: product.name, Version: product.version, Source: product.source}
	} else if own != nil {
		out.Product = &Product{Name: own.Name, Version: own.Version, Source: SourceUninstall}
	}
	out.Status = status(fd, facts, product)
	if out.Status == StatusPresent || out.Status == StatusUnknown {
		out.Packages = inv.packagesOf(facts, product)
		out.Remedy = inv.remedy(fd, facts, product, own, out.Status, scopes, out.Packages, now)
	}
	return out
}

// evidence reads what the host says about one path of a finding.
func (inv *inventory) evidence(path, version string) pathFacts {
	pf := pathFacts{ev: Evidence{Path: path, BelongsTo: []string{}, LoadedBy: []string{}}, state: pathUndecided}
	if key, ok := registryPath(path); ok {
		return inv.registryEvidence(pf, key, version)
	}
	p := cleanPath(path)
	if !localPath(p) {
		pf.ev.Code = EvidenceNotChecked
		return pf
	}
	if place, ok := inv.placeInRunner(p); ok {
		pf.runner = &place
		if place.gone && inv.remote {
			// The inventory lists every version folder of the runner: one it does not list is gone (ADR-0238).
			pf.ev.Exists, pf.state = ptr(false), pathGone
			return pf
		}
		p = place.path // below the links, the file in the version they lead to: the search follows no link
	}
	for i, f := range inv.frameworks {
		if under(p, f.Path) {
			pf.fx, pf.runtime = &inv.frameworks[i], &inv.runtimes[i]
			pf.exists = true
			pf.ev.Exists, pf.ev.FileVersion = ptr(true), opt(f.Version.Text)
			if by := pf.runtime.InstalledBy; len(by) > 0 {
				pf.ev.Owner = opt(strings.Join(by, ", "))
			}
			pf.ev.BelongsTo = append(pf.ev.BelongsTo, pf.runtime.UsedBy...)
			pf.ev.LoadedBy = append(pf.ev.LoadedBy, pf.runtime.LoadedBy...)
			pf.state = versionState(f.Version.Text, version)
			return pf
		}
	}
	for i, l := range inv.libraries {
		if samePath(l.Path, p) {
			pf.lib, pf.exists = &inv.libraries[i], true
			v := firstOf(l.FileVersion, l.EmbeddedVersion, l.ProductVersion)
			pf.ev.Exists, pf.ev.FileVersion, pf.ev.Owner = ptr(true), opt(v), l.Owner
			pf.ev.BelongsTo, pf.ev.LoadedBy = l.BelongsTo, l.LoadedBy
			pf.owner = inv.owner(p)
			pf.state = versionState(v, version)
			if v == "" {
				pf.ev.Code = EvidenceNoVersion
			}
			return pf
		}
	}
	pf.family = inv.sharedFamily(p)
	if inv.remote {
		// At the hub nothing is read (ADR-0216): only a release folder the inventory would list, a library in a folder
		// the search went through in full (ADR-0239), and a version folder of a product's install folder the inventory
		// does not list (ADR-0253), is known to be gone.
		if pf.family != "" && inv.releaseFolder(p) || inv.searchedAway(p) || inv.versionFolderGone(p) {
			pf.ev.Exists, pf.state = ptr(false), pathGone
			return pf
		}
		pf.ev.Code = EvidenceNotChecked
		return pf
	}
	if !inv.sys.FixedDrive(p) {
		pf.ev.Code = EvidenceNotLocal
		return pf
	}
	st, err := inv.sys.Stat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		pf.ev.Exists, pf.state = ptr(false), pathGone
		return pf
	case err != nil:
		pf.ev.Code = EvidenceNotChecked
		return pf
	}
	pf.exists = true
	pf.ev.Exists = ptr(true)
	pf.owner = inv.owner(p)
	if pf.owner != nil {
		pf.ev.Owner = opt(strings.TrimSpace(pf.owner.Name + " " + pf.owner.Version))
	}
	pf.ev.BelongsTo, pf.ev.LoadedBy = inv.belongsTo(p), inv.loadedBy(p)
	var v string
	if !st.Dir && slices.ContainsFunc(peExtensions, func(x string) bool { return strings.HasSuffix(strings.ToLower(p), x) }) {
		vi := inv.sys.FileVersion(p)
		v = firstOf(opt(vi.FileVersion), opt(vi.ProductVersion))
	}
	if v == "" {
		pf.ev.Code = EvidenceNoVersion
		return pf
	}
	pf.ev.FileVersion = &v
	pf.state = versionState(v, version)
	return pf
}

// registryEvidence: a registry path of a finding is compared with the entries of the uninstall list the inventory
// read; no other key is opened.
func (inv *inventory) registryEvidence(pf pathFacts, key, version string) pathFacts {
	for i, p := range inv.products {
		k, ok := registryPath(p.Key)
		if ok && under(key, k) {
			pf.owner, pf.exists = &inv.products[i], true
			pf.ev.Exists, pf.ev.FileVersion, pf.ev.Owner = ptr(true), opt(p.Version), opt(p.Name)
			pf.state = versionState(p.Version, version)
			return pf
		}
	}
	for _, root := range uninstallRoots {
		if under(key, root) && !samePath(key, root) {
			pf.ev.Exists, pf.state = ptr(false), pathGone // the entry is gone from the list
			return pf
		}
	}
	pf.ev.Code = EvidenceNotChecked
	return pf
}

var uninstallRoots = []string{
	`hkey_local_machine\software\microsoft\windows\currentversion\uninstall`,
	`hkey_local_machine\software\wow6432node\microsoft\windows\currentversion\uninstall`,
}

var hives = map[string]string{"hklm": "hkey_local_machine", "hkcu": "hkey_current_user", "hku": "hkey_users",
	"hkcr": "hkey_classes_root", "hkcc": "hkey_current_config"}

// registryPath: a registry path in one form ("hkey_local_machine\software\..."), ok false for anything else.
func registryPath(p string) (string, bool) {
	p = strings.ToLower(cleanPath(p))
	p = strings.TrimPrefix(p, `registry::`)
	hive, rest, _ := strings.Cut(p, `\`)
	hive = strings.TrimSuffix(hive, ":")
	if long, ok := hives[hive]; ok {
		hive = long
	}
	if !strings.HasPrefix(hive, "hkey_") {
		return "", false
	}
	return hive + `\` + rest, true
}

// sharedFamily: the shared framework of a path below <dotnet>\shared\<framework>\, "" for any other path.
func (inv *inventory) sharedFamily(p string) string {
	for _, r := range inv.roots {
		shared := joinPath(r.Path, "shared")
		if under(p, shared) && !samePath(p, shared) {
			name, _, _ := strings.Cut(cleanPath(p)[len(cleanPath(shared))+1:], `\`)
			return name
		}
	}
	return ""
}

func versionState(have, reported string) pathState {
	c, ok := compareVersions(have, reported)
	switch {
	case !ok:
		return pathUndecided
	case c > 0:
		return pathNewer
	}
	return pathOld
}

// found is the product the finding is about on this host.
type found struct {
	name, version, source string
	fx                    *framework
	winget                *WingetPackage
	arp                   *InstalledProduct
}

// product: the finding's own product on this host (nil when none is found) and, apart from it, the installed product
// whose folder holds a path of the finding when that is another product (the tool that brings a component).
func (inv *inventory) product(fd Finding, facts []pathFacts) (*found, *InstalledProduct) {
	var owner *InstalledProduct
	for _, pf := range facts {
		if pf.fx != nil {
			return &found{name: pf.fx.Name, version: pf.fx.Version.Text, source: SourceDotnetShared, fx: pf.fx}, nil
		}
		if owner == nil && pf.owner != nil {
			owner = pf.owner
		}
	}
	for _, pf := range facts {
		if pf.family == "" {
			continue
		}
		// The reported release is gone; the newest of the same framework and major version stands for it.
		major := -1
		if n, ok := numericVersion(fd.Version); ok {
			major = n[0]
		}
		var best *framework
		for i, f := range inv.frameworks {
			if strings.EqualFold(f.Name, pf.family) && f.Version.major() == major &&
				(best == nil || compareFx(f.Version, best.Version) > 0) {
				best = &inv.frameworks[i]
			}
		}
		if best != nil {
			return &found{name: best.Name, version: best.Version.Text, source: SourceDotnetShared, fx: best}, nil
		}
		return nil, nil
	}
	if owner != nil && sameSoftware(owner.Name, owner.Publisher, fd) {
		return &found{name: owner.Name, version: owner.Version, source: SourceUninstall, arp: owner}, nil
	}
	if owner == nil && !slices.ContainsFunc(facts, func(pf pathFacts) bool { return pf.exists }) {
		// Nothing on disk tells: the uninstall list by name, the one at the reported version or an older one first.
		var hit *InstalledProduct
		for i, p := range inv.products {
			if !sameSoftware(p.Name, p.Publisher, fd) {
				continue
			}
			c, ok := compareVersions(p.Version, fd.Version)
			if hit == nil || ok && c <= 0 {
				hit = &inv.products[i]
			}
		}
		if hit != nil {
			return &found{name: hit.Name, version: hit.Version, source: SourceUninstall, arp: hit}, nil
		}
		for i, w := range inv.winget.Packages {
			if sameSoftware(w.Name, "", fd) {
				return &found{name: w.Name, version: w.Installed, source: SourceWinget, winget: &inv.winget.Packages[i]}, nil
			}
		}
	}
	for _, pf := range facts {
		if pf.exists && pf.owner == nil && pf.ev.FileVersion != nil {
			name := baseOf(pf.ev.Path)
			if pf.lib != nil && pf.lib.ProductName != nil {
				name = *pf.lib.ProductName
			}
			return &found{name: name, version: *pf.ev.FileVersion, source: SourceFile}, owner
		}
	}
	return nil, owner
}

// sameSoftware: a product's name (or its publisher) carries every word of the finding's software, and its vendor.
func sameSoftware(name, publisher string, fd Finding) bool {
	have := words(name + " " + publisher)
	want := words(fd.Software)
	if len(want) == 0 || !containsAll(words(name), want) {
		return false
	}
	return containsAll(have, words(fd.Vendor))
}

func words(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

func containsAll(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

// status: present while a path or the product still has the reported version or an older one; unknown when that
// cannot be told, also for a finding without paths whose product is not found; not-found when neither a path nor the
// product is there; fixed otherwise (newer, or gone while something newer is there).
func status(fd Finding, facts []pathFacts, product *found) string {
	undecided, exists := false, false
	for _, pf := range facts {
		switch pf.state {
		case pathOld:
			return StatusPresent
		case pathUndecided:
			undecided = true
		}
		exists = exists || pf.exists
	}
	if product != nil && product.source != SourceFile {
		switch c, ok := compareVersions(product.version, fd.Version); {
		case !ok:
			undecided = true
		case c <= 0:
			return StatusPresent
		}
	}
	switch {
	case undecided, len(facts) == 0 && product == nil:
		return StatusUnknown // a finding without paths whose product is not found: nothing on the host tells
	case !exists && product == nil:
		return StatusNotFound
	}
	return StatusFixed
}

// remedy: what fixes a finding that is still there, tried in the order of the shared format.
func (inv *inventory) remedy(fd Finding, facts []pathFacts, product *found, own *InstalledProduct, st string,
	scopes Scopes, packages []string, now time.Time) *Remedy {
	if r := leftoverBeside(fd, facts, product, own); r != nil {
		return r
	}
	if st == StatusUnknown {
		if r := installedNewer(fd, facts, product); r != nil {
			return r
		}
	}
	if w := inv.wingetFor(product, own); w != nil && w.Available != "" {
		r := &Remedy{Kind: KindWingetUpgrade, WingetID: w.ID, AvailableVersion: w.Available,
			Detail: "winget " + w.ID + " " + w.Installed + " -> " + w.Available}
		if own != nil && (product == nil || product.arp != own) {
			r.Detail += ", which brings it"
		}
		inv.allow(r, scopes, w.ID)
		return r
	}
	var runtimes []*Runtime
	for _, pf := range facts {
		if pf.runtime != nil && !slices.Contains(runtimes, pf.runtime) {
			runtimes = append(runtimes, pf.runtime)
		}
	}
	if len(runtimes) > 0 {
		return inv.dotnetRemedy(runtimes, packages, scopes, now)
	}
	for _, pf := range facts {
		if pf.exists && pf.runner != nil && pf.runner.beside != nil {
			return runnerRemedy(*pf.runner, scopes)
		}
	}
	if w := inv.wingetFor(product, own); w != nil && w.Beside != "" {
		return &Remedy{Kind: KindManual, WingetID: w.ID, Reason: ReasonNewestBeside, Detail: "winget " + w.ID + " " + w.Beside +
			" is installed beside " + w.Installed + "; an update changes nothing, uninstall " + w.Installed}
	}
	if w := inv.wingetFor(product, own); w != nil && w.UserOnly != "" {
		return &Remedy{Kind: KindManual, WingetID: w.ID, AvailableVersion: w.UserOnly, Reason: ReasonMSIXUserOnly,
			Detail: "winget " + w.ID + " " + w.Installed + " -> " + w.UserOnly +
				" is an MSIX package; the store or winget updates it in the session of the user who has it"}
	}
	var belongs []string
	for _, pf := range facts {
		belongs = union(belongs, pf.ev.BelongsTo)
	}
	if own != nil && (product == nil || product.arp != own) || len(belongs) > 0 {
		detail := "comes with the update of what brings it"
		if own != nil {
			detail = "comes with " + strings.TrimSpace(own.Name+" "+own.Version)
		} else {
			detail = "in the folder of " + strings.Join(belongs, "; ")
		}
		return &Remedy{Kind: KindApplicationUpdate, Reason: ReasonOwnerUpdates, Detail: detail}
	}
	for _, pf := range facts {
		// A file of Windows itself is no candidate, only a library the inventory knows that was copied there.
		system := under(cleanPath(pf.ev.Path), inv.env.windows) && pf.lib == nil
		if pf.exists && !system && pf.owner == nil && len(pf.ev.BelongsTo) == 0 && len(pf.ev.LoadedBy) == 0 &&
			(product == nil || product.source == SourceFile) {
			detail := "no owner and no user found; removing is not built (ADR-0218)"
			if pf.lib != nil && len(pf.lib.IdenticalTo) > 0 {
				detail += "; the same file is at " + strings.Join(pf.lib.IdenticalTo, ", ")
			}
			return &Remedy{Kind: KindRemoveCandidate, Reason: ReasonNoRemoveVerb, Detail: detail}
		}
	}
	if strings.EqualFold(strings.TrimSpace(fd.Vendor), "microsoft") ||
		slices.ContainsFunc(facts, func(pf pathFacts) bool { return under(pf.ev.Path, inv.env.windows) }) {
		return &Remedy{Kind: KindMicrosoftUpdate, Reason: ReasonNoUpdateMapping,
			Detail: "Windows Update (install scope security or all), if it offers the fix"}
	}
	if w := inv.wingetFor(product, own); w != nil {
		return &Remedy{Kind: KindVendorUpdateMissing, WingetID: w.ID, Reason: ReasonNoNewerPackage,
			Detail: "winget has no newer version of " + w.ID}
	}
	r := &Remedy{Kind: KindManual, Reason: ReasonNoOwnerFound, Detail: "nothing on the host says where it comes from"}
	switch {
	case st == StatusUnknown:
		r.Reason, r.Detail = ReasonUndecided, "the host could not tell whether it is still there"
	case product != nil && product.arp != nil:
		r.Reason = ReasonNoPackageSource
		r.Detail = strings.TrimSpace(product.arp.Name+" "+product.arp.Version) + " is installed, but no package " +
			"source of Vördr knows it; its own updater or its vendor fixes it"
	}
	if inv.winget.State != WingetOK {
		r.Detail += "; winget did not answer (" + inv.winget.State + ")"
	}
	return r
}

// installedNewer: what to say of a finding the host cannot decide whose product is installed at a newer version than
// the scan reported - the product the finding names, or the uninstall entry the scan named itself. Its update is done;
// open is only a path the host or the hub could not check, so no update is the remedy (ADR-0253). nil otherwise.
func installedNewer(fd Finding, facts []pathFacts, product *found) *Remedy {
	newer := func(name, version string) *Remedy {
		return &Remedy{Kind: KindManual, Reason: ReasonInstalledNewer, Detail: strings.TrimSpace(name+" "+version) +
			" is installed, newer than the reported " + fd.Version + "; a path of the finding could not be checked"}
	}
	if product != nil && product.source != SourceFile {
		if c, ok := compareVersions(product.version, fd.Version); ok && c > 0 {
			return newer(product.name, product.version)
		}
	}
	for _, pf := range facts {
		if _, registry := registryPath(pf.ev.Path); registry && pf.state == pathNewer && pf.owner != nil {
			return newer(pf.owner.Name, pf.owner.Version)
		}
	}
	return nil
}

// leftoverBeside: libraries of another major version than the installed product whose folder holds them, e.g. those of
// OpenSSL 3 beside OpenSSL 4, which renamed its libraries. The product's update replaces its own files, not these, so
// it is no remedy (ADR-0239); nil where a process loaded one of them or another product claims the finding.
func leftoverBeside(fd Finding, facts []pathFacts, product *found, own *InstalledProduct) *Remedy {
	if product == nil || product.arp == nil || own != nil && own != product.arp {
		return nil
	}
	have, okHave := numericVersion(product.version)
	want, okWant := numericVersion(fd.Version)
	if !okHave || !okWant || have[0] == want[0] {
		return nil
	}
	libraries := 0
	for _, pf := range facts {
		switch {
		case !pf.exists:
		case pf.lib == nil || len(pf.ev.LoadedBy) > 0:
			return nil
		default:
			libraries++
		}
	}
	if libraries == 0 {
		return nil
	}
	return &Remedy{Kind: KindRemoveCandidate, Reason: ReasonNoRemoveVerb, Detail: "left beside " +
		strings.TrimSpace(product.name+" "+product.version) + ", another major version, whose update does not replace it; " +
		"removing is not built (ADR-0218)"}
}

// packagesOf: the .NET packages a finding is about - those that bring a release one of its paths lies in, and the one
// the product itself is.
func (inv *inventory) packagesOf(facts []pathFacts, product *found) []string {
	var out []string
	for _, p := range inv.packages {
		if product != nil && strings.EqualFold(p.Name, product.name) || slices.ContainsFunc(facts, func(pf pathFacts) bool {
			return pf.fx != nil && slices.Contains(p.Releases, ReleaseName(pf.fx.Name, pf.fx.Version.Text, pf.fx.Arch)) ||
				pf.owner != nil && strings.EqualFold(p.Name, pf.owner.Name)
		}) {
			out = append(out, p.ID)
		}
	}
	return out
}

// removal: what removing the packages of a runtime nothing uses needs. With several, the first one that can go is
// named; the others follow with the next inventory.
func (inv *inventory) removal(r *Remedy, packages []string, scopes Scopes) {
	if inv.packages == nil {
		r.Reason, r.Detail = ReasonNoRemoveVerb, r.Detail+"; its agent does not say yet whether it can go"
		return
	}
	if len(packages) == 0 {
		r.Reason, r.Detail = ReasonNoPackage, r.Detail+"; no .NET package of its own brings it"
		return
	}
	var blocked []string
	for _, p := range inv.packages {
		switch {
		case !slices.Contains(packages, p.ID):
		case !p.Removable:
			blocked = union(blocked, p.Blocked)
		case !scopes.RemoveDotnet:
			r.Reason, r.Detail = ReasonRemoveNotAllowed, r.Detail+"; "+p.Name+" can be uninstalled"
			return
		default:
			r.Automatable, r.Scope = true, "dotnet:"+p.ID
			r.Reason, r.Detail = "", r.Detail+"; uninstall "+p.Name
			return
		}
	}
	r.Reason, r.Detail = ReasonStillNeeded, r.Detail+"; its package stays: "+strings.Join(blocked, ", ")
}

// dotnetRemedy: a shared runtime is removed when nothing uses it, migrated from when its major version has no
// support, and otherwise patched.
func (inv *inventory) dotnetRemedy(runtimes []*Runtime, packages []string, scopes Scopes, now time.Time) *Remedy {
	noUse := true
	var users []string
	for _, r := range runtimes {
		noUse = noUse && r.Assessment == AssessNoUse
		users = union(users, r.UsedBy)
		users = union(users, r.UnhostedApplications)
	}
	if noUse {
		r := &Remedy{Kind: KindDotnetRemove, Detail: "no use found"}
		if v := runtimes[0].SupersededBy; v != "" {
			r.Detail += ", " + v + " is installed beside it"
		}
		if by := runtimes[0].InstalledBy; len(by) > 0 {
			r.Detail += "; installed by " + strings.Join(by, ", ")
		}
		inv.removal(r, packages, scopes)
		return r
	}
	major := -1
	if v, ok := parseFx(runtimes[0].Version); ok {
		major = v.major()
	}
	if state, ends := support(major, now); major >= 0 && state == SupportEnded {
		r := &Remedy{Kind: KindDotnetMigrate, Reason: ReasonSupportEnded,
			Detail: "support ended " + ends + "; used by " + strings.Join(users, "; ")}
		if slices.ContainsFunc(runtimes, func(r *Runtime) bool { return r.Assessment == AssessOnlyUnhosted }) &&
			!slices.ContainsFunc(runtimes, func(r *Runtime) bool { return r.Assessment == AssessInUse }) {
			r.Reason = ReasonOnlyUnhosted
			r.Detail = "support ended " + ends + "; only applications nothing starts would take it: " + strings.Join(users, "; ")
		}
		return r
	}
	return &Remedy{Kind: KindDotnetUpdate, Reason: ReasonNeedsMicrosoftUpd,
		Detail: "a newer patch comes through Microsoft Update (Windows Update with updates for other Microsoft " +
			"products) when winget does not offer it; which pending update has it is not known yet (ADR-0219)"}
}

// wingetFor: the winget package of the finding's product or of the product that brings it.
func (inv *inventory) wingetFor(product *found, own *InstalledProduct) *WingetPackage {
	if product != nil && product.winget != nil {
		return product.winget
	}
	var names []*InstalledProduct
	if product != nil && product.arp != nil {
		names = append(names, product.arp)
	}
	if own != nil {
		names = append(names, own)
	}
	for _, p := range names {
		// winget's name is often its catalog's, not the one of the uninstall list; the entry is the same in both.
		if i := slices.IndexFunc(inv.winget.Packages, func(w WingetPackage) bool {
			return w.Entry != "" && strings.EqualFold(w.Entry, baseOf(p.Key))
		}); i >= 0 {
			return &inv.winget.Packages[i]
		}
		var named *WingetPackage
		for i, w := range inv.winget.Packages {
			if !strings.EqualFold(strings.TrimSpace(w.Name), strings.TrimSpace(p.Name)) {
				continue
			}
			// Copies beside each other may carry one name (ADR-0235): the version says which of them this is.
			if c, ok := compareVersions(w.Installed, p.Version); named == nil || ok && c == 0 {
				named = &inv.winget.Packages[i]
			}
		}
		if named != nil {
			return named
		}
	}
	if product != nil && product.fx != nil {
		// The .NET packages of winget are one per major version (Microsoft.DotNet.Runtime.10); the installed version
		// tells which release they stand for.
		for i, w := range inv.winget.Packages {
			if fam := dotnetPackage(product.fx.Name); fam != "" &&
				strings.HasPrefix(strings.ToLower(w.ID), "microsoft.dotnet."+fam+".") {
				if c, ok := compareVersions(w.Installed, product.fx.Version.Text); ok && c == 0 {
					return &inv.winget.Packages[i]
				}
			}
		}
	}
	return nil
}

func dotnetPackage(fx string) string {
	switch fx {
	case "Microsoft.NETCore.App":
		return "runtime"
	case "Microsoft.AspNetCore.App":
		return "aspnetcore"
	case "Microsoft.WindowsDesktop.App":
		return "desktopruntime"
	}
	return ""
}

// allow sets whether this host's policy lets an install job carry out a winget upgrade, and with which scope: the app
// that names the package, else programs, else all. A package the policy holds is taken by none (ADR-0229).
func (inv *inventory) allow(r *Remedy, scopes Scopes, id string) {
	if slices.Contains(scopes.Held, strings.ToLower(id)) {
		r.Reason = ReasonHeld
		return
	}
	if app, ok := scopes.Apps[strings.ToLower(id)]; ok && slices.Contains(scopes.Allowed, "app:"+app) {
		r.Automatable, r.Scope = true, "app:"+app
		return
	}
	for _, scope := range []protocol.ScopeKind{protocol.ScopePrograms, protocol.ScopeAll} {
		if slices.Contains(scopes.Allowed, string(scope)) {
			r.Automatable, r.Scope = true, string(scope)
			return
		}
	}
	r.Reason = ReasonScopeNotAllowed
}

func firstOf(vs ...*string) string {
	for _, v := range vs {
		if v != nil && *v != "" {
			return *v
		}
	}
	return ""
}

func ptr[T any](v T) *T { return &v }
