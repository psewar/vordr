package target

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/protocol"
)

// synologyFiles speaks for the Synology NAS it runs on, from a container: it reads what DSM's own jobs write to plain
// files, mounted read-only below root, and asks nothing over the network (ADR-0271). The files are no documented
// interface: each is read by its known keys, and an unknown form is device_format_unknown, never a guess.
type synologyFiles struct {
	root string
	// mdstat: the kernel's RAID state. A container sees the host's, as /proc/mdstat is not one per namespace.
	mdstat string
	// stale: how old DSM's update check, and the package center's list, may be.
	stale time.Duration
	now   func() time.Time
}

func newSynologyFiles(root string, stale time.Duration) *synologyFiles {
	return &synologyFiles{root: root, mdstat: "/proc/mdstat", stale: stale, now: time.Now}
}

func (f *synologyFiles) Name() string { return "synology-dsm-files" }

// Backup: the files hold no export of the configuration; check-config refuses config_backup for this driver.
func (f *synologyFiles) Backup(context.Context) ([]byte, string, Result) {
	return nil, "", Result{protocol.CodeRejectedUnsupported, "synology-dsm-files cannot export the configuration"}
}

// The files below root, as DSM keeps them on the host (design/proxy-agent.md, ADR-0271).
const (
	dsmVersionFile  = "etc.defaults/VERSION"
	dsmCheckFile    = "var/update/check_result/update"
	dsmUpdateConf   = "usr/syno/etc/update.conf"
	dsmAutoUpgrade  = "var/cache/synopkg/notification/autoupgrade.syno"
	dsmPackageList  = "run/synopkg/pkglist/installed.enu"
	dsmVendorFeed   = "run/synopkg/pkglist/synoserver.filtered.enu"
	dsmOtherFeed    = "run/synopkg/pkglist/otherserver.filtered.enu"
	dsmDisks        = "run/synostorage/disks"
	maxDeviceFile   = 8 << 20 // the package list is the largest, some hundred KB
	maxDiskStateLen = 64
	// maxTemperatures: with the other facts of the health below the 64 facts the hub takes of one source.
	maxTemperatures = 56
)

// DSMFiles: what synology-dsm-files reads below root, the files and the disks' folder - what a container must mount
// read-only (deploy/nas/compose.yaml, checked by its test).
func DSMFiles() []string {
	return []string{dsmVersionFile, dsmCheckFile, dsmUpdateConf, dsmAutoUpgrade, dsmPackageList, dsmVendorFeed,
		dsmOtherFeed, dsmDisks}
}

// Facts the driver reports beside the firmware's (source.Report.Facts).
const (
	FactDSMCheckedAt       = "dsm_checked_at"      // RFC 3339: when DSM's own update check last wrote its result
	FactDSMReboot          = "dsm_reboot"          // with an offered DSM update: DSM's word for the restart it needs
	FactDSMAutoUpdateType  = "dsm_autoupdate_type" // DSM's own update setting, as update.conf names it
	FactPackageListAt      = "package_list_at"     // RFC 3339: the package center's full list, when it decides
	FactPackageSourcesAt   = "package_sources_at"  // RFC 3339: the older source list, when they decide
	FactSourcesUnchecked   = "sources_unchecked"   // "true": what decides is old, or nothing does
	FactPackagesUncompared = "packages_uncompared" // packages whose version is in no form the driver compares
	FactPackagesAutoAll    = "packages_autoupdate_all"
	FactPackagesAutoImport = "packages_autoupdate_important"
	FactRaidArrays         = "raid_arrays" // data arrays found, the system partitions not counted
	FactDisks              = "disks"
	FactTemperaturesLeft   = "disk_temperatures_left_out" // disks whose temperature is no fact: more than maxTemperatures
)

// deviceFinding is one thing about the device someone should look at; the most urgent code comes first.
type deviceFinding struct {
	code   protocol.Code
	detail string
}

var findingOrder = []protocol.Code{protocol.CodeRaidDegraded, protocol.CodeDiskWarning,
	protocol.CodeDeviceFormatUnknown, protocol.CodeDeviceCheckStale}

// Check reads the updates and the device's health. The two do not depend on each other: a file of the updates in an
// unknown form fails the check, but the health read stays beside it, and a file of the health in one is a finding.
func (f *synologyFiles) Check(context.Context) (Status, Result) {
	var findings []deviceFinding
	st, res := f.updates(&findings)
	health := f.health(findings)
	if !res.OK() {
		return Status{Health: health}, res
	}
	st.Health = health
	return st, Result{}
}

func (f *synologyFiles) updates(findings *[]deviceFinding) (Status, Result) {
	st := Status{Product: "Synology DSM", Facts: map[string]string{}}
	installed, res := f.installed()
	if !res.OK() {
		return Status{}, res
	}
	st.Installed = installed
	for _, step := range []func(*Status, *[]deviceFinding) Result{f.dsmCheck, f.updateSetting, f.packages} {
		if res := step(&st, findings); !res.OK() {
			return Status{}, res
		}
	}
	return st, Result{}
}

func (f *synologyFiles) health(findings []deviceFinding) *Health {
	health := &Health{Facts: map[string]string{}}
	for _, step := range []func(*Health, *[]deviceFinding) Result{f.disks, f.arrays} {
		if res := step(health, &findings); !res.OK() {
			findings = append(findings, deviceFinding{res.Code, res.Detail})
		}
	}
	slices.SortStableFunc(findings, func(a, b deviceFinding) int {
		return slices.Index(findingOrder, a.code) - slices.Index(findingOrder, b.code)
	})
	details := make([]string, 0, len(findings))
	for _, fd := range findings {
		details = append(details, fd.detail)
	}
	if len(findings) > 0 {
		health.Code, health.Detail = findings[0].code, strings.Join(details, "; ")
	}
	return health
}

func formatUnknown(file, why string) Result {
	return Result{protocol.CodeDeviceFormatUnknown, file + ": " + why}
}

// read returns a file below root; exists is false when it is not there. Any other failure to read is a form the
// driver cannot use: the mount is missing or the container may not read it.
func (f *synologyFiles) read(rel string) (data []byte, mod time.Time, exists bool, res Result) {
	path := filepath.Join(f.root, filepath.FromSlash(rel))
	fh, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, time.Time{}, false, Result{}
	}
	if err != nil {
		return nil, time.Time{}, false, formatUnknown(rel, err.Error())
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return nil, time.Time{}, false, formatUnknown(rel, err.Error())
	}
	data, err = io.ReadAll(io.LimitReader(fh, maxDeviceFile+1))
	switch {
	case err != nil:
		return nil, time.Time{}, false, formatUnknown(rel, err.Error())
	case len(data) > maxDeviceFile:
		return nil, time.Time{}, false, formatUnknown(rel, "larger than the driver reads")
	}
	return data, fi.ModTime(), true, Result{}
}

// installed: the version DSM names itself, as its control panel shows it ("7.3.2-86009 Update 6").
func (f *synologyFiles) installed() (string, Result) {
	data, _, exists, res := f.read(dsmVersionFile)
	switch {
	case !res.OK():
		return "", res
	case !exists:
		return "", formatUnknown(dsmVersionFile, "missing - is it mounted?")
	}
	kv := keyValues(data) // key="value" lines
	unquote := func(k string) string { return strings.Trim(kv[k], `"`) }
	version, build := unquote("productversion"), unquote("buildnumber")
	if !dottedVersion.MatchString(version) || !digits.MatchString(build) {
		return "", formatUnknown(dsmVersionFile, "no productversion and buildnumber")
	}
	out := version + "-" + build
	switch fix := unquote("smallfixnumber"); {
	case fix == "" || fix == "0":
	case digits.MatchString(fix):
		out += " Update " + fix
	default:
		return "", formatUnknown(dsmVersionFile, "smallfixnumber is not a number")
	}
	return out, Result{}
}

var (
	dottedVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)
	digits        = regexp.MustCompile(`^[0-9]+$`)
	dsmRelease    = regexp.MustCompile(`^([0-9.]+-[0-9]+)(?: Update ([0-9]{1,9}))?$`)
)

// dsmNewer reports whether DSM version a is newer than b, both as installed writes them; ok is false when either is
// not in that form.
func dsmNewer(a, b string) (newer, ok bool) {
	ma, mb := dsmRelease.FindStringSubmatch(a), dsmRelease.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return false, false
	}
	if newer, ok := newerVersion(ma[1], mb[1]); newer || !ok {
		return newer, ok
	}
	if older, _ := newerVersion(mb[1], ma[1]); older {
		return false, true
	}
	ua, _ := strconv.Atoi(ma[2]) // "" without an update: 0
	ub, _ := strconv.Atoi(mb[2])
	return ua > ub, true
}

// dsmCheckResult is what DSM's own update check writes.
type dsmCheckResult struct {
	Available  *bool  `json:"blAvailable"`
	Server     string `json:"checkRSSResult"` // "success" when the check reached the update server
	RebootType string `json:"rebootType"`
	UpdateType string `json:"updateType"`
	Version    *struct {
		Major int `json:"iMajor"`
		Minor int `json:"iMinor"`
		Micro int `json:"iMicro"`
		Build int `json:"iBuildNumber"`
		Nano  int `json:"iNano"`
	} `json:"version"`
}

func (f *synologyFiles) dsmCheck(st *Status, findings *[]deviceFinding) Result {
	data, mod, exists, res := f.read(dsmCheckFile)
	switch {
	case !res.OK():
		return res
	case !exists:
		*findings = append(*findings, deviceFinding{protocol.CodeDeviceCheckStale, "DSM's update check wrote no result"})
		return Result{}
	}
	var c dsmCheckResult
	if err := json.Unmarshal(data, &c); err != nil {
		return formatUnknown(dsmCheckFile, err.Error())
	}
	if c.Available == nil || c.Version == nil {
		return formatUnknown(dsmCheckFile, "no blAvailable or version")
	}
	st.Facts[FactDSMCheckedAt] = mod.UTC().Format(time.RFC3339)
	switch {
	case c.Server != "success":
		*findings = append(*findings, deviceFinding{protocol.CodeDeviceCheckStale,
			fmt.Sprintf("DSM's update check did not reach the update server (%s)", shortWord(c.Server))})
	case f.now().Sub(mod) > f.stale:
		*findings = append(*findings, deviceFinding{protocol.CodeDeviceCheckStale,
			"DSM's update check last ran " + mod.UTC().Format(time.RFC3339)})
	}
	if !*c.Available {
		return Result{}
	}
	v := UnknownVersion
	if n := c.Version; n.Major > 0 {
		v = fmt.Sprintf("%d.%d.%d-%d", n.Major, n.Minor, n.Micro, n.Build)
		if n.Nano > 0 {
			v += fmt.Sprintf(" Update %d", n.Nano)
		}
	}
	// The result stays until DSM's next check, also after its update is installed.
	if newer, ok := dsmNewer(v, st.Installed); ok && !newer {
		return Result{}
	}
	st.Offers = append(st.Offers, Offer{Name: "DSM", Version: v, Security: strings.Contains(c.UpdateType, "security")})
	if c.RebootType != "" {
		st.Facts[FactDSMReboot] = shortWord(c.RebootType)
	}
	return Result{}
}

// updateSetting: DSM's own update setting. It names the kind of update DSM installs by itself, but not plainly
// whether it does: SelfUpdate stays unknown, the kind goes into the facts.
func (f *synologyFiles) updateSetting(st *Status, _ *[]deviceFinding) Result {
	data, _, exists, res := f.read(dsmUpdateConf)
	if !res.OK() || !exists {
		return res
	}
	var conf struct {
		Type *string `json:"autoupdate_type"`
	}
	if err := json.Unmarshal(data, &conf); err != nil {
		return formatUnknown(dsmUpdateConf, err.Error())
	}
	if conf.Type != nil {
		st.Facts[FactDSMAutoUpdateType] = shortWord(*conf.Type)
	}
	return Result{}
}

// pkgList is the package center's list of installed packages: a cache of the last query anyone made of it, with the
// fields that caller asked for (the top-level "additional" is their mask). The package center itself asks for all of
// them, every upgrade its sources offer among them; other callers of DSM ask for status and version alone.
type pkgList struct {
	Packages  map[string]pkgEntry `json:"packages"`
	Timestamp json.RawMessage     `json:"timestamp"`
}

// offersKnown: the list carries the package center's upgrades - every package has available_operation then, empty
// where there is none. A list without it says nothing about upgrades, so its silence is no "up to date".
func (l pkgList) offersKnown() bool {
	for _, e := range l.Packages {
		if e.Additional != nil && e.Additional.Operation != nil {
			return true
		}
	}
	return false
}

type pkgEntry struct {
	Version    string `json:"version"`
	Additional *struct {
		AutoUpdate          bool `json:"autoupdate"`
		AutoUpdateImportant bool `json:"autoupdate_important"`
		Operation           *struct {
			Upgrade *struct {
				Version string `json:"version"`
			} `json:"upgrade"`
		} `json:"available_operation"`
	} `json:"additional"`
}

// packages: the package updates, from what DSM keeps. The package center's full list (written by its own window) is
// DSM's own decision for every source; where it is missing, carries no upgrades, or is older than the source lists
// the package center fetched since, the source lists decide: a stable version newer than the installed one. Last,
// the daily auto-update check of the vendor's packages adds what neither has, unless the list shows its version or a
// newer one installed.
func (f *synologyFiles) packages(st *Status, _ *[]deviceFinding) Result {
	list, listAt, haveList, res := f.packageList()
	if !res.OK() {
		return res
	}
	feeds, feedsAt, newestFeed, haveFeeds, res := f.packageFeeds()
	if !res.OK() {
		return res
	}
	offered := map[string]bool{}
	offer := func(name, version, from string) {
		st.Offers = append(st.Offers, Offer{Name: "package " + name, Version: version, From: from, FromUnknown: from == ""})
		offered[name] = true
	}
	// A list another caller of DSM wrote carries the installed versions alone: its upgrades are not known there.
	// One source list fetched after the full list may hold what that list does not know. The list's time is in whole
	// seconds, the files' are finer: compared in seconds.
	fromList := haveList && list.offersKnown() && (!haveFeeds || !listAt.Before(newestFeed.Truncate(time.Second)))
	switch {
	case fromList:
		st.Facts[FactPackageListAt] = listAt.UTC().Format(time.RFC3339)
		all, important := 0, 0
		for _, name := range sortedKeys(list.Packages) {
			e := list.Packages[name]
			if e.Additional == nil {
				continue
			}
			switch {
			case e.Additional.AutoUpdate:
				all++
			case e.Additional.AutoUpdateImportant:
				important++
			}
			if e.Additional.Operation == nil {
				continue
			}
			if up := e.Additional.Operation.Upgrade; up != nil && up.Version != "" && up.Version != e.Version {
				offer(name, up.Version, e.Version)
			}
		}
		st.Facts[FactPackagesAutoAll] = strconv.Itoa(all)
		st.Facts[FactPackagesAutoImport] = strconv.Itoa(important)
		if f.now().Sub(listAt) > f.stale {
			st.Facts[FactSourcesUnchecked] = "true"
		}
	case haveList && haveFeeds:
		st.Facts[FactPackageSourcesAt] = feedsAt.UTC().Format(time.RFC3339)
		uncompared := 0
		for _, name := range sortedKeys(list.Packages) {
			installed, best := list.Packages[name].Version, ""
			for _, v := range feeds[name] {
				newer, ok := newerVersion(v, installed)
				if !ok {
					uncompared++
					break
				}
				if newer && (best == "" || mustNewer(v, best)) {
					best = v
				}
			}
			if best != "" {
				offer(name, best, installed)
			}
		}
		if uncompared > 0 {
			st.Facts[FactPackagesUncompared] = strconv.Itoa(uncompared)
		}
		if f.now().Sub(feedsAt) > f.stale {
			st.Facts[FactSourcesUnchecked] = "true"
		}
	default:
		st.Facts[FactSourcesUnchecked] = "true"
	}
	data, _, exists, res := f.read(dsmAutoUpgrade)
	if !res.OK() || !exists {
		return res
	}
	var daily map[string]string
	if err := json.Unmarshal(data, &daily); err != nil {
		return formatUnknown(dsmAutoUpgrade, err.Error())
	}
	for _, name := range sortedKeys(daily) {
		e, installed := list.Packages[name]
		newer, comparable := newerVersion(daily[name], e.Version)
		switch {
		case offered[name] || daily[name] == "":
		case haveList && !installed: // removed since the check
		case haveList && e.Version == daily[name], haveList && comparable && !newer: // updated since the check
		default:
			offer(name, daily[name], e.Version)
		}
	}
	return Result{}
}

// pkgFeed is one source list the package center fetched, filtered for this device and DSM: per package id the
// versions it offers, stable apart from beta.
type pkgFeed struct {
	Stable map[string]struct {
		Version json.RawMessage `json:"version"`
	} `json:"stable"`
}

// packageFeeds reads the source lists of the vendor's server and the other sources: per package the stable versions
// they offer, and when the older and the newer of the two were fetched. A list that is not there leaves the other on
// its own; none is no list. An entry without a version as a string is left out: a third party's source may carry anything.
func (f *synologyFiles) packageFeeds() (offered map[string][]string, oldest, newest time.Time,
	have bool, res Result) {
	out := map[string][]string{}
	for _, rel := range []string{dsmVendorFeed, dsmOtherFeed} {
		data, mod, exists, res := f.read(rel)
		if !res.OK() {
			return nil, time.Time{}, time.Time{}, false, res
		}
		if !exists {
			continue
		}
		var feed pkgFeed
		if err := json.Unmarshal(data, &feed); err != nil {
			return nil, time.Time{}, time.Time{}, false, formatUnknown(rel, err.Error())
		}
		if feed.Stable == nil {
			return nil, time.Time{}, time.Time{}, false, formatUnknown(rel, "no stable packages")
		}
		versions := 0
		for id, e := range feed.Stable {
			var v string
			if json.Unmarshal(e.Version, &v) == nil && v != "" {
				out[id] = append(out[id], v)
				versions++
			}
		}
		if versions == 0 && len(feed.Stable) > 0 {
			// Not one version: the list's form has changed, and reading on would report nothing as up to date.
			return nil, time.Time{}, time.Time{}, false, formatUnknown(rel, "no package with a version")
		}
		if !have || mod.Before(oldest) {
			oldest = mod
		}
		if !have || mod.After(newest) {
			newest = mod
		}
		have = true
	}
	return out, oldest, newest, have, Result{}
}

// packageVersion: a package version as DSM's packages write it, number groups with dots and a build after a dash
// ("4.0.3-27892", "1.9.99.5"). Anything else is not compared.
var packageVersion = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9})*(-[0-9]{1,9})?$`)

// newerVersion reports whether package version a is newer than b: the dotted groups from the left, a missing one
// counting as 0, then the build. ok is false when either is not in that form.
func newerVersion(a, b string) (newer, ok bool) {
	if !packageVersion.MatchString(a) || !packageVersion.MatchString(b) {
		return false, false
	}
	ga, ba := versionGroups(a)
	gb, bb := versionGroups(b)
	for i := range max(len(ga), len(gb)) {
		x, y := 0, 0
		if i < len(ga) {
			x = ga[i]
		}
		if i < len(gb) {
			y = gb[i]
		}
		if x != y {
			return x > y, true
		}
	}
	return ba > bb, true
}

// mustNewer: newerVersion for two versions already found comparable.
func mustNewer(a, b string) bool {
	newer, _ := newerVersion(a, b)
	return newer
}

// versionGroups: the dotted groups and the build (0 without one). The form is checked first: every part is a number
// of at most nine digits.
func versionGroups(v string) (groups []int, build int) {
	ver, b, _ := strings.Cut(v, "-")
	for _, g := range strings.Split(ver, ".") {
		n, _ := strconv.Atoi(g)
		groups = append(groups, n)
	}
	build, _ = strconv.Atoi(b)
	return groups, build
}

// packageList reads the package center's list and the time it carries; without one, the file's.
func (f *synologyFiles) packageList() (pkgList, time.Time, bool, Result) {
	data, mod, exists, res := f.read(dsmPackageList)
	if !res.OK() || !exists {
		return pkgList{}, time.Time{}, false, res
	}
	var list pkgList
	if err := json.Unmarshal(data, &list); err != nil {
		return pkgList{}, time.Time{}, false, formatUnknown(dsmPackageList, err.Error())
	}
	if list.Packages == nil {
		return pkgList{}, time.Time{}, false, formatUnknown(dsmPackageList, "no packages")
	}
	for _, name := range sortedKeys(list.Packages) {
		if list.Packages[name].Version == "" {
			return pkgList{}, time.Time{}, false, formatUnknown(dsmPackageList, "package "+name+" without a version")
		}
	}
	at := mod
	if len(list.Timestamp) > 0 {
		sec, err := strconv.ParseInt(strings.Trim(string(list.Timestamp), `"`), 10, 64)
		if err != nil || sec <= 0 {
			return pkgList{}, time.Time{}, false, formatUnknown(dsmPackageList, "timestamp is not a number")
		}
		if sec > 1e12 { // milliseconds
			sec /= 1000
		}
		at = time.Unix(sec, 0)
	}
	return list, at, true, Result{}
}

// The disk states DSM's storage manager writes per disk, one word each; "normal" is fine, "not_support" means the
// disk does not tell.
var diskStates = []string{"smart", "predict_status", "adv_status", "unc_status", "timeout_status", "reset_fail_status",
	"seq_status"}

var diskName = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)

func (f *synologyFiles) disks(h *Health, findings *[]deviceFinding) Result {
	entries, err := os.ReadDir(filepath.Join(f.root, filepath.FromSlash(dsmDisks)))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Result{} // not mounted: the disks are not reported
	case err != nil:
		return formatUnknown(dsmDisks, err.Error())
	}
	n, temperatures, left := 0, 0, 0
	for _, e := range entries {
		if !e.IsDir() || !diskName.MatchString(e.Name()) {
			continue
		}
		n++
		disk := e.Name()
		for _, state := range diskStates {
			data, _, exists, res := f.read(dsmDisks + "/" + disk + "/" + state)
			if !res.OK() { // the other states and disks still tell
				*findings = append(*findings, deviceFinding{res.Code, res.Detail})
				continue
			}
			word := strings.TrimSpace(string(data))
			if !exists || word == "" || word == "normal" || word == "not_support" {
				continue
			}
			*findings = append(*findings, deviceFinding{protocol.CodeDiskWarning,
				fmt.Sprintf("disk %s: %s is %s", disk, state, shortWord(word))})
		}
		data, _, exists, res := f.read(dsmDisks + "/" + disk + "/temperature")
		if !res.OK() {
			*findings = append(*findings, deviceFinding{res.Code, res.Detail})
			continue
		}
		if t := strings.TrimSpace(string(data)); exists && digits.MatchString(t) && len(t) <= 3 {
			if temperatures == maxTemperatures {
				left++
				continue
			}
			temperatures++
			h.Facts["disk_"+disk+"_temperature_c"] = t
		}
	}
	if left > 0 {
		h.Facts[FactTemperaturesLeft] = strconv.Itoa(left)
	}
	h.Facts[FactDisks] = strconv.Itoa(n)
	return Result{}
}

func (f *synologyFiles) arrays(h *Health, findings *[]deviceFinding) Result {
	data, err := os.ReadFile(f.mdstat)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Result{} // no software RAID on this kernel
	case err != nil:
		return formatUnknown("mdstat", err.Error())
	}
	arrays, ok := parseMdstat(string(data))
	if !ok {
		return formatUnknown("mdstat", "not the kernel's form")
	}
	dataArrays := 0
	for _, a := range arrays {
		if a.system {
			continue
		}
		dataArrays++
		if a.unknown {
			*findings = append(*findings, deviceFinding{protocol.CodeDeviceFormatUnknown,
				"mdstat: no member status of array " + a.name})
		}
		if a.degraded {
			*findings = append(*findings, deviceFinding{protocol.CodeRaidDegraded, "array " + a.name + ": " + a.why})
		}
	}
	h.Facts[FactRaidArrays] = strconv.Itoa(dataArrays)
	return Result{}
}

// mdArray is one array of /proc/mdstat.
type mdArray struct {
	name     string
	system   bool // DSM's system and swap partitions, spread over every slot: a missing member is an empty slot
	degraded bool
	unknown  bool // a redundant array whose member status is not in the form known
	why      string
}

var (
	mdLine    = regexp.MustCompile(`^(md[0-9]+) : (active|inactive)(?: \([a-z-]+\))?(?: (raid[A-Za-z0-9]+|linear))?((?: [A-Za-z0-9]+\[[0-9]+\](?:\([A-Z]\))*)*)\s*$`)
	mdMember  = regexp.MustCompile(`([A-Za-z0-9]+)\[[0-9]+\]((?:\([A-Z]\))*)`)
	mdCounts  = regexp.MustCompile(`\[([0-9]+)/([0-9]+)\] \[([UE_]+)\]`)
	partition = regexp.MustCompile(`([0-9]+)$`)
)

// systemArrays: DSM's system and swap arrays, on the first two partitions of the disks. The number of the partition
// alone does not tell them: an SSD cache lies on the first one too.
var systemArrays = []string{"md0", "md1"}

// parseMdstat reads the arrays of /proc/mdstat. DSM's kernel has a RAID level of its own, raidF1, and marks a member
// with a disk error E, in the status and as its flag, where others write F or _. ok is false when the text is not the
// kernel's form.
func parseMdstat(s string) (arrays []mdArray, ok bool) {
	lines := strings.Split(s, "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "Personalities :") {
		return nil, false
	}
	for i := 0; i < len(lines); i++ {
		m := mdLine.FindStringSubmatch(strings.TrimRight(lines[i], " "))
		if m == nil {
			if strings.HasPrefix(lines[i], "md") {
				return nil, false
			}
			continue
		}
		a := mdArray{name: m[1], system: slices.Contains(systemArrays, m[1])}
		members := mdMember.FindAllStringSubmatch(m[4], -1)
		failed := 0
		for _, mem := range members {
			if p := partition.FindString(mem[1]); p != "1" && p != "2" {
				a.system = false
			}
			if strings.ContainsAny(mem[2], "FE") {
				failed++
			}
		}
		if len(members) == 0 {
			a.system = false
		}
		switch {
		case m[2] == "inactive":
			a.degraded, a.why = true, "inactive"
		case failed > 0:
			a.degraded, a.why = true, fmt.Sprintf("%d member(s) failed", failed)
		}
		var counts []string
		if i+1 < len(lines) {
			counts = mdCounts.FindStringSubmatch(lines[i+1])
		}
		redundant := m[3] != "" && m[3] != "raid0" && m[3] != "linear"
		switch {
		case a.degraded:
		case counts != nil && (counts[1] != counts[2] || strings.ContainsAny(counts[3], "_E")):
			a.degraded, a.why = true, fmt.Sprintf("%s of %s members, [%s]", counts[2], counts[1], counts[3])
		case counts == nil && redundant:
			a.unknown = true
		}
		arrays = append(arrays, a)
	}
	return arrays, true
}

// shortWord keeps what a file says to a short word of letters, digits, '_' and '-', for facts and details.
func shortWord(s string) string {
	b := make([]byte, 0, maxDiskStateLen)
	for i := 0; i < len(s) && len(b) < maxDiskStateLen; i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' {
			b = append(b, c)
		}
	}
	if len(b) == 0 {
		return "empty"
	}
	return string(b)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
