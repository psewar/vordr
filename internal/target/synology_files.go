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
	dsmDisks        = "run/synostorage/disks"
	maxDeviceFile   = 8 << 20 // the package list is the largest, some hundred KB
	maxDisks        = 64
	maxDiskStateLen = 64
)

// DSMFiles: what synology-dsm-files reads below root, the files and the disks' folder - what a container must mount
// read-only (deploy/nas/compose.yaml, checked by its test).
func DSMFiles() []string {
	return []string{dsmVersionFile, dsmCheckFile, dsmUpdateConf, dsmAutoUpgrade, dsmPackageList, dsmDisks}
}

// Facts the driver reports beside the firmware's (source.Report.Facts).
const (
	FactDSMCheckedAt       = "dsm_checked_at"      // RFC 3339: when DSM's own update check last wrote its result
	FactDSMReboot          = "dsm_reboot"          // with an offered DSM update: DSM's word for the restart it needs
	FactDSMAutoUpdateType  = "dsm_autoupdate_type" // DSM's own update setting, as update.conf names it
	FactPackageListAt      = "package_list_at"     // RFC 3339: when the package center last fetched its sources
	FactSourcesUnchecked   = "sources_unchecked"   // "true": the package center's list is old or missing
	FactPackagesAutoAll    = "packages_autoupdate_all"
	FactPackagesAutoImport = "packages_autoupdate_important"
	FactRaidArrays         = "raid_arrays" // data arrays found, the system partitions not counted
	FactDisks              = "disks"
)

// deviceFinding is one thing about the device someone should look at; the most urgent code comes first.
type deviceFinding struct {
	code   protocol.Code
	detail string
}

var findingOrder = []protocol.Code{protocol.CodeRaidDegraded, protocol.CodeDiskWarning, protocol.CodeDeviceCheckStale}

func (f *synologyFiles) Check(context.Context) (Status, Result) {
	st := Status{Product: "Synology DSM", Facts: map[string]string{}}
	var findings []deviceFinding
	installed, res := f.installed()
	if !res.OK() {
		return Status{}, res
	}
	st.Installed = installed
	for _, step := range []func(*Status, *[]deviceFinding) Result{f.dsmCheck, f.updateSetting, f.packages} {
		if res := step(&st, &findings); !res.OK() {
			return Status{}, res
		}
	}
	health := &Health{Facts: map[string]string{}}
	for _, step := range []func(*Health, *[]deviceFinding) Result{f.disks, f.arrays} {
		if res := step(health, &findings); !res.OK() {
			return Status{}, res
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
	st.Health = health
	return st, Result{}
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
)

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

// packages: the upgrades the package center offers, every source, and those of the daily auto-update check (vendor
// packages only) that the list does not offer yet. The driver compares no versions: an offer is what DSM offers, and
// one of the daily check is left out once the list shows its version installed.
func (f *synologyFiles) packages(st *Status, _ *[]deviceFinding) Result {
	list, listAt, haveList, res := f.packageList()
	if !res.OK() {
		return res
	}
	// A list another caller of DSM wrote carries the installed versions alone: its upgrades are not known either.
	known := haveList && list.offersKnown()
	if !known || f.now().Sub(listAt) > f.stale {
		st.Facts[FactSourcesUnchecked] = "true"
	}
	offered := map[string]bool{}
	if known {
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
				st.Offers = append(st.Offers, Offer{Name: "package " + name, Version: up.Version, From: e.Version})
				offered[name] = true
			}
		}
		st.Facts[FactPackagesAutoAll] = strconv.Itoa(all)
		st.Facts[FactPackagesAutoImport] = strconv.Itoa(important)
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
		switch {
		case offered[name] || daily[name] == "":
		case haveList && !installed: // removed since the check
		case haveList && e.Version == daily[name]: // updated since the check
		default:
			st.Offers = append(st.Offers, Offer{Name: "package " + name, Version: daily[name], From: e.Version})
		}
	}
	return Result{}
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
	n := 0
	for _, e := range entries {
		if !e.IsDir() || !diskName.MatchString(e.Name()) || n == maxDisks {
			continue
		}
		n++
		disk := e.Name()
		for _, state := range diskStates {
			data, _, exists, res := f.read(dsmDisks + "/" + disk + "/" + state)
			if !res.OK() {
				return res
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
			return res
		}
		if t := strings.TrimSpace(string(data)); exists && digits.MatchString(t) && len(t) <= 3 {
			h.Facts["disk_"+disk+"_temperature_c"] = t
		}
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
	why      string
}

var (
	mdLine    = regexp.MustCompile(`^(md[0-9]+) : (active|inactive)(?: \([a-z-]+\))?(?: (raid[0-9]+|linear))?((?: [A-Za-z0-9]+\[[0-9]+\](?:\([A-Z]\))?)*)\s*$`)
	mdMember  = regexp.MustCompile(`([A-Za-z0-9]+)\[[0-9]+\](\(([A-Z])\))?`)
	mdCounts  = regexp.MustCompile(`\[([0-9]+)/([0-9]+)\] \[([U_]+)\]`)
	partition = regexp.MustCompile(`([0-9]+)$`)
)

// parseMdstat reads the arrays of /proc/mdstat. ok is false when the text is not the kernel's form.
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
		a := mdArray{name: m[1], system: true}
		members := mdMember.FindAllStringSubmatch(m[4], -1)
		failed := 0
		for _, mem := range members {
			if p := partition.FindString(mem[1]); p != "1" && p != "2" {
				a.system = false
			}
			if mem[3] == "F" {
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
		if i+1 < len(lines) {
			if c := mdCounts.FindStringSubmatch(lines[i+1]); c != nil && !a.degraded {
				if c[1] != c[2] || strings.Contains(c[3], "_") {
					a.degraded, a.why = true, fmt.Sprintf("%s of %s members", c[2], c[1])
				}
			}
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
