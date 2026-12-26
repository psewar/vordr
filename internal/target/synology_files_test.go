package target

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/protocol"
)

// A synthetic device, in the forms DSM writes (ADR-0271). Names, versions and disks are made up.
const (
	testVersion = `majorversion="7"
minorversion="2"
productversion="7.2.1"
buildphase="GM"
buildnumber="69057"
smallfixnumber="3"
os_name="DSM"
`
	testCheckNone      = `{"blAvailable":false,"checkRSSResult":"success","rebootType":"none","restartType":"none","updateType":"none","version":{"iBuildNumber":0,"iMajor":0,"iMicro":0,"iMinor":0,"iNano":0,"strOsName":"","tags":[]}}`
	testCheckAvailable = `{"blAvailable":true,"checkRSSResult":"success","rebootType":"now","restartType":"none","updateType":"hotfix-security","version":{"iBuildNumber":69059,"iMajor":7,"iMicro":1,"iMinor":2,"iNano":4,"strOsName":"DSM","tags":[]}}`
	testUpdateConf     = `{"autoupdate_type":"hotfix-security","smart_nano_enabled":true}`
	// One package with an upgrade from the vendor, one from another source, one up to date.
	testList = `{"additional":"1","ignore_hidden":false,"packages":{` +
		`"ExampleBackup":{"additional":{"autoupdate":false,"autoupdate_important":true,"available_operation":{"upgrade":{"beta":false,"source":"syno","version":"2.1.0-0200"}},"status":"running"},"id":"ExampleBackup","name":"Example Backup","timestamp":1700000000000,"version":"2.0.4-0180"},` +
		`"community-tool":{"additional":{"autoupdate":false,"autoupdate_important":false,"available_operation":{"upgrade":{"beta":false,"source":"others","version":"1.5.0-3"}},"status":"stopped"},"id":"community-tool","name":"community-tool","timestamp":1700000000000,"version":"1.4.9-1"},` +
		`"ExampleViewer":{"additional":{"autoupdate":true,"autoupdate_important":true,"available_operation":{},"status":"running"},"id":"ExampleViewer","name":"Example Viewer","timestamp":1700000000000,"version":"3.3.0-0400"},` +
		`"ExampleSync":{"additional":{"autoupdate":false,"autoupdate_important":true,"available_operation":{},"status":"running"},"id":"ExampleSync","name":"Example Sync","timestamp":1700000000000,"version":"4.0.2-0050"}` +
		`},"timestamp":"TIMESTAMP"}`
	// The daily check: one the list offers too, one only here, one installed since, one no longer installed.
	testDaily  = `{"ExampleBackup":"2.1.0-0200","ExampleSync":"4.0.3-0051","ExampleViewer":"3.3.0-0400","ExampleGone":"1.0.0-0001"}`
	testMdstat = `Personalities : [raid1] [raid6] [raid5] [raid4]
md2 : active raid5 sata1p5[0] sata3p5[2] sata2p5[1]
      23422717952 blocks super 1.2 level 5, 64k chunk, algorithm 2 [3/3] [UUU]

md1 : active raid1 sata1p2[0] sata3p2[2] sata2p2[1]
      2097088 blocks [4/3] [UUU_]

md0 : active raid1 sata1p1[0] sata3p1[2] sata2p1[1]
      8388544 blocks [4/3] [UUU_]

unused devices: <none>
`
)

type dsmFiles struct {
	t    *testing.T
	root string
	now  time.Time
}

// newDSMFiles writes a device that is up to date in every way; tests change single files.
func newDSMFiles(t *testing.T) *dsmFiles {
	d := &dsmFiles{t: t, root: t.TempDir(), now: time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)}
	d.write(dsmVersionFile, testVersion)
	d.write(dsmCheckFile, testCheckNone)
	d.write(dsmUpdateConf, testUpdateConf)
	d.write(dsmPackageList, strings.Replace(strings.NewReplacer(
		`"upgrade":{"beta":false,"source":"syno","version":"2.1.0-0200"}`, ``,
		`"upgrade":{"beta":false,"source":"others","version":"1.5.0-3"}`, ``).Replace(testList),
		"TIMESTAMP", d.unix(-2*time.Hour), 1))
	d.write("mdstat", testMdstat)
	for _, disk := range []string{"sata1", "sata2", "sata3"} {
		for _, state := range diskStates {
			d.write(dsmDisks+"/"+disk+"/"+state, "normal")
		}
		d.write(dsmDisks+"/"+disk+"/wdda_status", "not_support")
		d.write(dsmDisks+"/"+disk+"/temperature", "31")
	}
	return d
}

// unix: the time the package center's list carries, in seconds as DSM writes it.
func (d *dsmFiles) unix(ago time.Duration) string {
	return strconv.FormatInt(d.now.Add(ago).Unix(), 10)
}

func (d *dsmFiles) write(rel, content string) {
	d.t.Helper()
	path := filepath.Join(d.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		d.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		d.t.Fatal(err)
	}
	if err := os.Chtimes(path, d.now.Add(-time.Hour), d.now.Add(-time.Hour)); err != nil {
		d.t.Fatal(err)
	}
}

func (d *dsmFiles) age(rel string, ago time.Duration) {
	d.t.Helper()
	at := d.now.Add(-ago)
	if err := os.Chtimes(filepath.Join(d.root, filepath.FromSlash(rel)), at, at); err != nil {
		d.t.Fatal(err)
	}
}

func (d *dsmFiles) check() (Status, Result) {
	f := newSynologyFiles(d.root, 72*time.Hour)
	f.mdstat = filepath.Join(d.root, "mdstat")
	f.now = func() time.Time { return d.now }
	return f.Check(context.Background())
}

func TestDSMFilesUpToDate(t *testing.T) {
	st, res := newDSMFiles(t).check()
	if !res.OK() {
		t.Fatalf("check: %+v", res)
	}
	if st.Product != "Synology DSM" || st.Installed != "7.2.1-69057 Update 3" || len(st.Offers) != 0 {
		t.Fatalf("status: %+v", st)
	}
	if st.Facts[FactDSMAutoUpdateType] != "hotfix-security" || st.Facts[FactSourcesUnchecked] != "" ||
		st.Facts[FactPackagesAutoAll] != "1" || st.Facts[FactPackagesAutoImport] != "2" || st.SelfUpdate != "" {
		t.Fatalf("facts: %v, self update %q", st.Facts, st.SelfUpdate)
	}
	// The system partitions miss the member of the empty slot: no finding.
	if h := st.Health; h == nil || h.Code != "" || h.Facts[FactRaidArrays] != "1" || h.Facts[FactDisks] != "3" ||
		h.Facts["disk_sata2_temperature_c"] != "31" {
		t.Fatalf("health: %+v", st.Health)
	}
}

func TestDSMFilesOffers(t *testing.T) {
	d := newDSMFiles(t)
	d.write(dsmCheckFile, testCheckAvailable)
	d.write(dsmPackageList, strings.Replace(testList, "TIMESTAMP", d.unix(-time.Hour), 1))
	d.write(dsmAutoUpgrade, testDaily)
	st, res := d.check()
	if !res.OK() {
		t.Fatalf("check: %+v", res)
	}
	want := []Offer{
		{Name: "DSM", Version: "7.2.1-69059 Update 4", Security: true},
		{Name: "package ExampleBackup", Version: "2.1.0-0200", From: "2.0.4-0180"},
		{Name: "package community-tool", Version: "1.5.0-3", From: "1.4.9-1"},
		{Name: "package ExampleSync", Version: "4.0.3-0051", From: "4.0.2-0050"},
	}
	if len(st.Offers) != len(want) {
		t.Fatalf("offers: %+v", st.Offers)
	}
	for i := range want {
		if st.Offers[i] != want[i] {
			t.Errorf("offer %d: %+v, want %+v", i, st.Offers[i], want[i])
		}
	}
	if st.Facts[FactDSMReboot] != "now" {
		t.Fatalf("facts: %v", st.Facts)
	}
}

// The package center's list is old, or gone after a start: the other sources count as unchecked, and the daily
// check's offers come without the installed version.
func TestDSMFilesSourcesUnchecked(t *testing.T) {
	d := newDSMFiles(t)
	d.write(dsmPackageList, strings.Replace(testList, "TIMESTAMP", d.unix(-100*time.Hour), 1))
	st, res := d.check()
	if !res.OK() || st.Facts[FactSourcesUnchecked] != "true" || len(st.Offers) != 2 {
		t.Fatalf("old list: %+v %v %+v", res, st.Facts, st.Offers)
	}
	if err := os.Remove(filepath.Join(d.root, dsmPackageList)); err != nil {
		t.Fatal(err)
	}
	d.write(dsmAutoUpgrade, testDaily)
	st, res = d.check()
	if !res.OK() || st.Facts[FactSourcesUnchecked] != "true" || len(st.Offers) != 4 || st.Offers[0].From != "" ||
		!st.Offers[0].FromUnknown {
		t.Fatalf("no list: %+v %v %+v", res, st.Facts, st.Offers)
	}
}

// A list another caller of DSM wrote has the installed versions alone (a smaller field mask, no
// available_operation): its silence is no "up to date". The daily check's offers stay, with their installed version,
// and the other sources count as unchecked.
func TestDSMFilesListWithoutUpgrades(t *testing.T) {
	d := newDSMFiles(t)
	d.write(dsmPackageList, `{"additional":"2113664","ignore_hidden":false,"packages":{`+
		`"ExampleBackup":{"additional":{"install_type":"","status":"running"},"id":"ExampleBackup","version":"2.0.4-0180"},`+
		`"community-tool":{"additional":{"install_type":"","status":"stopped"},"id":"community-tool","version":"1.4.9-1"},`+
		`"ExampleSync":{"additional":{"install_type":"","status":"running"},"id":"ExampleSync","version":"4.0.2-0050"}`+
		`},"timestamp":"`+d.unix(-time.Hour)+`"}`)
	d.write(dsmAutoUpgrade, testDaily)
	st, res := d.check()
	if !res.OK() || st.Facts[FactSourcesUnchecked] != "true" {
		t.Fatalf("list without upgrades: %+v %v", res, st.Facts)
	}
	if _, ok := st.Facts[FactPackagesAutoImport]; ok {
		t.Errorf("auto-update counts from a list without the flags: %v", st.Facts)
	}
	want := []Offer{{Name: "package ExampleBackup", Version: "2.1.0-0200", From: "2.0.4-0180"},
		{Name: "package ExampleSync", Version: "4.0.3-0051", From: "4.0.2-0050"}}
	if !slices.Equal(st.Offers, want) {
		t.Errorf("offers: %+v", st.Offers)
	}
}

func TestDSMFilesStaleCheck(t *testing.T) {
	d := newDSMFiles(t)
	d.age(dsmCheckFile, 80*time.Hour)
	if st, res := d.check(); !res.OK() || st.Health.Code != protocol.CodeDeviceCheckStale {
		t.Fatalf("old check: %+v %+v", res, st.Health)
	}
	d = newDSMFiles(t)
	d.write(dsmCheckFile, strings.Replace(testCheckNone, `"success"`, `"failed"`, 1))
	if st, res := d.check(); !res.OK() || st.Health.Code != protocol.CodeDeviceCheckStale ||
		!strings.Contains(st.Health.Detail, "did not reach") {
		t.Fatalf("server not reached: %+v %+v", res, st.Health)
	}
	d = newDSMFiles(t)
	if err := os.Remove(filepath.Join(d.root, dsmCheckFile)); err != nil {
		t.Fatal(err)
	}
	if st, res := d.check(); !res.OK() || st.Health.Code != protocol.CodeDeviceCheckStale {
		t.Fatalf("no check: %+v %+v", res, st.Health)
	}
}

// A data array that misses a member comes first, before a disk; both are in the detail.
func TestDSMFilesDeviceHealth(t *testing.T) {
	d := newDSMFiles(t)
	d.write(dsmDisks+"/sata3/predict_status", "failing")
	d.age(dsmCheckFile, 80*time.Hour)
	st, res := d.check()
	if !res.OK() || st.Health.Code != protocol.CodeDiskWarning || !strings.Contains(st.Health.Detail, "sata3") {
		t.Fatalf("disk: %+v %+v", res, st.Health)
	}
	d.write("mdstat", strings.Replace(testMdstat, "[3/3] [UUU]", "[3/2] [UU_]", 1))
	st, res = d.check()
	if !res.OK() || st.Health.Code != protocol.CodeRaidDegraded || !strings.Contains(st.Health.Detail, "md2") ||
		!strings.Contains(st.Health.Detail, "sata3") || !strings.Contains(st.Health.Detail, "update check") {
		t.Fatalf("array: %+v %+v", res, st.Health)
	}
}

func TestDSMFilesFormatUnknown(t *testing.T) {
	for name, tc := range map[string]struct{ file, content string }{
		"version without build":   {dsmVersionFile, `productversion="7.2.1"`},
		"version fix not number":  {dsmVersionFile, strings.Replace(testVersion, `smallfixnumber="3"`, `smallfixnumber="x"`, 1)},
		"check not json":          {dsmCheckFile, `available=no`},
		"check without available": {dsmCheckFile, `{"checkRSSResult":"success","version":{}}`},
		"update.conf not json":    {dsmUpdateConf, `autoupdate=yes`},
		"list without packages":   {dsmPackageList, `{"timestamp":"1700000000"}`},
		"list without version":    {dsmPackageList, `{"packages":{"ExampleSync":{"additional":{}}}}`},
		"list timestamp":          {dsmPackageList, `{"packages":{},"timestamp":"soon"}`},
		"daily not a map":         {dsmAutoUpgrade, `["ExampleSync"]`},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDSMFiles(t)
			d.write(tc.file, tc.content)
			_, res := d.check()
			if res.Code != protocol.CodeDeviceFormatUnknown || !strings.HasPrefix(res.Detail, filepath.Base(tc.file)) &&
				!strings.HasPrefix(res.Detail, tc.file) {
				t.Fatalf("%+v", res)
			}
		})
	}
	d := newDSMFiles(t)
	if err := os.Remove(filepath.Join(d.root, dsmVersionFile)); err != nil {
		t.Fatal(err)
	}
	if _, res := d.check(); res.Code != protocol.CodeDeviceFormatUnknown || !strings.Contains(res.Detail, "mounted") {
		t.Fatalf("no version file: %+v", res)
	}
}

func TestParseMdstat(t *testing.T) {
	failed := strings.Replace(testMdstat, "sata3p5[2]", "sata3p5[2](F)", 1)
	arrays, ok := parseMdstat(failed)
	if !ok || len(arrays) != 3 || arrays[0].system || !arrays[0].degraded || !arrays[1].system || !arrays[2].system {
		t.Fatalf("failed member: %v %+v", ok, arrays)
	}
	inactive := "Personalities : [raid1]\nmd3 : inactive sdb3[1](S) sda3[0](S)\n      7803302208 blocks\n\nunused devices: <none>\n"
	if arrays, ok := parseMdstat(inactive); !ok || len(arrays) != 1 || !arrays[0].degraded || arrays[0].why != "inactive" {
		t.Fatalf("inactive: %v %+v", ok, arrays)
	}
	if _, ok := parseMdstat("no arrays here"); ok {
		t.Fatal("text that is not mdstat")
	}
}

// testFeed: a source list as the package center keeps it, stable apart from beta, per package id.
func testFeed(stable string) string {
	return `{"beta":{"ExampleBackup":{"beta":true,"version":"2.2.0-0300"}},"stable":{` + stable + `}}`
}

// Where the list carries no upgrades, the source lists the package center fetched decide (ADR-0271): a stable version
// newer than the installed one, from either list, the newest of them; an older one (a beta installed ahead) is no
// offer, a version in another form is counted, not compared. The daily check adds what they do not have.
func TestDSMFilesOffersFromTheSourceLists(t *testing.T) {
	d := newDSMFiles(t)
	d.write(dsmPackageList, `{"additional":"2113664","packages":{`+
		`"ExampleBackup":{"additional":{"status":"running"},"version":"2.0.4-0180"},`+
		`"community-tool":{"additional":{"status":"stopped"},"version":"4.25.9.0-4"},`+
		`"ocr-tool":{"additional":{"status":"running"},"version":"1.9.99.5"},`+
		`"ahead-tool":{"additional":{"status":"running"},"version":"3.1.0-2"},`+
		`"odd-tool":{"additional":{"status":"running"},"version":"1.0.0-1"},`+
		`"ExampleSync":{"additional":{"status":"running"},"version":"4.0.2-0050"}`+
		`},"timestamp":"`+d.unix(-3*time.Hour)+`"}`)
	d.write(dsmVendorFeed, testFeed(`"ExampleBackup":{"beta":false,"version":"2.1.0-0200"},"ExampleViewer":{"version":"9.0.0-1"}`))
	d.write(dsmOtherFeed, testFeed(`"community-tool":{"version":"4.26.270-5"},"ocr-tool":{"version":"2.2.0"},`+
		`"ahead-tool":{"version":"3.0.9-9"},"odd-tool":{"version":"1.1.0-rc1"},"no-version":{"desc":"x"}`))
	d.write(dsmAutoUpgrade, testDaily)
	st, res := d.check()
	if !res.OK() {
		t.Fatalf("check: %+v", res)
	}
	want := []Offer{{Name: "package ExampleBackup", Version: "2.1.0-0200", From: "2.0.4-0180"},
		{Name: "package community-tool", Version: "4.26.270-5", From: "4.25.9.0-4"},
		{Name: "package ocr-tool", Version: "2.2.0", From: "1.9.99.5"},
		{Name: "package ExampleSync", Version: "4.0.3-0051", From: "4.0.2-0050"}}
	if !slices.Equal(st.Offers, want) {
		t.Errorf("offers: %+v", st.Offers)
	}
	if st.Facts[FactSourcesUnchecked] != "" || st.Facts[FactPackagesUncompared] != "1" ||
		st.Facts[FactPackageSourcesAt] == "" || st.Facts[FactPackageListAt] != "" {
		t.Errorf("facts: %v", st.Facts)
	}
	d.age(dsmOtherFeed, 100*time.Hour) // the older list counts
	if st, _ := d.check(); st.Facts[FactSourcesUnchecked] != "true" {
		t.Errorf("an old source list: %v", st.Facts)
	}
}

// A full list at least as new as the source lists is DSM's own decision; one older than them gives way to them.
func TestDSMFilesFullListOrSourceLists(t *testing.T) {
	d := newDSMFiles(t) // the full list: ExampleBackup and community-tool offered, written 2 h ago
	d.write(dsmPackageList, strings.Replace(testList, "TIMESTAMP", d.unix(-30*time.Minute), 1))
	d.write(dsmOtherFeed, testFeed(`"ExampleSync":{"version":"4.0.9-0090"}`)) // written 1 h ago
	st, res := d.check()
	if !res.OK() || len(st.Offers) != 2 || st.Facts[FactPackageListAt] == "" {
		t.Fatalf("the newer full list decides: %+v %+v %v", res, st.Offers, st.Facts)
	}
	d.write(dsmPackageList, strings.Replace(testList, "TIMESTAMP", d.unix(-3*time.Hour), 1))
	st, _ = d.check()
	if want := []Offer{{Name: "package ExampleSync", Version: "4.0.9-0090", From: "4.0.2-0050"}}; !slices.Equal(st.Offers, want) {
		t.Errorf("the newer source list decides: %+v", st.Offers)
	}
}

func TestDSMFilesSourceListFormat(t *testing.T) {
	for name, body := range map[string]string{"not json": `{"stable":`, "no stable": `{"beta":{}}`,
		"no versions": `{"stable":{"a":{"ver":"1.0"},"b":{"desc":"x"}}}`} {
		d := newDSMFiles(t)
		d.write(dsmOtherFeed, body)
		if _, res := d.check(); res.Code != protocol.CodeDeviceFormatUnknown || !strings.Contains(res.Detail, "otherserver") {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestNewerPackageVersion(t *testing.T) {
	for _, tc := range []struct {
		a, b      string
		newer, ok bool
	}{
		{"2.2.0", "1.9.99.5", true, true},
		{"4.26.270-5", "4.25.9.0-4", true, true},
		{"4.0.4-27894", "4.0.3-27892", true, true},
		{"1.0.1-2", "1.0-10", true, true}, // the version before the build
		{"1.0-10", "1.0.0-9", true, true}, // a missing group is 0
		{"2.0.0-0317", "2.0.0-0317", false, true},
		{"3.0.9-9", "3.1.0-2", false, true},
		{"1.1.0-rc1", "1.0.0-1", false, false},
		{"v2", "1", false, false},
	} {
		if newer, ok := newerVersion(tc.a, tc.b); newer != tc.newer || ok != tc.ok {
			t.Errorf("%s over %s: %v %v", tc.a, tc.b, newer, ok)
		}
	}
}

// The result of DSM's check stays until its next one: an update installed since, or a newer one, is no offer.
func TestDSMFilesUpdateInstalledSince(t *testing.T) {
	for name, tc := range map[string]struct {
		build, fix string
		offers     int
	}{
		"before":      {"69057", "3", 1},
		"same build":  {"69059", "3", 1},
		"installed":   {"69059", "4", 0},
		"newer":       {"69059", "5", 0},
		"newer build": {"69060", "0", 0},
	} {
		d := newDSMFiles(t)
		d.write(dsmCheckFile, testCheckAvailable) // 7.2.1-69059 Update 4
		d.write(dsmVersionFile, strings.NewReplacer(`"69057"`, `"`+tc.build+`"`, `smallfixnumber="3"`,
			`smallfixnumber="`+tc.fix+`"`).Replace(testVersion))
		if st, res := d.check(); !res.OK() || len(st.Offers) != tc.offers || (st.Facts[FactDSMReboot] != "") != (tc.offers > 0) {
			t.Errorf("%s: %+v %+v %v", name, res, st.Offers, st.Facts)
		}
	}
}

// A package newer than the daily check's version, installed since, is no offer back.
func TestDSMFilesDailyCheckIsNoDowngrade(t *testing.T) {
	d := newDSMFiles(t) // ExampleSync 4.0.2-0050, ExampleViewer 3.3.0-0400
	d.write(dsmAutoUpgrade, `{"ExampleSync":"4.0.1-0099","ExampleViewer":"3.3.0-0401"}`)
	st, res := d.check()
	want := []Offer{{Name: "package ExampleViewer", Version: "3.3.0-0401", From: "3.3.0-0400"}}
	if !res.OK() || !slices.Equal(st.Offers, want) {
		t.Fatalf("%+v %+v", res, st.Offers)
	}
}

// The newest source list says whether the full list is behind, the oldest whether the sources are checked; times are
// compared in whole seconds, as the list's is.
func TestDSMFilesAgesOfTheSourceLists(t *testing.T) {
	d := newDSMFiles(t)
	d.write(dsmPackageList, strings.Replace(testList, "TIMESTAMP", d.unix(-2*time.Hour), 1))
	d.write(dsmVendorFeed, testFeed(`"ExampleBackup":{"version":"2.0.4-0180"}`))
	d.age(dsmVendorFeed, 3*time.Hour)
	d.write(dsmOtherFeed, testFeed(`"community-tool":{"version":"1.6.0-1"}`)) // 1 h ago
	st, res := d.check()
	want := []Offer{{Name: "package community-tool", Version: "1.6.0-1", From: "1.4.9-1"}}
	if !res.OK() || !slices.Equal(st.Offers, want) ||
		st.Facts[FactPackageSourcesAt] != d.now.Add(-3*time.Hour).Format(time.RFC3339) {
		t.Fatalf("one newer source list: %+v %+v %v", res, st.Offers, st.Facts)
	}
	d.age(dsmOtherFeed, 2*time.Hour-300*time.Millisecond) // in the list's second
	if st, _ = d.check(); st.Facts[FactPackageListAt] == "" || len(st.Offers) != 2 {
		t.Fatalf("the same second: %+v %v", st.Offers, st.Facts)
	}
}

// A file of the updates in an unknown form fails the check, but the array and the disk stay known beside it; one of
// the health in an unknown form is a finding, and the updates stay known.
func TestDSMFilesUpdatesAndHealthApart(t *testing.T) {
	d := newDSMFiles(t)
	d.write(dsmOtherFeed, `{"beta":{}}`)
	d.write("mdstat", strings.Replace(testMdstat, "[3/3] [UUU]", "[3/2] [UU_]", 1))
	st, res := d.check()
	if res.Code != protocol.CodeDeviceFormatUnknown || st.Health == nil || st.Health.Code != protocol.CodeRaidDegraded {
		t.Fatalf("unknown source list: %+v %+v", res, st.Health)
	}
	d = newDSMFiles(t)
	d.write(dsmCheckFile, testCheckAvailable)
	d.write("mdstat", "md0 : something else\n")
	st, res = d.check()
	if !res.OK() || len(st.Offers) != 1 || st.Health.Code != protocol.CodeDeviceFormatUnknown ||
		!strings.HasPrefix(st.Health.Detail, "mdstat") {
		t.Fatalf("unknown mdstat: %+v %+v %+v", res, st.Offers, st.Health)
	}
	d.write(dsmDisks+"/sata2/smart", "failing")
	if st, _ = d.check(); st.Health.Code != protocol.CodeDiskWarning {
		t.Fatalf("a disk beside an unknown mdstat: %+v", st.Health)
	}
}

// Every disk's state is read, and the facts stay within the 64 the hub takes of one source.
func TestDSMFilesManyDisks(t *testing.T) {
	d := newDSMFiles(t)
	for i := 4; i <= 70; i++ {
		d.write(dsmDisks+"/sata"+strconv.Itoa(i)+"/temperature", "30")
	}
	d.write(dsmDisks+"/sata9/predict_status", "failing") // sorts last
	st, res := d.check()
	if !res.OK() || st.Health.Code != protocol.CodeDiskWarning || st.Health.Facts[FactDisks] != "70" ||
		st.Health.Facts[FactTemperaturesLeft] != "14" || len(st.Health.Facts) > 64 {
		t.Fatalf("%+v %d facts, %s left, %s", res, len(st.Health.Facts), st.Health.Facts[FactTemperaturesLeft], st.Health.Detail)
	}
}

// The forms of DSM's own kernel: the level raidF1, the member state E; and a cache on the first partitions, which is
// no system array.
func TestParseMdstatOfDSM(t *testing.T) {
	for name, tc := range map[string]struct {
		line, counts      string
		degraded, unknown bool
	}{
		"raidF1":           {"md2 : active raidF1 sda3[0] sdb3[1] sdc3[2]", "[3/3] [UUU]", false, false},
		"raidF1 degraded":  {"md2 : active raidF1 sda3[0] sdb3[1]", "[3/2] [UU_]", true, false},
		"E in the status":  {"md2 : active raid5 sda3[0] sdb3[1] sdc3[2]", "[3/3] [UEU]", true, false},
		"E as the flag":    {"md2 : active raid5 sda3[0] sdb3[1](E) sdc3[2]", "[3/3] [UUU]", true, false},
		"two flags":        {"md2 : active raid1 sda3[0] sdb3[1](W)(F)", "[2/2] [UU]", true, false},
		"E without counts": {"md2 : active linear sda3[0](E)", "64k rounding", true, false},
		"linear":           {"md2 : active linear sda3[0]", "64k rounding", false, false},
		"raid0":            {"md2 : active raid0 sda3[0] sdb3[1]", "64k chunks", false, false},
		"unknown status":   {"md2 : active raid1 sda3[0] sdb3[1]", "[2/2] [UX]", false, true},
		"nvme cache":       {"md3 : active raid1 nvme0n1p1[0]", "[2/1] [U_]", true, false},
	} {
		arrays, ok := parseMdstat("Personalities : [raid1]\n" + tc.line + "\n      1000 blocks super 1.2 " + tc.counts + "\n")
		if !ok || len(arrays) != 1 || arrays[0].system || arrays[0].degraded != tc.degraded || arrays[0].unknown != tc.unknown {
			t.Errorf("%s: %v %+v", name, ok, arrays)
		}
	}
	d := newDSMFiles(t)
	d.write("mdstat", strings.Replace(testMdstat, "[3/3] [UUU]", "[3/3] [UXU]", 1))
	if st, res := d.check(); !res.OK() || st.Health.Code != protocol.CodeDeviceFormatUnknown {
		t.Errorf("unknown status: %+v %+v", res, st.Health)
	}
}
