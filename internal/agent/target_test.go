package agent

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hub"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/target"
	"github.com/psewar/vordr/internal/wire"
)

type stubDriver struct {
	status    target.Status
	check     target.Result
	backup    target.Result
	exports   int
	exportLen int
	// first: the results of the next checks, in order, before check holds; asked counts every check.
	first []target.Result
	asked int
}

func (s *stubDriver) Name() string { return "synology-dsm" }
func (s *stubDriver) Check(context.Context) (target.Status, target.Result) {
	s.asked++
	if len(s.first) > 0 {
		res := s.first[0]
		s.first = s.first[1:]
		return s.status, res
	}
	return s.status, s.check
}

// quickChecker: a TargetChecker whose pauses between two attempts take no time; pauses, if set, notes them.
func quickChecker(d target.Driver, store target.Store, maxAge time.Duration, now func() time.Time,
	pauses *[]time.Duration) targetChecker {
	c := TargetChecker(d, store, maxAge, now, nil).(targetChecker)
	c.wait = func(_ context.Context, p time.Duration) bool {
		if pauses != nil {
			*pauses = append(*pauses, p)
		}
		return true
	}
	return c
}
func (s *stubDriver) Backup(context.Context) ([]byte, string, target.Result) {
	if !s.backup.OK() {
		return nil, ".dss", s.backup
	}
	s.exports++
	return make([]byte, s.exportLen), ".dss", target.Result{}
}

// reportOf: the two sources of an appliance's report - which reaches the hub whole, in every case these tests play
// (ADR-0195).
func reportOf(t *testing.T, r wire.Report) (fw, bk source.Report) {
	t.Helper()
	if len(r.Sources) != 2 || r.Sources[1].Source != ConfigBackupSource || r.Reboot != nil {
		t.Fatalf("report: %+v", r)
	}
	if miss := hub.ReportNotTaken(r); miss != nil {
		t.Errorf("the hub does not take %v of %+v", miss, r)
	}
	return r.Sources[0], r.Sources[1]
}

// The report of an appliance: its firmware as one source, the freshness of its configuration backup as another;
// exports are renewed daily, not on every check, and a backup older than max_age_h is a problem (ADR-0090).
func TestTargetChecker(t *testing.T) {
	d := &stubDriver{exportLen: 2048, status: target.Status{Product: "Synology DSM", Model: "DS-TEST",
		Installed: "7.9.9-99999 Update 1", SelfUpdate: "on (hotfix-security)", Facts: map[string]string{"update_check": "hotfix"}}}
	now := time.Unix(1700000000, 0).UTC()
	clock := func() time.Time { return now }
	c := quickChecker(d, target.Store{Dir: filepath.Join(t.TempDir(), "config-backups"), Keep: 5}, 26*time.Hour, clock, nil)

	fw, bk := reportOf(t, c.Check(context.Background()))
	if fw.State != protocol.SourceUpToDate || fw.Source != "synology-dsm" || fw.Facts["self_update"] != "on (hotfix-security)" ||
		fw.Facts["model"] != "DS-TEST" || fw.Facts["update_check"] != "hotfix" {
		t.Fatalf("firmware: %+v", fw)
	}
	if bk.State != protocol.SourceUpToDate || bk.Facts["config_backup_at"] != "2023-11-14T22:13:20Z" || d.exports != 1 {
		t.Fatalf("first check exports: %+v, exports %d", bk, d.exports)
	}

	now = now.Add(20 * time.Hour) // still fresh: no new export
	if _, bk = reportOf(t, c.Check(context.Background())); d.exports != 1 || bk.State != protocol.SourceUpToDate {
		t.Fatalf("within a day: exports %d, %+v", d.exports, bk)
	}
	now = now.Add(5 * time.Hour) // 25 h: older than max_age less the margin, renewed
	if _, bk = reportOf(t, c.Check(context.Background())); d.exports != 2 || bk.Facts["config_backup_at"] != "2023-11-15T23:13:20Z" {
		t.Fatalf("after 25 h: exports %d, %+v", d.exports, bk)
	}

	d.status.Offers = []target.Offer{{Name: "DSM", Version: "DSM 7.9.9-99999 Update 2", Security: true},
		{Name: "DSM (new major version)", Version: target.UnknownVersion}}
	fw, _ = reportOf(t, c.Check(context.Background()))
	if fw.State != protocol.SourceUpdatesAvailable || fw.Pending != 2 || fw.Security != 1 || len(fw.Packages) != 2 ||
		fw.Packages[0].From != "7.9.9-99999 Update 1" || fw.Packages[1].To != target.UnknownVersion {
		t.Fatalf("offers: %+v", fw)
	}

	// The device refuses the login: the firmware entry says why, no export is tried, the last one still counts.
	d.check = target.Result{Code: protocol.CodeFailedTargetAuth, Detail: "DSM error 400"}
	now = now.Add(25 * time.Hour)
	fw, bk = reportOf(t, c.Check(context.Background()))
	if fw.State != protocol.SourceCheckFailed || fw.Code != protocol.CodeFailedTargetAuth || d.exports != 2 {
		t.Fatalf("refused login: %+v, exports %d", fw, d.exports)
	}
	if bk.State != protocol.SourceUpToDate || bk.Detail == "" {
		t.Fatalf("last export 25 h old is still within max_age: %+v", bk)
	}
	now = now.Add(2 * time.Hour) // 27 h: no export within max_age any more
	if _, bk = reportOf(t, c.Check(context.Background())); bk.State != protocol.SourceCheckFailed ||
		bk.Code != protocol.CodeFailedConfigBackup || bk.Facts["config_backup_at"] == "" {
		t.Fatalf("stale backup must be a problem: %+v", bk)
	}

	// The device answers again, but the export fails: still a problem, with the driver's reason.
	d.check = target.Result{}
	d.backup = target.Result{Code: protocol.CodeFailedConfigBackup, Detail: "export of 100 bytes is not xz"}
	if _, bk = reportOf(t, c.Check(context.Background())); bk.Code != protocol.CodeFailedConfigBackup ||
		bk.Detail != "export of 100 bytes is not xz" {
		t.Fatalf("failed export: %+v", bk)
	}
}

// An offer for a package on the device names the version it replaces; the firmware's offer replaces the installed
// firmware (ADR-0198).
func TestTargetCheckerPackageOffers(t *testing.T) {
	d := &stubDriver{exportLen: 2048, status: target.Status{Product: "pfSense", Installed: "1.2.3-RELEASE",
		Offers: []target.Offer{{Name: "pfSense", Version: "1.3.0-RELEASE"},
			{Name: "package pkg-a", From: "1.0", Version: "1.1"}}}}
	c := quickChecker(d, target.Store{Dir: t.TempDir(), Keep: 5}, 26*time.Hour, time.Now, nil)
	fw, _ := reportOf(t, c.Check(context.Background()))
	want := []source.Package{{Name: "pfSense", From: "1.2.3-RELEASE", To: "1.3.0-RELEASE"},
		{Name: "package pkg-a", From: "1.0", To: "1.1"}}
	if fw.State != protocol.SourceUpdatesAvailable || fw.Pending != 2 || len(fw.Packages) != 2 {
		t.Fatalf("offers: %+v", fw)
	}
	for i := range want {
		if p := fw.Packages[i]; p.Name != want[i].Name || p.From != want[i].From || p.To != want[i].To {
			t.Errorf("package %d: %+v, want %+v", i, p, want[i])
		}
	}
}

// An offer no install takes - a release in another branch (ADR-0204) - is pending and kept back: the package says so,
// and the report counts it, so that the hub leaves it out of what the install button takes.
func TestTargetCheckerKeptBackOffer(t *testing.T) {
	d := &stubDriver{exportLen: 2048, status: target.Status{Product: "pfSense", Installed: "1.2.3-RELEASE",
		Offers: []target.Offer{{Name: "package pfSense-pkg-acme", From: "1.2", Version: "1.3.2"},
			{Name: "pfSense (other branch)", From: "1.2.3", Version: "1.3.0", KeptBack: true}}}}
	c := quickChecker(d, target.Store{Dir: t.TempDir(), Keep: 5}, 26*time.Hour, time.Now, nil)
	fw, _ := reportOf(t, c.Check(context.Background()))
	if fw.Pending != 2 || fw.KeptBack != 1 || len(fw.Packages) != 2 {
		t.Fatalf("report: %+v", fw)
	}
	if fw.Packages[0].KeptBack || !fw.Packages[1].KeptBack {
		t.Errorf("kept back on the wrong package: %+v", fw.Packages)
	}
	// Why it is kept back, as a code: the operator switches the branch (ADR-0207).
	if fw.KeptBackWhy != protocol.KeptBackOtherBranch {
		t.Errorf("kept back why %q", fw.KeptBackWhy)
	}
	// Nothing kept back: no reason.
	d.status.Offers = d.status.Offers[:1]
	if fw, _ := reportOf(t, c.Check(context.Background())); fw.KeptBack != 0 || fw.KeptBackWhy != protocol.KeptBackNone {
		t.Errorf("none kept back: %d %q", fw.KeptBack, fw.KeptBackWhy)
	}
}

func TestTargetCheckerWithoutAnyBackup(t *testing.T) {
	d := &stubDriver{check: target.Result{Code: protocol.CodePrecheckRepoUnreachable, Detail: "connection refused"}}
	c := quickChecker(d, target.Store{Dir: t.TempDir(), Keep: 5}, 26*time.Hour, time.Now, nil)
	fw, bk := reportOf(t, c.Check(context.Background()))
	if fw.Code != protocol.CodePrecheckRepoUnreachable || bk.Code != protocol.CodeFailedConfigBackup ||
		bk.Facts["config_backup_at"] != "" || d.exports != 0 {
		t.Fatalf("unreachable, never backed up: %+v %+v", fw, bk)
	}
}

// ADR-0220: a check the device does not answer, or whose login it refuses, is tried again before it is reported - a
// device looks like that for a moment while it or the network between starts. A refused login is tried again once
// only; any other failure is reported at once.
func TestTargetCheckIsRepeatedBeforeItIsReported(t *testing.T) {
	down := target.Result{Code: protocol.CodePrecheckRepoUnreachable, Detail: "connection refused"}
	refused := target.Result{Code: protocol.CodeFailedTargetAuth, Detail: "DSM error 400"}
	broken := target.Result{Code: protocol.CodeFailedPackageManager, Detail: "answer is not DSM JSON"}
	for _, tc := range []struct {
		name       string
		first      []target.Result
		then       target.Result
		wantCode   protocol.Code
		wantDetail string
		wantAsked  int
		wantPauses []time.Duration
	}{
		{name: "answers at the third attempt", first: []target.Result{down, down},
			wantAsked: 3, wantPauses: []time.Duration{30 * time.Second, 90 * time.Second}},
		{name: "login taken at the second attempt", first: []target.Result{refused},
			wantAsked: 2, wantPauses: []time.Duration{30 * time.Second}},
		{name: "never answers", then: down, wantCode: protocol.CodePrecheckRepoUnreachable,
			wantDetail: "connection refused (after 3 attempts)", wantAsked: 3,
			wantPauses: []time.Duration{30 * time.Second, 90 * time.Second}},
		{name: "login refused twice: no third attempt", then: refused, wantCode: protocol.CodeFailedTargetAuth,
			wantDetail: "DSM error 400 (after 2 attempts)", wantAsked: 2, wantPauses: []time.Duration{30 * time.Second}},
		{name: "down, then refused twice", first: []target.Result{down}, then: refused,
			wantCode: protocol.CodeFailedTargetAuth, wantDetail: "DSM error 400 (after 3 attempts)", wantAsked: 3,
			wantPauses: []time.Duration{30 * time.Second, 90 * time.Second}},
		{name: "another failure is not repeated", then: broken, wantCode: protocol.CodeFailedPackageManager,
			wantDetail: "answer is not DSM JSON", wantAsked: 1},
		{name: "an answer is not repeated", wantAsked: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &stubDriver{exportLen: 2048, first: tc.first, check: tc.then,
				status: target.Status{Product: "Synology DSM", Installed: "7.9.9-99999 Update 1"}}
			var pauses []time.Duration
			c := quickChecker(d, target.Store{Dir: t.TempDir(), Keep: 5}, 26*time.Hour, time.Now, &pauses)
			var logged int
			c.logf = func(string, ...any) { logged++ }
			fw, _ := reportOf(t, c.Check(context.Background()))
			if fw.Code != tc.wantCode || fw.Detail != tc.wantDetail || (tc.wantCode == "") != (fw.State == protocol.SourceUpToDate) {
				t.Errorf("report: state %s code %q detail %q", fw.State, fw.Code, fw.Detail)
			}
			wantLogged := len(tc.wantPauses) // each repetition, and at the end the failed check and the backup not taken
			if tc.wantCode != "" {
				wantLogged += 2
			}
			if d.asked != tc.wantAsked || !slices.Equal(pauses, tc.wantPauses) || logged != wantLogged {
				t.Errorf("asked %d times with pauses %v, %d logged; want %d, %v, %d", d.asked, pauses, logged, tc.wantAsked,
					tc.wantPauses, wantLogged)
			}
		})
	}
}

// ADR-0220: the agent stopping ends the wait between two attempts; the check then reports what the device said.
func TestTargetCheckStopsRepeatingWhenTheAgentStops(t *testing.T) {
	d := &stubDriver{check: target.Result{Code: protocol.CodePrecheckRepoUnreachable, Detail: "connection refused"}}
	c := TargetChecker(d, target.Store{Dir: t.TempDir(), Keep: 5}, 26*time.Hour, time.Now, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan wire.Report, 1)
	go func() { done <- c.Check(ctx) }()
	select {
	case rep := <-done:
		if fw, _ := reportOf(t, rep); fw.Code != protocol.CodePrecheckRepoUnreachable || fw.Detail != "connection refused" ||
			d.asked != 1 {
			t.Errorf("report: %+v, asked %d", fw, d.asked)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the check waits out its pauses although the agent stops")
	}
}

func TestTargetFacts(t *testing.T) {
	d := &stubDriver{status: target.Status{Product: "Synology DSM", Model: "DS-TEST", Installed: "7.9.9-99999 Update 1"}}
	if h := TargetFacts(context.Background(), "delta", d); h.OS != "Synology DSM 7.9.9-99999 Update 1" ||
		h.OSID != "synology-dsm" || h.Arch != "DS-TEST" || h.Hostname != "delta" || h.InContainer() {
		t.Fatalf("facts: %+v", h)
	}
	d.check = target.Result{Code: protocol.CodeFailedTargetAuth}
	if h := TargetFacts(context.Background(), "delta", d); h.OS != "synology-dsm" || h.OSVersion != "unknown" {
		t.Fatalf("facts without an answer: %+v", h)
	}
}

// ADR-0210: each check names the system as the device answered, as the hello does, so that a release installed since
// the instance's start reaches the hub; a check the device did not answer names none.
func TestTargetCheckNamesTheSystem(t *testing.T) {
	d := &stubDriver{exportLen: 2048, status: target.Status{Product: "Synology DSM", Installed: "7.9.9-99999 Update 1"}}
	now := time.Unix(1700000000, 0).UTC()
	c := quickChecker(d, target.Store{Dir: filepath.Join(t.TempDir(), "config-backups"), Keep: 5}, 26*time.Hour,
		func() time.Time { return now }, nil)
	fw, _ := reportOf(t, c.Check(context.Background()))
	h := TargetFacts(context.Background(), "delta", d)
	if fw.Facts[source.FactOS] != h.OS || fw.Facts[source.FactOSVersion] != h.OSVersion ||
		h.OSVersion != "7.9.9-99999 Update 1" {
		t.Fatalf("system: %v, hello %+v", fw.Facts, h)
	}
	d.status.Installed = "8.0.0-10000"
	if fw, _ = reportOf(t, c.Check(context.Background())); fw.Facts[source.FactOS] != "Synology DSM 8.0.0-10000" ||
		fw.Facts[source.FactOSVersion] != "8.0.0-10000" {
		t.Fatalf("after a release: %v", fw.Facts)
	}
	d.check = target.Result{Code: protocol.CodeFailedTargetAuth}
	if fw, _ = reportOf(t, c.Check(context.Background())); fw.Facts[source.FactOS] != "" ||
		fw.Facts[source.FactOSVersion] != "" {
		t.Fatalf("a check without an answer names a system: %v", fw.Facts)
	}
}

// A driver that reads the device's own files (ADR-0271) exports no configuration: no backup report, and the state
// of the device itself as a source of its own, a finding as check_failed with its code.
func TestTargetCheckerDeviceHealth(t *testing.T) {
	d := &stubDriver{status: target.Status{Product: "Synology DSM", Installed: "7.9.9-99999",
		Health: &target.Health{Facts: map[string]string{"raid_arrays": "1"}}}}
	clock := func() time.Time { return time.Unix(1700000000, 0).UTC() }
	c := quickChecker(d, target.Store{}, 0, clock, nil)
	r := c.Check(context.Background())
	if len(r.Sources) != 2 || r.Sources[1].Source != source.DeviceHealth || d.exports != 0 {
		t.Fatalf("report: %+v, exports %d", r, d.exports)
	}
	if h := r.Sources[1]; h.State != protocol.SourceUpToDate || h.Code != "" || h.Facts["raid_arrays"] != "1" {
		t.Fatalf("healthy device: %+v", h)
	}
	d.status.Health = &target.Health{Code: protocol.CodeRaidDegraded, Detail: "array md2: 2 of 3 members",
		Facts: map[string]string{}}
	r = c.Check(context.Background())
	if h := r.Sources[1]; h.State != protocol.SourceCheckFailed || h.Code != protocol.CodeRaidDegraded ||
		h.Detail == "" || !h.Code.Problem() {
		t.Fatalf("degraded array: %+v", h)
	}
	if miss := hub.ReportNotTaken(r); miss != nil {
		t.Errorf("the hub does not take %v of %+v", miss, r)
	}
	// A failed check of the updates keeps the health the driver read beside it, and the log names what failed.
	d.check = target.Result{Code: protocol.CodeDeviceFormatUnknown, Detail: "etc.defaults/VERSION: missing"}
	var logged []string
	c.logf = func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	r = c.Check(context.Background())
	if len(r.Sources) != 2 || r.Sources[0].Code != protocol.CodeDeviceFormatUnknown ||
		r.Sources[1].Code != protocol.CodeRaidDegraded {
		t.Fatalf("failed check: %+v", r)
	}
	if l := strings.Join(logged, "\n"); !strings.Contains(l, "etc.defaults/VERSION") || !strings.Contains(l, "array md2") {
		t.Errorf("log: %q", l)
	}
	d.status.Health = nil // a driver that reads none
	if r = c.Check(context.Background()); len(r.Sources) != 1 {
		t.Fatalf("no health read: %+v", r)
	}
}

// The firmware's version stands in for an offer's own only where the offer is the firmware's.
func TestTargetCheckerUnknownInstalledVersion(t *testing.T) {
	d := &stubDriver{status: target.Status{Product: "Synology DSM", Installed: "7.9.9-99999", Offers: []target.Offer{
		{Name: "DSM", Version: "8.0.0-10000"}, {Name: "package ExampleSync", Version: "4.0.3-0051", FromUnknown: true}}}}
	r := quickChecker(d, target.Store{}, 0, time.Now, nil).Check(context.Background())
	p := r.Sources[0].Packages
	if len(p) != 2 || p[0].From != "7.9.9-99999" || p[1].From != "" {
		t.Fatalf("%+v", p)
	}
	if miss := hub.ReportNotTaken(r); miss != nil {
		t.Errorf("the hub does not take %v of %+v", miss, r)
	}
}
