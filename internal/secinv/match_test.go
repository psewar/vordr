package secinv

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// findingsServer is the test server with a browser, a tool that brings its own OpenSSL, a program without a package
// source, a portable program and winget's answer.
func findingsServer() *fakeSys {
	f := server()
	f.notFixed = []string{"E:"} // a removable disk
	f.file(`C:\Program Files\Google\Chrome\Application\chrome.exe`, "MZ chrome").version = VersionInfo{
		FileVersion: "158.0.8127.37"}
	f.products = append(f.products, InstalledProduct{Name: "Google Chrome", Version: "158.0.8127.37",
		Publisher: "Google LLC", Location: `C:\Program Files\Google\Chrome\Application`,
		Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome`})
	f.file(`C:\Program Files\Microsoft SDKs\Azure\CLI2\DLLs\libcrypto-3.dll`, "MZ cli").version = VersionInfo{
		FileVersion: "3.0.13.0"}
	f.product("Microsoft Azure CLI (64-bit)", "2.60.0", `C:\Program Files\Microsoft SDKs\Azure\CLI2`)
	f.file(`C:\Program Files\7-Zip\7z.exe`, "MZ 7z").version = VersionInfo{FileVersion: "23.1.0.0"}
	f.products = append(f.products, InstalledProduct{Name: "7-Zip 23.01 (x64)", Version: "23.01",
		Publisher: "Igor Pavlov", Location: `C:\Program Files\7-Zip\`})
	f.file(`C:\Tools\proxy\proxy.exe`, "MZ proxy").version = VersionInfo{FileVersion: "1.24.0.0", ProductName: "proxy"}
	f.file(`C:\Windows\System32\kernelbase.dll`, "MZ windows").version = VersionInfo{FileVersion: "10.0.20348.1"}
	lib := VersionInfo{FileVersion: "3.0.13.0"}
	f.file(`D:\Orphan\tool\libcrypto-3-x64.dll`, "MZ tool").version = lib
	f.file(`D:\Orphan\tool\tool.exe`, "MZ")
	f.file(`D:\Orphan\agent\externals\libcrypto-3-x64.dll`, "MZ agent").version = lib
	f.services = append(f.services, Service{Name: "agent", ImagePath: `"D:\Orphan\agent\bin\agent.exe"`})
	f.winget = WingetList{State: WingetOK, Packages: []WingetPackage{
		{ID: "Google.Chrome", Name: "Google Chrome", Installed: "158.0.8127.37", Available: "159.0.1.2", Source: "winget"},
		{ID: "Microsoft.DotNet.Runtime.10", Name: "Microsoft .NET Runtime - 10.0.2 (x64)", Installed: "10.0.2",
			Available: "10.0.3", Source: "winget"},
	}}
	return f
}

func check(t *testing.T, f *fakeSys, scopes Scopes, fd Finding) FindingCheck {
	t.Helper()
	r := Run(context.Background(), f, Options{Roots: []string{`D:\Apps`, `D:\Orphan`}, Findings: []Finding{fd},
		Scopes: scopes, Now: func() time.Time { return now }})
	if len(r.Findings) != 1 {
		t.Fatalf("findings %+v", r.Findings)
	}
	return r.Findings[0]
}

func kind(c FindingCheck) string {
	if c.Remedy == nil {
		return "<none>"
	}
	return c.Remedy.Kind
}

func TestFindingStatus(t *testing.T) {
	chrome := `c:\program files\google\chrome\application\chrome.exe`
	cases := []struct {
		name   string
		fd     Finding
		status string
	}{
		{"the reported version is still there", Finding{Software: "chrome", Vendor: "google", Version: "158.0.8127.37",
			Paths: []string{chrome}}, StatusPresent},
		{"an older version is reported: newer now", Finding{Software: "chrome", Vendor: "google", Version: "157.0.1.1",
			Paths: []string{chrome}}, StatusFixed},
		{"neither the path nor the product", Finding{Software: "firefox", Vendor: "mozilla", Version: "140.0",
			Paths: []string{`c:\program files\mozilla firefox\firefox.exe`}}, StatusNotFound},
		{"no path, the product by name", Finding{Software: "chrome", Vendor: "google", Version: "158.0.8127.37"},
			StatusPresent},
		{"no path and no product: nothing tells", Finding{Software: "firefox", Vendor: "mozilla", Version: "140.0"},
			StatusUnknown},
		{"a drive that is not a fixed disk", Finding{Software: "tool", Version: "1.0", Paths: []string{`e:\tool\t.exe`}},
			StatusUnknown},
		{"a registry path outside the uninstall list", Finding{Software: "tool", Version: "1.0",
			Paths: []string{`HKEY_LOCAL_MACHINE\SOFTWARE\Tool`}}, StatusUnknown},
		{"the uninstall entry of the product", Finding{Software: "chrome", Vendor: "google", Version: "158.0.8127.37",
			Paths: []string{`hkey_local_machine\software\microsoft\windows\currentversion\uninstall\google chrome`}},
			StatusPresent},
		{"an uninstall entry that is gone", Finding{Software: "viewer", Version: "2.0",
			Paths: []string{`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{0000-viewer}`}}, StatusNotFound},
		{"a runtime release that is gone, a newer one of the same major there", Finding{Software: ".net",
			Vendor: "microsoft", Version: "10.0.0",
			Paths: []string{`c:\program files\dotnet\shared\microsoft.netcore.app\10.0.0\.version`}}, StatusFixed},
		{"a runtime release that is there", Finding{Software: ".net", Vendor: "microsoft", Version: "9.0.5.0",
			Paths: []string{`c:\program files\dotnet\shared\microsoft.netcore.app\9.0.5\.version`}}, StatusPresent},
		{"a library without a resource, by its embedded version", Finding{Software: "openssl", Vendor: "openssl",
			Version: "1.1.1w", Paths: []string{`d:\finding\libcrypto-1_1-x64.dll`}}, StatusPresent},
		{"a file without a version", Finding{Software: "orphan", Version: "3.0",
			Paths: []string{`d:\orphan\openssl\libssl-3-x64.dll`}}, StatusUnknown},
	}
	for _, c := range cases {
		got := check(t, findingsServer(), Scopes{}, c.fd)
		if got.Status != c.status {
			t.Errorf("%s: status %s, want %s (%+v)", c.name, got.Status, c.status, got)
		}
		if (got.Status == StatusFixed || got.Status == StatusNotFound) != (got.Remedy == nil) {
			t.Errorf("%s: remedy %+v with status %s", c.name, got.Remedy, got.Status)
		}
	}
}

func TestWingetUpgradeFollowsThePolicy(t *testing.T) {
	fd := Finding{Software: "chrome", Vendor: "google", Version: "158.0.8127.37", CVECount: 6, TaskIDs: []string{"t1"},
		Paths: []string{`c:\program files\google\chrome\application\chrome.exe`}}
	cases := []struct {
		name        string
		scopes      Scopes
		automatable bool
		scope       string
		reason      string
	}{
		{"the app that names the package", Scopes{Allowed: []string{"all", "app:chrome"},
			Apps: map[string]string{"google.chrome": "chrome"}}, true, "app:chrome", ""},
		{"everything", Scopes{Allowed: []string{"security", "all"}}, true, "all", ""},
		{"everything winget updates", Scopes{Allowed: []string{"programs"}}, true, "programs", ""},
		{"the narrower of two", Scopes{Allowed: []string{"all", "programs"}}, true, "programs", ""},
		{"the app is listed but not allowed", Scopes{Allowed: []string{"security"},
			Apps: map[string]string{"google.chrome": "chrome"}}, false, "", ReasonScopeNotAllowed},
		{"nothing allowed", Scopes{}, false, "", ReasonScopeNotAllowed},
		{"the policy holds the package", Scopes{Allowed: []string{"all", "app:chrome"}, Held: []string{"google.chrome"},
			Apps: map[string]string{"google.chrome": "chrome"}}, false, "", ReasonHeld},
		{"the policy holds the package, programs allowed", Scopes{Allowed: []string{"programs"}, Held: []string{"google.chrome"}},
			false, "", ReasonHeld},
		{"the policy holds another package", Scopes{Allowed: []string{"all"}, Held: []string{"example.app"}}, true, "all", ""},
	}
	for _, c := range cases {
		got := check(t, findingsServer(), c.scopes, fd)
		r := got.Remedy
		if r == nil || r.Kind != KindWingetUpgrade || r.WingetID != "Google.Chrome" || r.AvailableVersion != "159.0.1.2" ||
			r.Automatable != c.automatable || r.Scope != c.scope || r.Reason != c.reason {
			t.Errorf("%s: %+v", c.name, r)
		}
		if got.Product == nil || got.Product.Name != "Google Chrome" || got.Product.Source != SourceUninstall {
			t.Errorf("%s: product %+v", c.name, got.Product)
		}
		if got.CVECount != 6 || !slices.Equal(got.TaskIDs, []string{"t1"}) {
			t.Errorf("%s: the list's values pass through: %+v", c.name, got)
		}
		if ev := got.Evidence; len(ev) != 1 || ev[0].Exists == nil || !*ev[0].Exists || val(ev[0].FileVersion) !=
			"158.0.8127.37" || val(ev[0].Owner) != "Google Chrome 158.0.8127.37" {
			t.Errorf("%s: evidence %+v", c.name, got.Evidence)
		}
	}
}

func TestRemedyKinds(t *testing.T) {
	dotnet := func(fx, version string) Finding {
		return Finding{Software: ".net", Vendor: "microsoft", Version: version + ".0",
			Paths: []string{`c:\program files\dotnet\shared\` + strings.ToLower(fx) + `\` + version + `\.version`}}
	}
	cases := []struct {
		name   string
		fd     Finding
		kind   string
		reason string
		detail string
	}{
		{"a runtime winget patches", dotnet("Microsoft.NETCore.App", "10.0.2"), KindWingetUpgrade, ReasonScopeNotAllowed,
			"Microsoft.DotNet.Runtime.10"},
		{"a runtime nothing uses", dotnet("Microsoft.AspNetCore.App", "8.0.11"), KindDotnetRemove, ReasonNoPackage,
			"installed by Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)"},
		{"a runtime in use without support", dotnet("Microsoft.NETCore.App", "9.0.5"), KindDotnetMigrate,
			ReasonSupportEnded, "svc9"},
		{"a runtime without support only old deployments ask for", dotnet("Microsoft.NETCore.App", "8.0.11"),
			KindDotnetMigrate, ReasonOnlyUnhosted, "old8.runtimeconfig.json"},
		{"a supported runtime in use", dotnet("Microsoft.NETCore.App", "10.0.1"), KindDotnetUpdate,
			ReasonNeedsMicrosoftUpd, "Microsoft Update"},
		{"a component of a tool", Finding{Software: "openssl", Vendor: "openssl", Version: "3.0.13",
			Paths: []string{`c:\program files\microsoft sdks\azure\cli2\dlls\libcrypto-3.dll`}}, KindApplicationUpdate,
			ReasonOwnerUpdates, "Microsoft Azure CLI (64-bit) 2.60.0"},
		{"a library in an application folder", Finding{Software: "openssl", Vendor: "openssl", Version: "3.0.13",
			Paths: []string{`d:\apps\web10\libcrypto-3-x64.dll`}}, KindApplicationUpdate, ReasonOwnerUpdates,
			"application web10"},
		{"a copy without owner and user", Finding{Software: "openssl", Vendor: "openssl", Version: "3.0.13",
			Paths: []string{`c:\windows\system32\libcrypto-3-x64.dll`}}, KindRemoveCandidate, ReasonNoRemoveVerb,
			`D:\Apps\web10\libcrypto-3-x64.dll`},
		{"a library beside a portable program", Finding{Software: "openssl", Vendor: "openssl", Version: "3.0.13",
			Paths: []string{`d:\orphan\tool\libcrypto-3-x64.dll`}}, KindApplicationUpdate, ReasonOwnerUpdates,
			"in the folder of program tool.exe"},
		{"a library beside the folder bin of a service", Finding{Software: "openssl", Vendor: "openssl", Version: "3.0.13",
			Paths: []string{`d:\orphan\agent\externals\libcrypto-3-x64.dll`}}, KindApplicationUpdate, ReasonOwnerUpdates,
			"in the folder of service agent"},
		{"a portable program", Finding{Software: "proxy", Version: "1.24.0",
			Paths: []string{`c:\tools\proxy\proxy.exe`}}, KindRemoveCandidate, ReasonNoRemoveVerb, "no owner"},
		{"a file of Windows", Finding{Software: "windows", Vendor: "microsoft", Version: "10.0.20348.1",
			Paths: []string{`c:\windows\system32\kernelbase.dll`}}, KindMicrosoftUpdate, ReasonNoUpdateMapping,
			"Windows Update"},
		{"a product without a package source", Finding{Software: "7-zip", Vendor: "igor pavlov", Version: "23.01",
			Paths: []string{`c:\program files\7-zip\7z.exe`}}, KindManual, ReasonNoPackageSource, "7-Zip 23.01 (x64)"},
		{"undecided", Finding{Software: "tool", Version: "1.0", Paths: []string{`e:\tool\t.exe`}}, KindManual,
			ReasonUndecided, "could not tell"},
	}
	for _, c := range cases {
		got := check(t, findingsServer(), Scopes{}, c.fd)
		r := got.Remedy
		if r == nil || r.Kind != c.kind || r.Reason != c.reason || !strings.Contains(r.Detail, c.detail) {
			t.Errorf("%s: %s %+v", c.name, got.Status, r)
		}
		if r != nil && r.Automatable {
			t.Errorf("%s: automatable without an allowed scope", c.name)
		}
	}
}

func TestVendorUpdateMissingAndOwnerUpgrade(t *testing.T) {
	f := findingsServer()
	f.winget.Packages = append(f.winget.Packages,
		WingetPackage{ID: "7zip.7zip", Name: "7-Zip 23.01 (x64)", Installed: "23.01", Source: "winget"},
		WingetPackage{ID: "Microsoft.AzureCLI", Name: "Microsoft Azure CLI (64-bit)", Installed: "2.60.0",
			Available: "2.61.0", Source: "winget"})
	seven := check(t, f, Scopes{Allowed: []string{"all"}}, Finding{Software: "7-zip", Vendor: "igor pavlov",
		Version: "23.01", Paths: []string{`c:\program files\7-zip\7z.exe`}})
	if r := seven.Remedy; r == nil || r.Kind != KindVendorUpdateMissing || r.WingetID != "7zip.7zip" ||
		r.Reason != ReasonNoNewerPackage || r.Automatable {
		t.Errorf("winget knows it, nothing newer: %+v", r)
	}
	cli := check(t, f, Scopes{Allowed: []string{"all"}}, Finding{Software: "openssl", Vendor: "openssl",
		Version: "3.0.13", Paths: []string{`c:\program files\microsoft sdks\azure\cli2\dlls\libcrypto-3.dll`}})
	if r := cli.Remedy; r == nil || r.Kind != KindWingetUpgrade || r.WingetID != "Microsoft.AzureCLI" ||
		!r.Automatable || r.Scope != "all" || !strings.Contains(r.Detail, "which brings it") {
		t.Errorf("the tool that brings it has an update: %+v", r)
	}
	if cli.Product == nil || cli.Product.Name != "Microsoft Azure CLI (64-bit)" {
		t.Errorf("the owner stands as product: %+v", cli.Product)
	}
}

// An older copy with the newest version beside it: no update helps, only its own uninstall does (ADR-0235).
func TestTheNewestVersionBesideIsNoUpdate(t *testing.T) {
	f := findingsServer()
	f.winget.Packages = append(f.winget.Packages,
		WingetPackage{ID: "7zip.7zip", Name: "7-Zip 23.01 (x64)", Installed: "23.01", Source: "winget", Beside: "24.09"})
	got := check(t, f, Scopes{Allowed: []string{"all"}}, Finding{Software: "7-zip", Vendor: "igor pavlov",
		Version: "23.01", Paths: []string{`c:\program files\7-zip\7z.exe`}})
	if r := got.Remedy; r == nil || r.Kind != KindManual || r.Reason != ReasonNewestBeside || r.WingetID != "7zip.7zip" ||
		r.Automatable || !strings.Contains(r.Detail, "24.09 is installed beside 23.01") {
		t.Errorf("remedy: %+v", r)
	}
}

// An update that comes as an MSIX package is none the service can install: a person does it, and no button offers it
// (ADR-0275).
func TestAnMSIXUpdateIsLeftToTheUser(t *testing.T) {
	f := findingsServer()
	f.winget.Packages = append(f.winget.Packages,
		WingetPackage{ID: "7zip.7zip", Name: "7-Zip 23.01 (x64)", Installed: "23.01", Source: "winget", UserOnly: "24.09"})
	got := check(t, f, Scopes{Allowed: []string{"all"}}, Finding{Software: "7-zip", Vendor: "igor pavlov",
		Version: "23.01", Paths: []string{`c:\program files\7-zip\7z.exe`}})
	if r := got.Remedy; r == nil || r.Kind != KindManual || r.Reason != ReasonMSIXUserOnly || r.WingetID != "7zip.7zip" ||
		r.AvailableVersion != "24.09" || r.Automatable {
		t.Errorf("remedy: %+v", r)
	}
}

// Two copies of one name: the version says which of them a finding is about. The newest one has no update either, but it
// is not the copy to uninstall.
func TestCopiesOfOneNameAreToldApartByVersion(t *testing.T) {
	f := findingsServer()
	f.winget.Packages = append(f.winget.Packages,
		WingetPackage{ID: "7zip.7zip", Name: "7-Zip 23.01 (x64)", Installed: "22.00", Source: "winget", Beside: "23.01"},
		WingetPackage{ID: "7zip.7zip", Name: "7-Zip 23.01 (x64)", Installed: "23.01", Source: "winget"})
	got := check(t, f, Scopes{Allowed: []string{"all"}}, Finding{Software: "7-zip", Vendor: "igor pavlov",
		Version: "23.01", Paths: []string{`c:\program files\7-zip\7z.exe`}})
	if r := got.Remedy; r == nil || r.Kind != KindVendorUpdateMissing || r.Reason != ReasonNoNewerPackage {
		t.Errorf("the newest copy: %+v", r)
	}
}

func TestWingetThatDoesNotAnswer(t *testing.T) {
	f := findingsServer()
	f.winget = WingetList{State: WingetNeedsPowerShell7}
	got := check(t, f, Scopes{Allowed: []string{"all"}}, Finding{Software: "chrome", Vendor: "google",
		Version: "158.0.8127.37", Paths: []string{`c:\program files\google\chrome\application\chrome.exe`}})
	if r := got.Remedy; r == nil || r.Kind != KindManual || r.Reason != ReasonNoPackageSource ||
		!strings.Contains(r.Detail, WingetNeedsPowerShell7) {
		t.Errorf("without winget the upgrade cannot be named: %+v", r)
	}
}

// A path from a list is only ever opened, listed or asked about when it is an absolute path on a local fixed disk
// (ADR-0216): never a share, a device, a stream or a path with "..".
func TestListPathsAreNeverTouchedUnlessLocal(t *testing.T) {
	bad := []string{`\\files.invalid\share\libcrypto-3-x64.dll`, `\\?\C:\Windows\libcrypto.dll`,
		`\\.\pipe\vordr`, `c:\program files\x\libssl.dll:hidden`, `c:\program files\..\windows\libssl.dll`,
		`relative\libssl.dll`, `c:\program files\x\*.dll`, `CON`, `c:\tools\com1\libssl.dll`, `c:\tools\nul.dll`}
	f := findingsServer()
	f.notFixed = []string{"E:"}
	got := check(t, f, Scopes{}, Finding{Software: "openssl", Version: "3.0", Paths: append(bad, `e:\x\libssl.dll`)})
	for _, p := range f.touched {
		for _, b := range bad {
			if strings.EqualFold(p, b) || strings.EqualFold(cleanPath(p), cleanPath(b)) ||
				strings.EqualFold(p, dirOf(b)) && dirOf(b) != "" {
				t.Errorf("%q was touched (%q)", b, p)
			}
		}
		if strings.HasPrefix(strings.ToLower(p), `e:\x`) && p != `e:\x\libssl.dll` {
			t.Errorf("a removable drive was read: %q", p)
		}
	}
	for _, ev := range got.Evidence[:len(bad)] {
		if ev.Code != EvidenceNotChecked || ev.Exists != nil {
			t.Errorf("%q: %+v", ev.Path, ev)
		}
	}
	if ev := got.Evidence[len(bad)]; ev.Code != EvidenceNotLocal || ev.Exists != nil {
		t.Errorf("a drive that is not fixed: %+v", ev)
	}
	if got.Status != StatusUnknown {
		t.Errorf("status %s", got.Status)
	}
}

func TestSupportTable(t *testing.T) {
	cases := []struct {
		major int
		at    string
		want  string
	}{
		{3, "2026-12-01", SupportEnded},
		{8, "2026-11-09", SupportSupported},
		{8, "2026-11-10", SupportEnded},
		{10, "2026-12-01", SupportSupported},
		{12, "2026-12-01", SupportUnknown},
	}
	for _, c := range cases {
		at, _ := time.Parse(time.DateOnly, c.at)
		if got, _ := support(c.major, at); got != c.want {
			t.Errorf(".NET %d at %s: %s, want %s", c.major, c.at, got, c.want)
		}
	}
}
