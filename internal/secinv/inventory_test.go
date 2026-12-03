package secinv

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// A made-up server, the same as the one the operator's inventory script is tested with: .NET 8, 9, 10 and a preview,
// ASP.NET Core 8 and 10 with their own runtimeconfig, applications for every roll-forward rule, two IIS applications,
// and OpenSSL in an application folder, as a copy in System32, without a version resource, from a product, loaded
// by a process, and one only a finding names.

const dotnetShared = `C:\Program Files\dotnet\shared\`

var now = time.Date(2026, 12, 2, 7, 30, 0, 0, time.UTC)

func configFor(framework, version, extra string) string {
	return `{"runtimeOptions": {` + extra + `"framework": {"name": "` + framework + `", "version": "` + version + `"}}}`
}

func server() *fakeSys {
	f := newFake()
	f.env["appsroot"] = `D:\Apps` // the IIS configuration names it as %AppsRoot%
	for _, rel := range []string{"8.0.11", "9.0.5", "10.0.1", "10.0.2", "11.0.0-preview.1.25120.3"} {
		f.file(dotnetShared+`Microsoft.NETCore.App\`+rel+`\.version`, rel)
	}
	for _, rel := range []string{"8.0.11", "10.0.2"} {
		f.file(dotnetShared+`Microsoft.AspNetCore.App\`+rel+`\Microsoft.AspNetCore.App.runtimeconfig.json`,
			configFor("Microsoft.NETCore.App", rel, `"rollForward": "LatestPatch", `))
	}
	f.file(`C:\Program Files\dotnet\sdk\10.0.100\dotnet.runtimeconfig.json`, configFor("Microsoft.NETCore.App", "10.0.0", ""))
	app := func(name, cfg string) { f.file(`D:\Apps\`+name+`\`+name+`.runtimeconfig.json`, cfg) }
	app("web10", configFor("Microsoft.AspNetCore.App", "10.0.0", ""))
	app("svc9", configFor("Microsoft.NETCore.App", "9.0.0", `"rollForward": "Major", `))
	app("old8", configFor("Microsoft.NETCore.App", "8.0.0", ""))
	app("needs7", configFor("Microsoft.NETCore.App", "7.0.0", ""))
	app("roll7", configFor("Microsoft.NETCore.App", "7.0.0", `"rollForward": "LatestMajor", `))
	app("patch10", configFor("Microsoft.NETCore.App", "10.0.0", `"rollForward": "LatestPatch", `))
	app("exact10", configFor("Microsoft.NETCore.App", "10.0.1", `"rollForward": "Disable", `))
	app("legacy7", configFor("Microsoft.NETCore.App", "7.0.0", `"rollForwardOnNoCandidateFx": 2, `))
	app("alone", `{"runtimeOptions": {"includedFrameworks": [{"name": "Microsoft.NETCore.App", "version": "10.0.2"}]}}`)
	f.file(`C:\Windows\System32\inetsrv\config\applicationHost.config`, `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/" applicationPool="web10">
          <virtualDirectory path="/" physicalPath="%AppsRoot%\web10" />
        </application>
        <application path="/svc">
          <virtualDirectory path="/" physicalPath="D:\Apps\svc9" />
        </application>
      </site>
      <applicationDefaults applicationPool="DefaultAppPool" />
    </sites>
  </system.applicationHost>
</configuration>`)

	lib := VersionInfo{FileVersion: "3.0.13.0", ProductVersion: "3.0.13", ProductName: "The OpenSSL Toolkit",
		Company: "The OpenSSL Project"}
	f.file(`D:\Apps\web10\libcrypto-3-x64.dll`, "MZ same bytes").version = lib
	f.file(`C:\Windows\System32\libcrypto-3-x64.dll`, "MZ same bytes").version = lib
	f.file(`D:\Orphan\OpenSSL\libssl-3-x64.dll`, "no version resource")
	f.file(`D:\Finding\libcrypto-1_1-x64.dll`, "MZ padding OpenSSL 1.1.1w  11 Sep 2023 more")
	f.file(`C:\Program Files\OpenSSL-Win64\bin\libssl-3-x64.dll`, "MZ product").version = lib
	f.product("OpenSSL 3.2.1 (64-bit)", "3.2.1", `C:\Program Files\OpenSSL-Win64\`)
	f.file(`C:\Program Files\Tool\libssl-3-x64.dll`, "MZ tool").version = lib
	f.modules = []Module{{Path: `c:\program files\tool\libssl-3-x64.dll`, Label: "tool.exe (PID 42)"}}
	f.product("Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)", "8.0.11.24521", "")
	return f
}

func inventoryOf(t *testing.T, f *fakeSys, findings ...Finding) Report {
	t.Helper()
	return Run(context.Background(), f, Options{Node: "host-a", Roots: []string{`D:\Apps`, `D:\Orphan`},
		Findings: findings, Now: func() time.Time { return now }})
}

func runtimeOf(t *testing.T, r Report, name, version string) Runtime {
	t.Helper()
	for _, rt := range r.Dotnet.Runtimes {
		if rt.Name == name && rt.Version == version {
			return rt
		}
	}
	t.Fatalf("no runtime %s %s in %+v", name, version, r.Dotnet.Runtimes)
	return Runtime{}
}

func appOf(r Report, name string) *Application {
	for i, a := range r.Dotnet.Applications {
		if a.Name == name {
			return &r.Dotnet.Applications[i]
		}
	}
	return nil
}

func libraryOf(t *testing.T, r Report, path string) Library {
	t.Helper()
	for _, l := range r.OpenSSL {
		if samePath(l.Path, path) {
			return l
		}
	}
	t.Fatalf("no library %s", path)
	return Library{}
}

func val(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func TestRuntimesAndTheirUse(t *testing.T) {
	f := server()
	f.file(`C:\Program Files (x86)\dotnet\shared\Microsoft.AspNetCore.App\8.0.11\Microsoft.AspNetCore.dll`, "MZ")
	r := inventoryOf(t, f)
	for _, rt := range r.Dotnet.Runtimes {
		if rt.Architecture == "x86" && (rt.Name != "Microsoft.AspNetCore.App" || len(rt.InstalledBy) != 0) {
			t.Errorf("the 32-bit runtime: %+v (the product names x64)", rt)
		}
	}
	cases := []struct{ name, version, want string }{
		{"Microsoft.NETCore.App", "10.0.2", AssessInUse},        // ASP.NET Core 10 brings it through its runtimeconfig
		{"Microsoft.AspNetCore.App", "10.0.2", AssessInUse},     // web10 is an IIS site
		{"Microsoft.NETCore.App", "9.0.5", AssessInUse},         // svc9: an IIS application with the default pool
		{"Microsoft.NETCore.App", "8.0.11", AssessOnlyUnhosted}, // only applications nothing starts
		{"Microsoft.AspNetCore.App", "8.0.11", AssessNoUse},
		{"Microsoft.NETCore.App", "11.0.0-preview.1.25120.3", AssessNoUse}, // a preview only for who asks for one
	}
	for _, c := range cases {
		if got := runtimeOf(t, r, c.name, c.version).Assessment; got != c.want {
			t.Errorf("%s %s: %s, want %s", c.name, c.version, got, c.want)
		}
	}
	if got := runtimeOf(t, r, "Microsoft.AspNetCore.App", "10.0.2").UsedBy; len(got) != 1 ||
		got[0] != "web10 (iis Default Web Site/ (pool web10))" {
		t.Errorf("usedBy %q", got)
	}
	if got := runtimeOf(t, r, "Microsoft.NETCore.App", "9.0.5").UsedBy; len(got) != 1 ||
		got[0] != "svc9 (iis Default Web Site/svc (pool DefaultAppPool))" {
		t.Errorf("the pool from applicationDefaults: %q", got)
	}
	asp8 := runtimeOf(t, r, "Microsoft.AspNetCore.App", "8.0.11")
	if !slices.Equal(asp8.InstalledBy, []string{"Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)"}) {
		t.Errorf("installedBy %q", asp8.InstalledBy)
	}
	if rt := runtimeOf(t, r, "Microsoft.NETCore.App", "8.0.11"); rt.Support != SupportEnded || rt.SupportEnds != "2026-11-10" {
		t.Errorf(".NET 8 support %s %s", rt.Support, rt.SupportEnds)
	}
	if rt := runtimeOf(t, r, "Microsoft.NETCore.App", "10.0.2"); rt.Support != SupportSupported {
		t.Errorf(".NET 10 support %s", rt.Support)
	}
	if rt := runtimeOf(t, r, "Microsoft.NETCore.App", "10.0.2"); rt.Architecture != "x64" {
		t.Errorf("architecture %s", rt.Architecture)
	}
}

func TestRollForward(t *testing.T) {
	r := inventoryOf(t, server())
	resolves := map[string]string{
		"svc9":    "9.0.5",  // Major stays in the major version when it is there
		"needs7":  "<nil>",  // Minor does not cross the major version: 7 is missing
		"roll7":   "10.0.2", // LatestMajor takes the newest release, no preview
		"patch10": "10.0.2", // LatestPatch takes the newest patch
		"exact10": "10.0.1", // Disable takes exactly the one asked for
		"legacy7": "8.0.11", // rollForwardOnNoCandidateFx 2 means Major
		"old8":    "8.0.11",
		"web10":   "10.0.2",
	}
	for name, want := range resolves {
		a := appOf(r, name)
		if a == nil || len(a.Frameworks) != 1 || val(a.Frameworks[0].ResolvesTo) != want {
			t.Errorf("%s resolves to %+v, want %s", name, a, want)
		}
	}
	if a := appOf(r, "alone"); a == nil || !a.SelfContained || len(a.Frameworks) != 0 {
		t.Errorf("self-contained: %+v", a)
	}
	if appOf(r, "dotnet") != nil {
		t.Error("the SDK is no application of the host")
	}
	if a := appOf(r, "legacy7"); a == nil || val(a.RollForward) != "Major" {
		t.Errorf("legacy roll forward: %+v", a)
	}
}

// A runtimeconfig does not say 32 or 64 bit: each architecture resolves on its own, and the application counts for the
// release it would take in either - not only for the newest patch of both together.
func TestEachArchitectureResolvesOnItsOwn(t *testing.T) {
	f := newFake()
	f.file(`C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.10\.version`, "8.0.10")
	f.file(`C:\Program Files (x86)\dotnet\shared\Microsoft.NETCore.App\8.0.12\.version`, "8.0.12")
	f.file(`C:\Program Files (x86)\dotnet\shared\Microsoft.NETCore.App\8.0.10\.version`, "8.0.10")
	f.file(`D:\Apps\svc\svc.runtimeconfig.json`, configFor("Microsoft.NETCore.App", "8.0.0", ""))
	f.services = []Service{{Name: "svc", ImagePath: `"D:\Apps\svc\svc.exe"`}}
	r := Run(context.Background(), f, Options{Roots: []string{`D:\Apps`}, Now: func() time.Time { return now }})
	want := map[string]string{"x64 8.0.10": AssessInUse, "x86 8.0.12": AssessInUse, "x86 8.0.10": AssessNoUse}
	for _, rt := range r.Dotnet.Runtimes {
		if got := rt.Assessment; got != want[rt.Architecture+" "+rt.Version] {
			t.Errorf("%s %s: %s, want %s", rt.Architecture, rt.Version, got, want[rt.Architecture+" "+rt.Version])
		}
	}
	if a := appOf(r, "svc"); a == nil || len(a.Frameworks) != 1 || val(a.Frameworks[0].ResolvesTo) != "8.0.10" {
		t.Errorf("resolves to %+v, want the 64-bit release", a)
	}
}

// A request for a preview takes that preview or a later one, never an earlier one.
func TestPreviewRequests(t *testing.T) {
	var installed []framework
	for _, v := range []string{"11.0.0-preview.1.25120.3", "11.0.0-preview.3.25201.1", "10.0.2"} {
		fv, _ := parseFx(v)
		installed = append(installed, framework{Name: BaseFramework, Version: fv, Arch: "x64"})
	}
	cases := []struct{ requested, rollForward, want string }{
		{"11.0.0-preview.2.25150.1", "", "11.0.0-preview.3.25201.1"},
		{"11.0.0-preview.4.25250.1", "", ""},
		{"11.0.0-preview.1.25120.3", "Disable", "11.0.0-preview.1.25120.3"},
		{"10.0.0", "LatestMajor", "10.0.2"},
	}
	for _, c := range cases {
		got := ""
		if f := resolve(installed, BaseFramework, c.requested, c.rollForward); f != nil {
			got = f.Version.Text
		}
		if got != c.want {
			t.Errorf("%s %s: %q, want %q", c.requested, c.rollForward, got, c.want)
		}
	}
}

// A search that runs out of time says so instead of reporting what it did not reach as missing.
func TestScanCutOffSaysSo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := Run(ctx, server(), Options{Roots: []string{`D:\Apps`}, Now: func() time.Time { return now }})
	if !slices.Contains(r.Warnings, WarnScanIncomplete) {
		t.Errorf("warnings %q", r.Warnings)
	}
	if r := inventoryOf(t, server()); slices.Contains(r.Warnings, WarnScanIncomplete) {
		t.Errorf("a complete search: %q", r.Warnings)
	}
}

// Only folders on local fixed disks are searched, whoever names them: a root, a service, a site.
func TestOnlyFixedDisksAreSearched(t *testing.T) {
	f := server()
	f.notFixed = []string{"Z:"}
	f.file(`Z:\Apps\net\net.runtimeconfig.json`, configFor("Microsoft.NETCore.App", "8.0.0", ""))
	f.file(`Z:\Svc\s.runtimeconfig.json`, configFor("Microsoft.NETCore.App", "8.0.0", ""))
	f.services = []Service{{Name: "s", ImagePath: `"Z:\Svc\s.exe"`}}
	r := Run(context.Background(), f, Options{Roots: []string{`Z:\Apps`}, Now: func() time.Time { return now }})
	if appOf(r, "net") != nil || appOf(r, "s") != nil {
		t.Errorf("a drive that is not a fixed disk was searched: %+v", r.Dotnet.Applications)
	}
}

func TestOpenSSLLibraries(t *testing.T) {
	r := inventoryOf(t, server(), Finding{Software: "openssl", Version: "1.1.1w",
		Paths: []string{`d:\finding\libcrypto-1_1-x64.dll`}})
	shipped := libraryOf(t, r, `D:\Apps\web10\libcrypto-3-x64.dll`)
	if shipped.Assessment != AssessInAppFolder || !slices.Contains(shipped.BelongsTo, "application web10") {
		t.Errorf("in the application folder: %+v", shipped)
	}
	if val(shipped.FileVersion) != "3.0.13.0" || val(shipped.Company) != "The OpenSSL Project" {
		t.Errorf("version resource: %s %s", val(shipped.FileVersion), val(shipped.Company))
	}
	copied := libraryOf(t, r, `C:\Windows\System32\libcrypto-3-x64.dll`)
	if copied.Assessment != AssessNoOwner || !slices.Contains(copied.IdenticalTo, `D:\Apps\web10\libcrypto-3-x64.dll`) ||
		!slices.Contains(shipped.IdenticalTo, `C:\Windows\System32\libcrypto-3-x64.dll`) {
		t.Errorf("the copy in System32: %+v", copied)
	}
	if found := libraryOf(t, r, `D:\Finding\libcrypto-1_1-x64.dll`); val(found.EmbeddedVersion) != "1.1.1w" || !found.FindingPath {
		t.Errorf("the library only a finding names: %+v", found)
	}
	if p := libraryOf(t, r, `C:\Program Files\OpenSSL-Win64\bin\libssl-3-x64.dll`); p.Assessment != AssessPartOfProduct ||
		val(p.Owner) != "OpenSSL 3.2.1 (64-bit) 3.2.1" {
		t.Errorf("part of a product: %+v", p)
	}
	if l := libraryOf(t, r, `C:\Program Files\Tool\libssl-3-x64.dll`); l.Assessment != AssessLoaded ||
		!slices.Equal(l.LoadedBy, []string{"tool.exe (PID 42)"}) {
		t.Errorf("loaded: %+v", l)
	}
	if o := libraryOf(t, r, `D:\Orphan\OpenSSL\libssl-3-x64.dll`); o.FileVersion != nil || o.EmbeddedVersion != nil ||
		o.SHA256 == nil || len(*o.SHA256) != 64 {
		t.Errorf("without a version resource: %+v", o)
	}
}

func TestWarnings(t *testing.T) {
	f := server()
	f.user = true
	f.machine["DOTNET_ROLL_FORWARD"] = "Major"
	f.denied = 3
	f.dir(`C:\Windows\System32\Tasks`)
	f.unreadable[pathKey(`C:\Windows\System32\Tasks`)] = true // there, but not readable without administrator rights
	f.winget = WingetList{State: WingetClientMissing}
	f.files[pathKey(`C:\Windows\System32\inetsrv\config\applicationHost.config`)].data = []byte("<configuration")
	r := inventoryOf(t, f)
	want := []string{WarnNotElevated, WarnMachineRollForward, WarnIISConfigUnreadable, WarnTasksUnreadable,
		WarnModulesUnreadable, WarnWingetUnavailable}
	if !slices.Equal(r.Warnings, want) || r.Scan.UnreadableProcesses != 3 || r.Host.Elevated {
		t.Errorf("warnings %q, processes %d", r.Warnings, r.Scan.UnreadableProcesses)
	}
	if r.Winget.State != WingetClientMissing {
		t.Errorf("winget %+v", r.Winget)
	}
}

func TestStartersFromServicesAndTasks(t *testing.T) {
	f := server()
	f.services = []Service{
		{Name: "svc-a", ImagePath: `"D:\Services\A\a.exe" --run`},
		{Name: "svc-b", ImagePath: `"C:\Program Files\dotnet\dotnet.exe" "D:\Services\B\b.dll"`},
		{Name: "drv", ImagePath: `%SystemRoot%\System32\svchost.exe -k netsvcs`},
	}
	f.file(`D:\Services\A\a.runtimeconfig.json`, configFor("Microsoft.NETCore.App", "8.0.0", ""))
	f.file(`D:\Services\B\b.runtimeconfig.json`, configFor("Microsoft.NETCore.App", "9.0.0", ""))
	f.file(`C:\Windows\System32\Tasks\Nightly\Export`, utf16File(`<?xml version="1.0" encoding="UTF-16"?>
<Task><Actions Context="Author"><Exec><Command>"D:\Jobs\Export\export.exe"</Command><Arguments>--all</Arguments></Exec></Actions></Task>`))
	f.file(`C:\Windows\System32\Tasks\Microsoft\Windows\Defrag`, utf16File(`<Task><Actions><Exec><Command>D:\Jobs\Win\x.exe</Command></Exec></Actions></Task>`))
	f.file(`D:\Jobs\Export\export.runtimeconfig.json`, configFor("Microsoft.NETCore.App", "10.0.0", ""))
	f.file(`D:\Jobs\Win\x.runtimeconfig.json`, configFor("Microsoft.NETCore.App", "10.0.0", ""))
	r := inventoryOf(t, f)
	checks := map[string]string{"a": "service svc-a", "b": "service svc-b", "export": `task \Nightly\Export`}
	for name, want := range checks {
		if a := appOf(r, name); a == nil || !slices.Equal(a.HostedBy, []string{want}) {
			t.Errorf("%s hosted by %+v, want %s", name, a, want)
		}
	}
	if a := appOf(r, "x"); a != nil {
		t.Errorf("Windows' own tasks are left out and their folders not searched: %+v", a)
	}
	if rt := runtimeOf(t, r, "Microsoft.NETCore.App", "8.0.11"); rt.Assessment != AssessInUse {
		t.Errorf("a service makes 8.0.11 used: %s", rt.Assessment)
	}
}

func utf16File(s string) string {
	b := []byte{0xff, 0xfe}
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return string(b)
}

func TestReportIsTheSharedFormat(t *testing.T) {
	r := inventoryOf(t, server())
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	for _, k := range []string{"format", "host", "scan", "dotnet", "openssl", "winget", "findings", "warnings"} {
		if _, ok := doc[k]; !ok {
			t.Errorf("field %s missing", k)
		}
	}
	if doc["findings"] == nil || doc["openssl"] == nil || doc["warnings"] == nil {
		t.Error("lists are [] rather than null")
	}
	rt := doc["dotnet"].(map[string]any)["runtimes"].([]any)[0].(map[string]any)
	for _, k := range []string{"name", "version", "architecture", "path", "installedBy", "usedBy",
		"unhostedApplications", "loadedBy", "assessment"} {
		if _, ok := rt[k]; !ok {
			t.Errorf("runtime field %s missing", k)
		}
	}
	if r.Host.Name != "HOST-A" || r.Host.Node != "host-a" || r.Host.At != "2026-12-02T07:30:00Z" {
		t.Errorf("host %+v", r.Host)
	}
}
