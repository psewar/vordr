package secinv

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// reported is the inventory of a host as the hub receives it: collected without a list, through JSON.
func reported(t *testing.T, f *fakeSys, scopes Scopes) Inventory {
	t.Helper()
	in := Collect(context.Background(), f, Options{Node: "host-a", Roots: []string{`D:\Apps`, `D:\Orphan`},
		Scopes: scopes, Now: func() time.Time { return now }})
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var back Inventory
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Every finding whose paths the inventory covers gets the same answer at the hub as on the host: evidence, product,
// status and remedy.
func TestTheHubMatchesAsTheHost(t *testing.T) {
	scopes := Scopes{Allowed: []string{"security", "app:chrome"}, Apps: map[string]string{"google.chrome": "chrome"}}
	dotnet := func(fx, version string) Finding {
		return Finding{Software: ".net", Vendor: "microsoft", Version: version + ".0", CVECount: 2, TaskIDs: []string{"t"},
			Paths: []string{`c:\program files\dotnet\shared\` + strings.ToLower(fx) + `\` + version + `\.version`}}
	}
	uninstall := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`
	covered := []Finding{
		dotnet("Microsoft.NETCore.App", "10.0.2"),    // winget patches it
		dotnet("Microsoft.AspNetCore.App", "8.0.11"), // nothing uses it
		dotnet("Microsoft.NETCore.App", "9.0.5"),     // in use, support ended
		dotnet("Microsoft.NETCore.App", "8.0.11"),    // only old deployments
		dotnet("Microsoft.NETCore.App", "10.0.1"),    // supported, in use
		dotnet("Microsoft.NETCore.App", "10.0.0"),    // gone, a newer patch is there
		dotnet("Microsoft.NETCore.App", "7.0.20"),    // gone, nothing of its major version
		{Software: "openssl", Vendor: "openssl", Version: "3.0.13",
			Paths: []string{`c:\program files\microsoft sdks\azure\cli2\dlls\libcrypto-3.dll`}},
		{Software: "openssl", Vendor: "openssl", Version: "3.0.13", Paths: []string{`d:\apps\web10\libcrypto-3-x64.dll`}},
		{Software: "openssl", Vendor: "openssl", Version: "3.0.13",
			Paths: []string{`c:\windows\system32\libcrypto-3-x64.dll`}},
		{Software: "openssl", Vendor: "openssl", Version: "3.0.12", Paths: []string{`c:\program files\tool\libssl-3-x64.dll`}},
		{Software: "chrome", Vendor: "google", Version: "158.0.8127.37"},
		{Software: "chrome", Vendor: "google", Version: "157.0.1.1"},
		{Software: "firefox", Vendor: "mozilla", Version: "140.0"},
		{Software: "chrome", Vendor: "google", Version: "158.0.8127.37", Paths: []string{uninstall + "Google Chrome"}},
		{Software: "viewer", Version: "2.0", Paths: []string{uninstall + "{0000-viewer}"}},
		{Software: "tool", Version: "1.0", Paths: []string{`HKEY_LOCAL_MACHINE\SOFTWARE\Tool`}},
		{Software: "tool", Version: "1.0", Paths: []string{`\\server.invalid\share\tool.exe`, `..\tool.exe`}},
	}
	host := Run(context.Background(), findingsServer(), Options{Roots: []string{`D:\Apps`, `D:\Orphan`},
		Findings: covered, Scopes: scopes, Now: func() time.Time { return now }})
	hub := Match(reported(t, findingsServer(), scopes), covered, now)
	if len(hub) != len(covered) {
		t.Fatalf("%d checks for %d findings", len(hub), len(covered))
	}
	statuses := map[string]int{}
	for i := range covered {
		if h, b := jsonOf(t, host.Findings[i]), jsonOf(t, hub[i]); h != b {
			t.Errorf("finding %d:\nhost %s\nhub  %s", i, h, b)
		}
		statuses[hub[i].Status]++
	}
	// The cases reach every status, so that agreeing is not agreeing on one answer.
	for _, st := range []string{StatusPresent, StatusFixed, StatusNotFound, StatusUnknown} {
		if statuses[st] == 0 {
			t.Errorf("no finding is %s: %v", st, statuses)
		}
	}
}

// What the inventory does not cover stays unknown at the hub: nothing is read (the hub's inventory has no System to
// read with, a read would panic), and a path is never taken as gone because the inventory did not list it.
func TestTheHubReadsNothing(t *testing.T) {
	in := reported(t, findingsServer(), Scopes{})
	cases := []struct {
		name   string
		fd     Finding
		status string
	}{
		{"a program the inventory does not list, its product by name at the version", Finding{Software: "chrome",
			Vendor: "google", Version: "158.0.8127.37", Paths: []string{`c:\program files\google\chrome\application\chrome.exe`}},
			StatusPresent},
		{"the same, the product newer: the file is not read", Finding{Software: "chrome", Vendor: "google",
			Version: "157.0.1.1", Paths: []string{`c:\program files\google\chrome\application\chrome.exe`}}, StatusUnknown},
		{"a portable program", Finding{Software: "proxy", Version: "1.24.0", Paths: []string{`c:\tools\proxy\proxy.exe`}},
			StatusUnknown},
		{"a file that is not there", Finding{Software: "firefox", Vendor: "mozilla", Version: "140.0",
			Paths: []string{`c:\program files\mozilla firefox\firefox.exe`}}, StatusUnknown},
		{"a library the search would find next to a finding's path only", Finding{Software: "openssl", Vendor: "openssl",
			Version: "1.1.1w", Paths: []string{`d:\finding\libcrypto-1_1-x64.dll`}}, StatusUnknown},
		{"a file below the shared folder that is no release", Finding{Software: ".net", Vendor: "microsoft",
			Version: "10.0.0", Paths: []string{`c:\program files\dotnet\shared\microsoft.netcore.app\readme.txt`}},
			StatusUnknown},
	}
	for _, c := range cases {
		got := Match(in, []Finding{c.fd}, now)
		if len(got) != 1 || got[0].Status != c.status {
			t.Errorf("%s: %+v", c.name, got)
			continue
		}
		for _, ev := range got[0].Evidence {
			if ev.Exists != nil || ev.FileVersion != nil || ev.Code != EvidenceNotChecked {
				t.Errorf("%s: evidence %+v, want not_checked", c.name, ev)
			}
		}
	}
}

func TestTheInventoryCarriesWhatMatchingNeeds(t *testing.T) {
	scopes := Scopes{Allowed: []string{"all"}, Apps: map[string]string{"google.chrome": "chrome"}}
	in := reported(t, findingsServer(), scopes)
	switch {
	case in.Format != Format || in.Host.Node != "host-a" || in.Host.Name != "HOST-A":
		t.Errorf("head %+v %+v", in.Format, in.Host)
	case len(in.Products) == 0 || len(in.WingetPackages) != 2 || in.Winget.State != WingetOK || in.Winget.Packages != 2:
		t.Errorf("products %d, winget %+v %d", len(in.Products), in.Winget, len(in.WingetPackages))
	case in.Folders.Windows != `C:\Windows` || len(in.Folders.Dotnet) != 2 || in.Folders.Dotnet[1].Architecture != "x86":
		t.Errorf("folders %+v", in.Folders)
	case jsonOf(t, in.Scopes) != jsonOf(t, scopes):
		t.Errorf("scopes %+v", in.Scopes)
	case len(in.Dotnet.Runtimes) == 0 || in.Dotnet.Runtimes[0].Support == "" || len(in.OpenSSL) == 0:
		t.Errorf("runtimes %+v, openssl %d", in.Dotnet.Runtimes, len(in.OpenSSL))
	}
	raw := jsonOf(t, in)
	for _, field := range []string{`"findings"`, `"findingsList"`} {
		if strings.Contains(raw, field) {
			t.Errorf("the inventory carries %s", field)
		}
	}
	for _, field := range []string{`"products":[`, `"wingetPackages":[`, `"folders":{`, `"scopes":{`, `"installed":`,
		`"publisher":`, `"key":`} {
		if !strings.Contains(raw, field) {
			t.Errorf("the inventory lacks %s", field)
		}
	}
}
