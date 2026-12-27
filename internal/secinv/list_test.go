package secinv

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/source/winget/wingettest"
)

func listJSON(t *testing.T, mutate func(m map[string]any)) []byte {
	t.Helper()
	finding := map[string]any{"software": ".net", "vendor": "microsoft", "version": "9.0.12.0", "cveCount": 2,
		"cves":    []any{map[string]any{"id": "CVE-2026-11149", "riskScore": 97.2}, map[string]any{"id": "CVE-2026-13554", "riskScore": nil}},
		"paths":   []any{`c:\program files\dotnet\shared\microsoft.netcore.app\9.0.12\.version`},
		"taskIds": []any{"task-1"}}
	m := map[string]any{"format": 1, "kind": "security-findings", "exportedAt": "2026-12-02T07:30:00Z",
		"source": "a scanner", "servers": []any{map[string]any{"server": "host-a.example.org",
			"tasks":    []any{map[string]any{"id": "task-1", "title": "anything"}},
			"findings": []any{finding}}}}
	if mutate != nil {
		mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func firstFinding(m map[string]any) map[string]any {
	return m["servers"].([]any)[0].(map[string]any)["findings"].([]any)[0].(map[string]any)
}

func TestListIsTakenWhole(t *testing.T) {
	l, err := ParseList(listJSON(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	got, matched := l.For("HOST-A")
	if len(got) != 1 || !slices.Equal(matched, []string{"host-a.example.org"}) || got[0].CVEs[0].ID != "CVE-2026-11149" {
		t.Fatalf("%+v %v", got, matched)
	}
	if got, _ := l.For("host-b", ""); len(got) != 0 {
		t.Errorf("another host: %+v", got)
	}
}

func TestListRefusedWhole(t *testing.T) {
	long := strings.Repeat("a", MaxTextLen+1)
	cases := []struct {
		name   string
		mutate func(m map[string]any)
		field  string
		code   string
	}{
		{"another format", func(m map[string]any) { m["format"] = 2 }, "format", "format"},
		{"another kind", func(m map[string]any) { m["kind"] = "inventory" }, "kind", "kind"},
		{"a path too long", func(m map[string]any) {
			firstFinding(m)["paths"] = []any{`c:\` + strings.Repeat("x", MaxPathLen)}
		}, "servers[0].findings[0].paths[0]", "too_long"},
		{"a control character in a path", func(m map[string]any) {
			firstFinding(m)["paths"] = []any{"c:\\x\n.dll"}
		}, "servers[0].findings[0].paths[0]", "characters"},
		{"too many paths", func(m map[string]any) {
			paths := make([]any, MaxPathsPerFinding+1)
			for i := range paths {
				paths[i] = `c:\x.dll`
			}
			firstFinding(m)["paths"] = paths
		}, "servers[0].findings[0].paths", "too_many"},
		{"not a CVE id", func(m map[string]any) {
			firstFinding(m)["cves"] = []any{map[string]any{"id": "CVE-2026-1; rm"}}
		}, "servers[0].findings[0].cves[0].id", "value"},
		{"a software name too long", func(m map[string]any) { firstFinding(m)["software"] = long },
			"servers[0].findings[0].software", "too_long"},
		{"no version", func(m map[string]any) { firstFinding(m)["version"] = " " },
			"servers[0].findings[0].version", "characters"},
		{"a task id with a tab", func(m map[string]any) { firstFinding(m)["taskIds"] = []any{"a\tb"} },
			"servers[0].findings[0].taskIds[0]", "characters"},
		{"a negative count", func(m map[string]any) { firstFinding(m)["cveCount"] = -1 },
			"servers[0].findings[0].cveCount", "value"},
		{"no server name", func(m map[string]any) { m["servers"].([]any)[0].(map[string]any)["server"] = "" },
			"servers[0].server", "characters"},
	}
	for _, c := range cases {
		_, err := ParseList(listJSON(t, c.mutate))
		var le *ListError
		if !errors.As(err, &le) || le.Field != c.field || le.Code != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := ParseList([]byte("{")); err == nil {
		t.Error("not JSON")
	}
	big := make([]byte, MaxListBytes+1)
	if _, err := ParseList(big); err == nil || err.(*ListError).Code != "too_large" {
		t.Errorf("too large: %v", err)
	}
}

func TestListMergesWhatTwoEntriesReport(t *testing.T) {
	l, err := ParseList(listJSON(t, func(m map[string]any) {
		second := map[string]any{"server": "HOST-A", "findings": []any{map[string]any{"software": ".NET",
			"vendor": "Microsoft", "version": "9.0.12.0", "cveCount": 5,
			"paths":   []any{`C:\Program Files\dotnet\shared\Microsoft.NETCore.App\9.0.12\.version`, `c:\other\x.dll`},
			"taskIds": []any{"task-2", "task-1"}}}}
		m["servers"] = append(m["servers"].([]any), second)
	}))
	if err != nil {
		t.Fatal(err)
	}
	got, matched := l.For("host-a")
	if len(got) != 1 || len(matched) != 2 || len(got[0].Paths) != 2 ||
		!slices.Equal(got[0].TaskIDs, []string{"task-1", "task-2"}) || got[0].CVECount != 5 {
		t.Errorf("%+v", got)
	}
}

func TestVersions(t *testing.T) {
	cases := []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"9.0.12.0", "9.0.12", 0, true},
		{"9.0.13", "9.0.12.0", 1, true},
		{"10.0.1", "9.0.12.0", 1, true},
		{"158.0.8127.37", "159.0.1.2", -1, true},
		{"1.1.1w", "1.1.1.23", 0, true},
		{"1.1.1w", "1.1.1v", 1, true},
		{"3.0.13", "3.0.13-beta1", 0, true},
		{"23.01", "23.1.0.0", 0, true},
		{"", "1.0", 0, false},
		{"Unknown", "1.0", 0, false},
		{"1..2", "1.0", 0, false},
	}
	for _, c := range cases {
		cmp, ok := compareVersions(c.a, c.b)
		if cmp != c.cmp || ok != c.ok {
			t.Errorf("%q vs %q: %d %v", c.a, c.b, cmp, ok)
		}
	}
}

func TestLocalPath(t *testing.T) {
	good := []string{`C:\Program Files\x\libssl-3.dll`, `d:\apps\web\app.exe`, `C:\x\console.dll`, `C:\x\com10.dll`,
		`C:\x\nul_x.dll`, `C:\x\a.b\c.dll`}
	bad := []string{`\\server\share\x.dll`, `\\?\C:\x.dll`, `\\.\pipe\x`, `C:x.dll`, `C:\x.dll:stream`,
		`C:\a\..\x.dll`, `C:\a\.\x.dll`, `C:\x*.dll`, "C:\\x\x00.dll", `x.dll`, `C:\`, `1:\x.dll`,
		// names Windows takes as a device in any folder, and names it changes by dropping a final dot or space
		`C:\x\CON`, `C:\x\nul.dll`, `C:\x\COM1\libssl.dll`, `C:\x\lpt9 .txt`, `C:\x\conin$`, `C:\x\COM¹.dll`,
		`C:\Windows.\System32\x.dll`, `C:\x\a \b.dll`}
	for _, p := range good {
		if !localPath(cleanPath(p)) {
			t.Errorf("refused %q", p)
		}
	}
	for _, p := range bad {
		if localPath(cleanPath(p)) {
			t.Errorf("took %q", p)
		}
	}
}

func TestCommandLines(t *testing.T) {
	env := func(n string) string {
		return map[string]string{"systemroot": `C:\Windows`, "apps": `D:\Apps`}[strings.ToLower(n)]
	}
	cases := []struct{ line, exe, dll string }{
		{`"C:\Program Files\App\app.exe" -k run`, `C:\Program Files\App\app.exe`, ""},
		{`C:\App\app.exe /service`, `C:\App\app.exe`, ""},
		{`%SystemRoot%\System32\svchost.exe -k netsvcs`, `C:\Windows\System32\svchost.exe`, ""},
		{`"C:\Program Files\dotnet\dotnet.exe" "%Apps%\B\b.dll" --urls x`, `C:\Program Files\dotnet\dotnet.exe`, `D:\Apps\B\b.dll`},
		{`C:\Program Files\dotnet\dotnet.exe D:\Apps\c.dll`, `C:\Program Files\dotnet\dotnet.exe`, `D:\Apps\c.dll`},
	}
	for _, c := range cases {
		exe, dll, ok := splitCommandLine(c.line, func(s string) string { return expandPercent(s, env) })
		if !ok || exe != c.exe || dll != c.dll {
			t.Errorf("%s: %q %q %v", c.line, exe, dll, ok)
		}
	}
	for _, line := range []string{"", `"unterminated`, `\SystemRoot\System32\drivers\x.sys`} {
		if _, _, ok := splitCommandLine(line, func(s string) string { return s }); ok {
			t.Errorf("took %q", line)
		}
	}
}

func TestEmbeddedVersionAcrossChunks(t *testing.T) {
	data := strings.Repeat("x", chunk+overlap-10) + "OpenSSL 3.0.13 30 Jan 2024" + strings.Repeat("y", 100)
	if got := embeddedVersion(strings.NewReader(data)); got != "3.0.13" {
		t.Errorf("across the boundary: %q", got)
	}
	if got := embeddedVersion(strings.NewReader("no version here")); got != "" {
		t.Errorf("none: %q", got)
	}
}

func TestWingetAnswer(t *testing.T) {
	ok := `{"status":"ok","packages":[{"id":"Google.Chrome","name":"Google Chrome","installed":"158.0","available":"159.0","source":"winget"},` +
		`{"id":"ARP\\Machine\\X64\\{0000}","name":"Something","installed":"1.0","available":"","source":""}]}`
	cases := []struct {
		res   runner.Result
		state string
		n     int
	}{
		{runner.Result{Stdout: []byte("noise\n" + ok + "\n")}, WingetOK, 1},
		{runner.Result{Stdout: []byte(`{"status":"client_missing"}`)}, WingetClientMissing, 0},
		{runner.Result{Stdout: []byte(`{"status":"failed","error_type":"x"}`)}, WingetFailed, 0},
		{runner.Result{Stdout: []byte(ok), ExitCode: 1}, WingetFailed, 0},
		{runner.Result{Stdout: []byte("not json")}, WingetFailed, 0},
		{runner.Result{Err: errors.New("no PowerShell")}, WingetFailed, 0},
	}
	for i, c := range cases {
		got := parseWinget(c.res, false)
		if got.State != c.state || len(got.Packages) != c.n {
			t.Errorf("case %d: %+v", i, got)
		}
	}
	if got := listWinget(t.Context(), nil); got.State != WingetNotAsked {
		t.Errorf("without winget: %+v", got)
	}
}

// The script of the inventory names no update for an older copy with the newest version beside it, and says which
// version that is (ADR-0235); what winget gives no single answer for keeps its update.
func TestTheWingetScriptFindsOlderCopies(t *testing.T) {
	got := parseWinget(wingettest.Answer(t, script()), false)
	type version struct{ available, beside, besideEntry string }
	seen := map[string]version{}
	for _, p := range got.Packages {
		seen[p.ID+" "+p.Installed] = version{p.Available, p.Beside, p.BesideEntry}
		entry := strings.ToLower(p.ID + " " + p.Installed)
		if p.ID == "Example.Current" {
			entry = "" // winget names none
		}
		if p.Entry != entry {
			t.Errorf("%s %s: entry %q, want %q", p.ID, p.Installed, p.Entry, entry)
		}
	}
	want := map[string]version{"Example.Single 1.0": {"2.0", "", ""}, "Example.Current 3.0": {"", "", ""},
		"Example.Copies 4.1.0": {"", "4.1.1", "example.copies 4.1.1"}, "Example.Copies 4.1.1": {"", "", ""},
		"Example.Ahead 5.0": {"", "5.2", "example.ahead 5.2"}, "Example.Behind 6.0": {"6.2", "", ""},
		"Example.Two 7.0": {"7.1", "", ""}, "Example.Error 8.0": {"8.1", "", ""}, "Example.Unknown Unknown": {"9.0", "", ""},
		"Example.Msix 10.0": {"10.1", "", ""}, "Example.MsixInZip 11.0": {"11.1", "", ""}}
	if got.State != WingetOK || !maps.Equal(seen, want) {
		t.Errorf("%s: %v, want %v", got.State, seen, want)
	}
}

// As the service the inventory has no update for what would come as an MSIX package, and says which version a user could
// install (ADR-0275). Everything else keeps its update.
func TestTheServiceHasNoUpdateForMSIXPackages(t *testing.T) {
	answer := wingettest.Answer(t, script())
	asUser := parseWinget(answer, false)
	for i, p := range parseWinget(answer, true).Packages {
		want := asUser.Packages[i]
		if want.UserOnly != "" {
			t.Errorf("as a user: %+v", want)
		}
		if p.ID == "Example.Msix" || p.ID == "Example.MsixInZip" {
			want.Available, want.UserOnly = "", want.Available
		}
		if p != want {
			t.Errorf("as the service: %+v, want %+v", p, want)
		}
	}
}

func TestPaths(t *testing.T) {
	cases := []struct{ in, clean, dir, base string }{
		{`C:\Program Files\x\`, `C:\Program Files\x`, `C:\Program Files`, "x"},
		{`C:/a//b`, `C:\a\b`, `C:\a`, "b"},
		{`C:\a`, `C:\a`, `C:\`, "a"},
		{`C:`, `C:\`, "", ""},
	}
	for _, c := range cases {
		if got := cleanPath(c.in); got != c.clean {
			t.Errorf("clean %q: %q", c.in, got)
		}
		if got := dirOf(c.in); got != c.dir {
			t.Errorf("dir %q: %q", c.in, got)
		}
		if got := baseOf(c.in); got != c.base {
			t.Errorf("base %q: %q", c.in, got)
		}
	}
	if !under(`c:\program files\x\y.dll`, `C:\Program Files`) || under(`C:\Program Files2\y`, `C:\Program Files`) {
		t.Error("under")
	}
	if got := expandPercent(`%A%\x\%UNKNOWN%\%`, func(n string) string { return map[string]string{"A": `C:\a`}[n] }); got != `C:\a\x\%UNKNOWN%\%` {
		t.Errorf("expand: %q", got)
	}
}
