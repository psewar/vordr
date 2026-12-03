package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// Security findings through the hub (ADR-0216): the agent's inventory, a client's list, the check, the view.

const dotnetShared = `C:\Program Files\dotnet\shared\Microsoft.NETCore.App\`

// winInventory is a made-up Windows host as its agent reports it: two .NET releases, one OpenSSL library, Chrome from
// winget with a newer version, and a policy that lets the chrome app install.
func winInventory() secinv.Inventory {
	v := "3.0.13.0"
	return secinv.Inventory{Format: secinv.Format,
		Host: secinv.Host{Name: "WIN", Node: "win", AgentVersion: "0.60.0", Elevated: true, At: "2026-12-02T07:00:00Z"},
		Scan: secinv.Scan{Method: "known-locations", Seconds: 12.5},
		Dotnet: secinv.Dotnet{Runtimes: []secinv.Runtime{
			{Name: "Microsoft.NETCore.App", Version: "8.0.11", Architecture: "x64", Path: dotnetShared + "8.0.11",
				InstalledBy: []string{}, UsedBy: []string{}, UnhostedApplications: []string{}, LoadedBy: []string{},
				Assessment: secinv.AssessNoUse, Support: secinv.SupportEnded, SupportEnds: "2026-11-10"},
			{Name: "Microsoft.NETCore.App", Version: "10.0.2", Architecture: "x64", Path: dotnetShared + "10.0.2",
				InstalledBy: []string{}, UsedBy: []string{"web (site Default)"}, UnhostedApplications: []string{},
				LoadedBy: []string{"w3wp.exe (PID 1)"}, Assessment: secinv.AssessInUse, Support: secinv.SupportSupported},
		}, Applications: []secinv.Application{}},
		OpenSSL: []secinv.Library{{Path: `C:\Program Files\Tool\libssl-3-x64.dll`, FileVersion: &v,
			BelongsTo: []string{}, LoadedBy: []string{}, IdenticalTo: []string{}, Assessment: secinv.AssessNoOwner}},
		Winget:   secinv.WingetState{State: secinv.WingetOK, Packages: 1},
		Warnings: []string{},
		Products: []secinv.InstalledProduct{{Name: "Google Chrome", Version: "158.0.8127.37", Publisher: "Google LLC",
			Location: `C:\Program Files\Google\Chrome\Application`,
			Key:      `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome`}},
		WingetPackages: []secinv.WingetPackage{{ID: "Google.Chrome", Name: "Google Chrome", Installed: "158.0.8127.37",
			Available: "159.0.8200.11", Source: "winget"}},
		Folders: secinv.Folders{Windows: `C:\Windows`, Dotnet: []secinv.DotnetRoot{
			{Path: `C:\Program Files\dotnet`, Architecture: "x64"}, {Path: `C:\Program Files (x86)\dotnet`, Architecture: "x86"}}},
		Scopes: secinv.Scopes{Allowed: []string{"security", "app:chrome"}, Apps: map[string]string{"google.chrome": "chrome"}},
	}
}

// winList: one finding per status.
func winList() []secinv.Finding {
	return []secinv.Finding{
		{Software: "chrome", Vendor: "google", Version: "158.0.8127.37", CVECount: 6, TaskIDs: []string{"AAMk-1"},
			CVEs: []secinv.CVE{{ID: "CVE-2026-120311"}}},
		{Software: ".net", Vendor: "microsoft", Version: "10.0.1", TaskIDs: []string{"AAMk-2"},
			Paths: []string{`c:\program files\dotnet\shared\microsoft.netcore.app\10.0.1\.version`}},
		{Software: "viewer", Version: "2.0", Paths: []string{`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{0-viewer}`}},
		{Software: "firefox", Vendor: "mozilla", Version: "140.0"},
	}
}

func securityFixture(t *testing.T) (*viewFixture, string) {
	t.Helper()
	f := newViewFixture(t)
	dir := t.TempDir()
	sec, err := NewSecurityFindings(dir, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Security = sec
	return f, dir
}

func findingsCode(f *viewFixture, sess *haSession, node string, list []secinv.Finding) string {
	return f.srv.haFindings(sess, wire.Findings{T: wire.TFindings, RequestID: "c3-1", Node: node, Findings: list}).Code
}

// The agent's inventory over the tunnel and a client's list give the view; it survives a restart of the hub. An
// inventory too large or out of a bound is refused whole and logged, the host keeps its last one and the connection
// stays. An empty list drops the host's list; forgetting the host drops everything.
func TestSecurityFindingsThroughTheHub(t *testing.T) {
	f, dir := securityFixture(t)
	if !slices.Contains(f.srv.features(), wire.FeatureSystemInventory) {
		t.Fatalf("features %v", f.srv.features())
	}
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())
	conn, _ := agentSession(t, f, ts, "win", true)
	sendHandled(t, conn, wire.SystemInventory{T: wire.TSystemInventory, Inventory: winInventory()})
	if got := eventsOf(t, f, "system_inventory", "win"); len(got) != 1 || got[0]["runtimes"] != 2.0 {
		t.Fatalf("event: %v", got)
	}
	if v := f.view(t, "win", f.now).SecurityFindings; v != nil {
		t.Fatalf("a view without a list: %+v", v)
	}

	operate := f.haClient(t, "cockpit", RoleOperate)
	if code := findingsCode(f, operate, "win", winList()); code != string(AdminOK) {
		t.Fatalf("list: %s", code)
	}
	if got := eventsOf(t, f, "findings", "win"); len(got) != 1 || got[0]["client"] != "cockpit" || got[0]["findings"] != 4.0 {
		t.Fatalf("event: %v", got)
	}
	v := f.view(t, "win", f.now).SecurityFindings
	want := wire.SecurityFindingsCounts{Present: 1, Fixed: 1, NotFound: 1, Unknown: 1}
	if v == nil || v.Counts != want || len(v.Findings) != 4 || len(v.Runtimes) != 2 {
		t.Fatalf("view: %+v", v)
	}
	chrome := v.Findings[0]
	if chrome.Status != secinv.StatusPresent || chrome.Remedy == nil || chrome.Remedy.Kind != secinv.KindWingetUpgrade ||
		!chrome.Remedy.Automatable || chrome.Remedy.Scope != "app:chrome" || chrome.Remedy.WingetID != "Google.Chrome" ||
		chrome.CVECount != 6 || !slices.Equal(chrome.TaskIDs, []string{"AAMk-1"}) {
		t.Fatalf("chrome: %+v %+v", chrome, chrome.Remedy)
	}
	if v.Findings[1].Status != secinv.StatusFixed || v.Findings[1].Remedy != nil {
		t.Fatalf(".net: %+v", v.Findings[1])
	}
	if r := v.Runtimes[1]; r.Version != "10.0.2" || r.Assessment != secinv.AssessInUse || len(r.UsedBy) != 1 {
		t.Fatalf("runtime: %+v", r)
	}
	if !v.ListAt.Equal(f.now) || !v.InventoryAt.Equal(f.now) {
		t.Fatalf("times: %v %v", v.ListAt, v.InventoryAt)
	}
	// The view carries no evidence, no runtime paths and no installers: they stay at the hub.
	raw, _ := json.Marshal(f.view(t, "win", f.now))
	for _, field := range []string{`"evidence"`, `"path"`, `"installedBy"`, `"unhostedApplications"`} {
		if strings.Contains(string(raw), field) {
			t.Errorf("the view carries %s", field)
		}
	}
	if !strings.Contains(string(raw), `"security_findings":{"list_at"`) || !strings.Contains(string(raw), `"not-found":1`) {
		t.Errorf("view: %s", raw)
	}

	// Too large, then a field out of its bound: refused whole, logged once, the last inventory stays.
	big := winInventory()
	for i := range 3000 {
		big.Products = append(big.Products, secinv.InstalledProduct{Name: fmt.Sprintf("product %d %s", i,
			strings.Repeat("x", 400))})
	}
	bad := winInventory()
	bad.Dotnet.Runtimes[1].UsedBy = []string{"web\x1b[2J"}
	sendHandled(t, conn, wire.SystemInventory{T: wire.TSystemInventory, Inventory: big},
		wire.SystemInventory{T: wire.TSystemInventory, Inventory: bad})
	refused := eventsOf(t, f, "system_inventory_refused", "win")
	if len(refused) != 1 || fmt.Sprint(refused[0]["fields"]) != "map[system_inventory:too_long]" {
		t.Fatalf("refusals: %v", refused)
	}
	if got := eventsOf(t, f, "system_inventory", "win"); len(got) != 1 {
		t.Fatalf("taken: %v", got)
	}
	if v2 := f.view(t, "win", f.now).SecurityFindings; v2 == nil || v2.Runtimes[1].UsedBy[0] != "web (site Default)" {
		t.Fatalf("after the refusals: %+v", v2)
	}
	if online, _ := f.srv.Online("win"); !online {
		t.Fatal("the connection ended")
	}

	// A restart of the hub keeps list, inventory and view.
	again, err := NewSecurityFindings(dir, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(f.srv.Security.View("win"))
	after, _ := json.Marshal(again.View("win"))
	if string(before) != string(after) {
		t.Fatalf("after a restart:\n%s\n%s", before, after)
	}

	// An empty list drops the list; the inventory stays for the next one.
	if code := findingsCode(f, operate, "win", []secinv.Finding{}); code != string(AdminOK) {
		t.Fatalf("empty list: %s", code)
	}
	if v := f.view(t, "win", f.now).SecurityFindings; v != nil {
		t.Fatalf("after an empty list: %+v", v)
	}
	if code := findingsCode(f, operate, "win", winList()); code != string(AdminOK) ||
		f.view(t, "win", f.now).SecurityFindings == nil {
		t.Fatalf("list again: %s", code)
	}
	if r := f.srv.Admin(AdminRequest{Cmd: "forget", Node: "win"}); r.Code != AdminOK {
		t.Fatalf("forget: %s", r.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "security", "win.json")); !os.IsNotExist(err) {
		t.Fatalf("kept after forget: %v", err)
	}
	if f.srv.Security.View("win") != nil {
		t.Fatal("view after forget")
	}
}

// A list is taken from an approved client with role operate or admin, for an approved host, within its bounds -
// whole or not at all. Each refusal is in the event log.
func TestFindingsFromAClientAreBounded(t *testing.T) {
	f, _ := securityFixture(t)
	f.host(t, "win", nil, wire.PolicySummary{}, true)
	f.host(t, "waiting", nil, wire.PolicySummary{}, false)
	observe := f.haClient(t, "viewer", RoleObserve)
	operate := f.haClient(t, "cockpit", RoleOperate)
	admin := f.haClient(t, "admin", RoleAdmin)
	h, pendingFP := haHello(t, "pending")
	f.srv.Clients.Admit(h, pendingFP, f.now)
	with := func(change func(*secinv.Finding)) []secinv.Finding {
		l := winList()
		change(&l[0])
		return l
	}
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf(`c:\tool\%d.dll`, i)
		}
		return out
	}
	tooMany := make([]secinv.Finding, wire.MaxSecurityFindings+1)
	for i := range tooMany {
		tooMany[i] = secinv.Finding{Software: "tool", Version: "1.0"}
	}
	cves := make([]secinv.CVE, 201)
	for i := range cves {
		cves[i] = secinv.CVE{ID: fmt.Sprintf("CVE-2026-%05d", i)}
	}
	for _, c := range []struct {
		name string
		sess *haSession
		node string
		list []secinv.Finding
		want AdminCode
	}{
		{"observe", observe, "win", winList(), AdminRoleForbids},
		{"pending client", &haSession{name: "pending", fingerprint: pendingFP}, "win", winList(), AdminClientNotApproved},
		{"unknown host", operate, "nobody", winList(), AdminUnknownNode},
		{"host waiting for approval", operate, "waiting", winList(), AdminUnknownNode},
		{"too many findings", operate, "win", tooMany, AdminBadRequest},
		{"too many paths", operate, "win", with(func(fd *secinv.Finding) { fd.Paths = many(33) }), AdminBadRequest},
		{"too many CVEs", operate, "win", with(func(fd *secinv.Finding) { fd.CVEs = cves }), AdminBadRequest},
		{"too many task ids", operate, "win", with(func(fd *secinv.Finding) { fd.TaskIDs = many(33) }), AdminBadRequest},
		{"a CVE id that is none", operate, "win", with(func(fd *secinv.Finding) { fd.CVEs = []secinv.CVE{{ID: "x"}} }),
			AdminBadRequest},
		{"a path too long", operate, "win", with(func(fd *secinv.Finding) {
			fd.Paths = []string{`c:\` + strings.Repeat("ä", 1022)}
		}), AdminBadRequest},
		{"software too long", operate, "win", with(func(fd *secinv.Finding) { fd.Software = strings.Repeat("s", 1025) }),
			AdminBadRequest},
		{"a control character", operate, "win", with(func(fd *secinv.Finding) { fd.Vendor = "goo\ngle" }), AdminBadRequest},
		{"no version", operate, "win", with(func(fd *secinv.Finding) { fd.Version = " " }), AdminBadRequest},
		{"at the bounds", operate, "win", with(func(fd *secinv.Finding) {
			fd.Paths, fd.TaskIDs, fd.Software = many(32), many(32), strings.Repeat("ä", 1024)
			fd.CVEs = cves[:200]
		}), AdminOK},
		{"admin", admin, "win", winList(), AdminOK},
	} {
		if got := findingsCode(f, c.sess, c.node, c.list); got != string(c.want) {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	refused := eventLines(t, f, "findings_refused")
	if len(refused) != 13 || refused[0]["client"] != "viewer" || refused[0]["role"] != RoleObserve ||
		refused[4]["field"] != "findings" || refused[5]["field"] != "findings[0].paths" {
		t.Fatalf("refusals: %v", refused)
	}
}

// The feature tells a client the hub takes findings: while the hub keeps security inventories, to every client - the
// role is decided per list (role_forbids), so a client learns it from the answer.
func TestFindingsFeature(t *testing.T) {
	f, _ := securityFixture(t)
	for role, want := range map[string]bool{RoleObserve: true, RoleOperate: true, RoleAdmin: true} {
		sess := f.haClient(t, "c-"+role, role)
		if got := slices.Contains(f.srv.haFeatures(sess.name, sess.fingerprint), wire.FeatureFindings); got != want {
			t.Errorf("%s: %v", role, got)
		}
	}
	f.srv.Security = nil
	sess := f.haClient(t, "c-off", RoleAdmin)
	if slices.Contains(f.srv.haFeatures(sess.name, sess.fingerprint), wire.FeatureFindings) ||
		slices.Contains(f.srv.features(), wire.FeatureSystemInventory) {
		t.Error("features without security inventories")
	}
}

// securityLeaves: every field of an inventory a bound applies to - texts, numbers, lists and maps - by the name the
// bounds give it.
func securityLeaves(t reflect.Type, path string) []string {
	var out []string
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		p := strings.TrimPrefix(path+"."+name, ".")
		ft := t.Field(i).Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch ft.Kind() {
		case reflect.Struct:
			out = append(out, securityLeaves(ft, p)...)
		case reflect.Slice:
			out = append(out, p)
			if ft.Elem().Kind() == reflect.Struct {
				out = append(out, securityLeaves(ft.Elem(), p+"[]")...)
			}
		case reflect.String, reflect.Int, reflect.Map:
			out = append(out, p)
		}
	}
	return out
}

// Every field of an inventory is bounded: oversized, it refuses the inventory whole and is named; the inventory of a
// host is taken whole. The kinds the leaves leave out are checked by hand.
func TestEveryFieldOfTheSystemInventoryIsBounded(t *testing.T) {
	in := winInventory()
	in.OpenSSL[0].Size = 5 << 20 // libcrypto-3-x64.dll is about 5 MB
	if o := boundSystemInventory(&in); !o.whole() {
		t.Fatalf("a host's inventory: %v", o.notTaken())
	}
	leaves := securityLeaves(reflect.TypeFor[secinv.Inventory](), "")
	if len(leaves) < 60 {
		t.Fatalf("only %d leaves: %v", len(leaves), leaves)
	}
	for _, leaf := range leaves {
		in := winInventory()
		oversize(reflect.ValueOf(&in).Elem(), "", leaf)
		o := boundSystemInventory(&in)
		if o.taken() {
			t.Errorf("%s: taken", leaf)
			continue
		}
		if _, ok := o.refused[leaf]; !ok && leaf != "format" {
			t.Errorf("%s: refused for %v", leaf, o.refused)
		}
	}
	for name, change := range map[string]func(*secinv.Inventory){
		"a list entry too long": func(in *secinv.Inventory) { in.Warnings = []string{strings.Repeat("w", maxPathLen+1)} },
		"a control character":   func(in *secinv.Inventory) { in.Products[0].Name = "x\x00" },
		"not UTF-8":             func(in *secinv.Inventory) { in.Host.Name = "\xff" },
		"a negative count":      func(in *secinv.Inventory) { in.Scan.UnreadableDirectories = -1 },
		"seconds not a number":  func(in *secinv.Inventory) { in.Scan.Seconds = math.NaN() },
		"seconds negative":      func(in *secinv.Inventory) { in.Scan.Seconds = -1 },
		"another format":        func(in *secinv.Inventory) { in.Format = 2 },
		"a map key":             func(in *secinv.Inventory) { in.Scopes.Apps["x\n"] = "chrome" },
		"a file size too large": func(in *secinv.Inventory) { in.OpenSSL[0].Size = maxSecinvBytes + 1 },
		"a negative file size":  func(in *secinv.Inventory) { in.OpenSSL[0].Size = -1 },
	} {
		in := winInventory()
		change(&in)
		if boundSystemInventory(&in).taken() {
			t.Errorf("%s: taken", name)
		}
	}
}

// What an earlier hub stored is bounded on load: out of bounds, it is left out.
func TestStoredSecurityFindingsAreBoundedOnLoad(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	sec, err := NewSecurityFindings(dir, func() time.Time { return now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	bad := winInventory()
	bad.Warnings = []string{"x\x07"}
	if err := sec.SetInventory("win", bad); err != nil {
		t.Fatal(err)
	}
	if err := sec.SetList("win", winList()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "security", "Bad Name.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	again, err := NewSecurityFindings(dir, func() time.Time { return now }, log.New(&logged, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if again.View("win") != nil || !strings.Contains(logged.String(), "stored inventory of win out of bounds") ||
		!strings.Contains(logged.String(), "Bad Name.json unreadable") {
		t.Fatalf("view %+v, log %q", again.View("win"), logged.String())
	}
	// The list stays and is checked against the next inventory.
	if err := again.SetInventory("win", winInventory()); err != nil || again.View("win") == nil {
		t.Fatalf("next inventory: %v %+v", err, again.View("win"))
	}
}

// Over the HA protocol: the status names the feature, a list is answered with findings_result and followed by the
// host's view; an observe client gets role_forbids; a malformed message ends the connection.
func TestFindingsOverTheHAProtocol(t *testing.T) {
	f, _ := securityFixture(t)
	f.host(t, "win", nil, wire.PolicySummary{}, true)
	if err := f.srv.Security.SetInventory("win", winInventory()); err != nil {
		t.Fatal(err)
	}
	operate := adminClient(t, f, "cockpit", RoleOperate)
	observe := adminClient(t, f, "viewer", RoleObserve)
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())

	v, st := dialHA(t, ts.URL, "viewer", observe)
	if !slices.Contains(st.Features, wire.FeatureFindings) {
		t.Fatalf("observe status: %+v", st)
	}
	var res wire.FindingsResult
	if err := v.ws.WriteJSON(wire.Findings{T: wire.TFindings, RequestID: "c3-00", Node: "win", Findings: winList()}); err != nil {
		t.Fatal(err)
	}
	if !v.next(wire.TFindingsResult, &res) || res.Code != string(AdminRoleForbids) || res.RequestID != "c3-00" {
		t.Fatalf("observe: %+v", res)
	}

	c, st := dialHA(t, ts.URL, "cockpit", operate)
	if st.State != wire.StateApproved || !slices.Contains(st.Features, wire.FeatureFindings) {
		t.Fatalf("status: %+v", st)
	}
	if err := c.ws.WriteJSON(wire.Findings{T: wire.TFindings, RequestID: "c3-0123456789abcdef", Node: "win",
		Findings: winList()}); err != nil {
		t.Fatal(err)
	}
	got := c.collect(wire.TFindingsResult, wire.THost)
	if json.Unmarshal(got[wire.TFindingsResult], &res) != nil || res.Code != string(AdminOK) ||
		res.RequestID != "c3-0123456789abcdef" {
		t.Fatalf("result: %s", got[wire.TFindingsResult])
	}
	var hv wire.HostMsg
	if json.Unmarshal(got[wire.THost], &hv) != nil || hv.Host.SecurityFindings == nil ||
		hv.Host.SecurityFindings.Counts.Present != 1 {
		t.Fatalf("host: %s", got[wire.THost])
	}
	if err := c.ws.WriteJSON(map[string]any{"t": wire.TFindings, "request_id": "c3-2", "node": "win",
		"findings": "not a list"}); err != nil {
		t.Fatal(err)
	}
	if c.next(wire.TFindingsResult, &res) {
		t.Fatalf("a malformed list was answered: %+v", res)
	}
}

// A view stays within MaxSecurityFindingsBytes, whatever the list: the counts stay complete, the rest says it is cut.
func TestASecurityViewStaysWithinItsSize(t *testing.T) {
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	in := winInventory()
	in.Dotnet.Runtimes[1].UsedBy = nil
	for i := range 40 {
		in.Dotnet.Runtimes[1].UsedBy = append(in.Dotnet.Runtimes[1].UsedBy, fmt.Sprintf("app%d (site %d)", i, i))
	}
	list := make([]secinv.Finding, wire.MaxSecurityFindings)
	for i := range list {
		list[i] = secinv.Finding{Software: fmt.Sprintf("tool %d", i), Vendor: strings.Repeat("v", 200), Version: "1.0",
			TaskIDs: []string{strings.Repeat("t", 150)}}
	}
	h := &securityHost{Inventory: &in, InventoryAt: &now, List: list, ListAt: &now}
	v := securityView(h, now)
	raw, _ := json.Marshal(v)
	if len(raw) > wire.MaxSecurityFindingsBytes || !v.Cut || len(v.Findings) == 0 || len(v.Findings) == len(list) {
		t.Fatalf("%d bytes, cut %v, %d findings", len(raw), v.Cut, len(v.Findings))
	}
	if v.Counts.Unknown != len(list) || len(v.Runtimes[1].UsedBy) != 3 {
		t.Fatalf("counts %+v, users %d", v.Counts, len(v.Runtimes[1].UsedBy))
	}
	// A host's usual view is not cut.
	h.List = winList()
	if v := securityView(h, now); v.Cut || len(v.Findings) != 4 || len(v.Runtimes[1].UsedBy) != wire.MaxSecurityRuntimeUsers {
		t.Fatalf("a usual view: cut %v, %d findings", v.Cut, len(v.Findings))
	}
}
