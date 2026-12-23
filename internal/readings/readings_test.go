package readings

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)

// fakeHost answers for a system that is not there. Folders are real ones below t.TempDir().
type fakeHost struct {
	volumes  []VolumeSpec
	sizes    map[string][2]int64 // size and free space per mounted path
	notLocal []string            // everything below these is on a network
	inside   map[string]bool     // mount points inside a watched folder
}

func (f *fakeHost) own() []VolumeSpec { return f.volumes }
func (f *fakeHost) ownPath(id string) string {
	return "/" + strings.TrimPrefix(id, VolumeSystem)
}
func (f *fakeHost) mounted(path string) bool { _, ok := f.sizes[path]; return ok }
func (f *fakeHost) local(path string) bool {
	return !slices.ContainsFunc(f.notLocal, func(p string) bool { return strings.HasPrefix(path, p) })
}
func (f *fakeHost) mountsBelow(string) map[string]bool { return f.inside }
func (f *fakeHost) space(path string) (int64, int64, bool) {
	s := f.sizes[path]
	return s[0], s[1], s[0] > 0
}

// file writes a file of kib KiB, last modified days ago; only its length counts, so it takes no space.
func file(t *testing.T, path string, kib, days int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, int64(kib)<<10); err != nil {
		t.Fatal(err)
	}
	at := now.AddDate(0, 0, -days)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

// watched is a folder with an old and a new log in subfolders, and a file that is no log: 3 MiB old, 1 MiB new, 8 MiB
// other.
func watched(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "logs")
	file(t, filepath.Join(dir, "site-one", "u_ex1.log"), 3<<10, 30)
	file(t, filepath.Join(dir, "site-two", "deep", "u_ex2.log"), 1<<10, 2)
	file(t, filepath.Join(dir, "dump.bin"), 8<<10, 40)
	return dir
}

func TestFolderStates(t *testing.T) {
	dir := watched(t)
	for name, c := range map[string]struct {
		spec   FolderSpec
		state  State
		size   int64 // MiB
		count  int64
		old    int64 // MiB
		oldest int   // days
	}{
		"below the limit":      {FolderSpec{MaxMB: 20}, StateOK, 12, 3, 0, 40},
		"at the limit":         {FolderSpec{MaxMB: 12}, StateOK, 12, 3, 0, 40},
		"above, no age":        {FolderSpec{MaxMB: 11}, StateOverLimit, 12, 3, 0, 40},
		"above, old files":     {FolderSpec{MaxMB: 11, OlderThanDays: 7}, StateOverLimit, 12, 3, 11, 40},
		"above without them":   {FolderSpec{MaxMB: 11, OlderThanDays: 60}, StateOverLimitRecent, 12, 3, 0, 40},
		"only the logs":        {FolderSpec{MaxMB: 3, Files: "u_ex*.log", OlderThanDays: 7}, StateOverLimit, 4, 2, 3, 30},
		"only the logs, below": {FolderSpec{MaxMB: 4, Files: "u_ex*.log", OlderThanDays: 7}, StateOK, 4, 2, 3, 30},
		"no file matches":      {FolderSpec{MaxMB: 1, Files: "*.txt"}, StateOK, 0, 0, 0, -1},
	} {
		c.spec.ID, c.spec.Path = "logs", dir
		f := readFolder(context.Background(), &fakeHost{}, c.spec, now)
		if f.State != c.state || f.Reason != "" || f.Size != c.size*mib || f.Count != c.count || f.OldSize != c.old*mib {
			t.Errorf("%s: %+v", name, f.Folder)
		}
		switch {
		case c.oldest < 0 && f.Oldest != nil, c.oldest >= 0 && (f.Oldest == nil || !f.Oldest.Equal(now.AddDate(0, 0, -c.oldest))):
			t.Errorf("%s: oldest %v", name, f.Oldest)
		}
		if f.Name != "logs" {
			t.Errorf("%s: name %q, want the id", name, f.Name)
		}
	}
}

// The reading says which old files may go by button and which the hub deletes itself (ADR-0248, ADR-0250): only with an
// age, and the hub only where the button may.
func TestFolderSaysWhatMayGo(t *testing.T) {
	dir := watched(t)
	for name, c := range map[string]struct {
		spec            FolderSpec
		removable, auto bool
	}{
		"watched only":           {FolderSpec{OlderThanDays: 7}, false, false},
		"by button":              {FolderSpec{OlderThanDays: 7, RemoveOld: true}, true, false},
		"by button and the hub":  {FolderSpec{OlderThanDays: 7, RemoveOld: true, AutoRemove: true}, true, true},
		"the hub without button": {FolderSpec{OlderThanDays: 7, AutoRemove: true}, false, false},
		"without an age":         {FolderSpec{RemoveOld: true, AutoRemove: true}, false, false},
	} {
		c.spec.ID, c.spec.Path, c.spec.MaxMB = "logs", dir, 20
		f := readFolder(context.Background(), &fakeHost{}, c.spec, now)
		if f.Removable != c.removable || f.Auto != c.auto {
			t.Errorf("%s: removable %v, auto %v", name, f.Removable, f.Auto)
		}
	}
}

// Windows takes no notice of case in a name, so neither does a pattern there.
func TestPatternComparesNamesLikeTheSystem(t *testing.T) {
	dir := t.TempDir()
	file(t, filepath.Join(dir, "U_EX1.LOG"), 1<<10, 1)
	f := readFolder(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, Files: "u_ex*.log", MaxMB: 5}, now)
	want := int64(0)
	if runtime.GOOS == "windows" {
		want = 1
	}
	if f.Count != want {
		t.Fatalf("%d files, want %d", f.Count, want)
	}
}

// What was not read makes the sizes a lower bound: above the limit they decide, below it nothing is known.
func TestAnIncompleteReadingIsALowerBound(t *testing.T) {
	for name, c := range map[string]struct {
		f    Folder
		want State
	}{
		"below the limit":         {Folder{Size: 5, Max: 10}, StateUnknown},
		"above it":                {Folder{Size: 11, Max: 10}, StateOverLimit},
		"above it, mostly old":    {Folder{Size: 11, OldSize: 9, Max: 10, OlderThanDays: 7}, StateOverLimit},
		"above it without theold": {Folder{Size: 30, OldSize: 9, Max: 10, OlderThanDays: 7}, StateOverLimitRecent},
	} {
		for _, why := range []Reason{ReasonTimeout, ReasonUnreadable} {
			f := c.f
			if f.judge(why); f.State != c.want || f.Reason != why {
				t.Errorf("%s, %s: %s %s", name, why, f.State, f.Reason)
			}
		}
	}
}

// endsAfter is a context whose time is up after it was asked n times.
type endsAfter struct {
	context.Context
	n int
}

func (e *endsAfter) Err() error {
	if e.n--; e.n < 0 {
		return context.DeadlineExceeded
	}
	return nil
}

func TestTheTimeRunsOut(t *testing.T) {
	dir := watched(t)
	spec := FolderSpec{ID: "logs", Path: dir, MaxMB: 100}
	if f := readFolder(&endsAfter{context.Background(), 0}, &fakeHost{}, spec, now); f.State != StateUnknown ||
		f.Reason != ReasonTimeout || f.Count != 0 {
		t.Fatalf("over before it began: %+v", f.Folder)
	}
	// The folder itself is read, with its 8 MiB, and then the time is up: below a limit of 100 MiB nothing is known, above
	// one of 5 the part that was read decides.
	f := readFolder(&endsAfter{context.Background(), 2}, &fakeHost{}, spec, now)
	if f.State != StateUnknown || f.Reason != ReasonTimeout || f.Size != 8*mib {
		t.Fatalf("after the first folder: %+v", f.Folder)
	}
	spec.MaxMB = 5
	if f := readFolder(&endsAfter{context.Background(), 2}, &fakeHost{}, spec, now); f.State != StateOverLimit ||
		f.Reason != ReasonTimeout {
		t.Fatalf("above the limit already: %+v", f.Folder)
	}
}

func TestAFolderThatCannotBeReadWhole(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder this account may not read")
	}
	dir := watched(t)
	closed := filepath.Join(dir, "site-one")
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755) })
	f := readFolder(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, MaxMB: 100}, now)
	if f.State != StateUnknown || f.Reason != ReasonUnreadable || f.Size != 9*mib {
		t.Fatalf("below the limit: %+v", f.Folder)
	}
	f = readFolder(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, MaxMB: 8}, now)
	if f.State != StateOverLimit || f.Reason != ReasonUnreadable {
		t.Fatalf("above it: %+v", f.Folder)
	}
}

// Why a folder is not measured, before anything in it is read. The path on the network does not exist here: that it is
// not called missing shows that nobody looked.
func TestFoldersThatAreNotRead(t *testing.T) {
	dir := watched(t)
	network := filepath.Join(filepath.Dir(dir), "share")
	h := &fakeHost{notLocal: []string{network}}
	for path, want := range map[string]Reason{
		filepath.Join(dir, "not-there"):         ReasonMissing,
		filepath.Join(dir, "dump.bin"):          ReasonMissing,
		filepath.Join(dir, "dump.bin", "below"): ReasonMissing,
		network:                                 ReasonNotLocal,
		filepath.Join(network, "logs"):          ReasonNotLocal,
	} {
		f := readFolder(context.Background(), h, FolderSpec{ID: "logs", Path: path, MaxMB: 1}, now)
		if f.State != StateUnknown || f.Reason != want || f.Size != 0 || f.Count != 0 {
			t.Errorf("%s: %+v, want %s", path, f.Folder, want)
		}
	}
}

// link makes one that the walk must not follow: a symbolic link, on Windows a junction, which needs no privilege.
func link(t *testing.T, to, at string) {
	t.Helper()
	if err := makeLink(to, at); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(at); err != nil || info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
		t.Fatalf("%s is no link: %v %v", at, info, err)
	}
}

func TestLinksAreNotFollowed(t *testing.T) {
	dir := watched(t)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	file(t, filepath.Join(elsewhere, "logs", "huge.log"), 500<<10, 1)
	link(t, elsewhere, filepath.Join(dir, "out"))
	link(t, dir, filepath.Join(dir, "site-one", "round")) // a circle
	f := readFolder(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: dir, MaxMB: 20}, now)
	if f.State != StateOK || f.Size != 12*mib || f.Count != 3 {
		t.Fatalf("with links inside: %+v", f.Folder)
	}
	for _, path := range []string{filepath.Join(dir, "out"), filepath.Join(dir, "out", "logs")} {
		f := readFolder(context.Background(), &fakeHost{}, FolderSpec{ID: "logs", Path: path, MaxMB: 20}, now)
		if f.State != StateUnknown || f.Reason != ReasonLink || f.Size != 0 {
			t.Errorf("through a link (%s): %+v", path, f.Folder)
		}
	}
}

func TestAnotherVolumeInsideIsNotEntered(t *testing.T) {
	dir := watched(t)
	h := &fakeHost{inside: map[string]bool{filepath.Join(dir, "site-two"): true}}
	f := readFolder(context.Background(), h, FolderSpec{ID: "logs", Path: dir, MaxMB: 20}, now)
	if f.State != StateOK || f.Size != 11*mib || f.Count != 2 {
		t.Fatalf("%+v", f.Folder)
	}
}

// What leaves the host names the folder as agent.yaml does and nothing in it; the command on the host names the
// subfolders, the largest first, and no file.
func TestNoNameFromTheHostLeavesIt(t *testing.T) {
	opt := Options{Folders: []FolderSpec{{ID: "web-logs", Name: "Web logs", Path: watched(t), MaxMB: 1}}}
	local := read(context.Background(), &fakeHost{}, opt, now)
	var names []string
	for _, s := range local.Folders[0].LargestSubfolders {
		names = append(names, s.Name)
	}
	if !slices.Equal(names, []string{".", "site-one", "site-two"}) {
		t.Fatalf("subfolders: %v", names)
	}
	onHost, _ := json.Marshal(local)
	sent, _ := json.Marshal(Read(context.Background(), opt, now))
	if !strings.Contains(string(onHost), "site-one") || !strings.Contains(string(sent), `"name":"Web logs"`) {
		t.Fatalf("on the host %s, sent %s", onHost, sent)
	}
	for _, name := range []string{"site-one", "site-two", "deep", "u_ex", "dump"} {
		if strings.Contains(string(sent), name) {
			t.Errorf("sent with %q: %s", name, sent)
		}
		if strings.HasPrefix(name, "u_ex") && strings.Contains(string(onHost), name) {
			t.Errorf("the command names a file: %s", onHost)
		}
	}
}

func TestVolumeStates(t *testing.T) {
	const gib = int64(1) << 30
	h := &fakeHost{volumes: []VolumeSpec{{ID: VolumeSystem, Path: "/"}, {ID: VolumeBoot, Path: "/boot"}},
		sizes: map[string][2]int64{"/": {20 * gib, 3 * gib}, "/boot": {gib / 2, 90 * mib}, "/srv": {4000 * gib, 4 * gib},
			"/odd": {0, 0}},
		notLocal: []string{"/share"}}
	opt := Options{Volumes: []VolumeSpec{
		{ID: "data", Path: "/srv"}, {ID: "data-own", Path: "/srv", LowMB: 1024}, {ID: "absent", Path: "/media/disk"},
		{ID: "share", Path: "/share"}, {ID: "odd", Path: "/odd"}},
		MinLow: map[string]int64{VolumeBoot: 100 * mib}}
	got := map[string]Volume{}
	for _, v := range read(context.Background(), h, opt, now).Volumes {
		got[v.ID] = v
	}
	for id, want := range map[string]Volume{
		"system":   {State: StateOK, Size: 20 * gib, Free: 3 * gib, Low: 2 * gib},      // a tenth
		"boot":     {State: StateLow, Size: gib / 2, Free: 90 * mib, Low: 100 * mib},   // not below what an install asks for
		"data":     {State: StateLow, Size: 4000 * gib, Free: 4 * gib, Low: 5 * gib},   // at most 5 GiB
		"data-own": {State: StateOK, Size: 4000 * gib, Free: 4 * gib, Low: 1024 * mib}, // as agent.yaml says
		"absent":   {State: StateUnknown, Reason: ReasonNotMounted},                    // not the space of /
		"share":    {State: StateUnknown, Reason: ReasonNotLocal},                      // not asked
		"odd":      {State: StateUnknown, Reason: ReasonUnreadable},
	} {
		v := got[id]
		want.ID, want.Path = id, v.Path
		if v != want {
			t.Errorf("%s: %+v, want %+v", id, v, want)
		}
	}
	if len(got) != 7 {
		t.Errorf("volumes: %v", got)
	}
}

// An entry with the id of a volume that is reported anyway only changes its threshold; where that volume is not there,
// it shows as not mounted.
func TestAnEntryForAnOwnVolume(t *testing.T) {
	h := &fakeHost{volumes: []VolumeSpec{{ID: VolumeSystem, Path: "/"}}, sizes: map[string][2]int64{"/": {100 << 30, 9 << 30}}}
	vols := read(context.Background(), h, Options{Volumes: []VolumeSpec{{ID: VolumeSystem, LowMB: 10 << 10}, {ID: VolumeBoot, LowMB: 50}}},
		now).Volumes
	if len(vols) != 2 || vols[0].State != StateLow || vols[0].Low != 10<<30 || vols[0].Path != "/" ||
		vols[1].ID != VolumeBoot || vols[1].State != StateUnknown || vols[1].Reason != ReasonNotMounted {
		t.Fatalf("%+v", vols)
	}
	if h.volumes[0].LowMB != 0 {
		t.Fatal("the entry changed the host's own list")
	}
}

// This machine: its system volume has a size, and an empty list is a list.
func TestThisHost(t *testing.T) {
	if !Supported() {
		t.Skip("not built for this system")
	}
	dir := t.TempDir()
	r := Read(context.Background(), Options{Folders: []FolderSpec{{ID: "empty", Path: dir, MaxMB: 1}}}, now)
	i := slices.IndexFunc(r.Volumes, func(v Volume) bool { return v.ID == VolumeSystem })
	if i < 0 || r.Volumes[i].State == StateUnknown && r.Volumes[i].Reason != ReasonNotLocal || len(r.Folders) != 1 {
		t.Fatalf("%+v", r)
	}
	raw, err := json.Marshal(Read(context.Background(), Options{}, now))
	if err != nil || !strings.Contains(string(raw), `"folders":[]`) {
		t.Fatalf("%s %v", raw, err)
	}
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the reading changed the folder")
	}
}

// An agent in a container on an appliance reports only the appliance's volumes mounted into it, not the container's
// own root (ADR-0271).
func TestOnlyTheEntriesVolumes(t *testing.T) {
	h := &fakeHost{volumes: []VolumeSpec{{ID: VolumeSystem, Path: "/"}},
		sizes: map[string][2]int64{"/": {10 << 30, 5 << 30}, "/host/volume1": {100 << 30, 4 << 30}}}
	opt := Options{Volumes: []VolumeSpec{{ID: "volume1", Path: "/host/volume1", LowMB: 8192}}, OnlyEntries: true}
	got := read(context.Background(), h, opt, now)
	if len(got.Volumes) != 1 || got.Volumes[0].ID != "volume1" || got.Volumes[0].State != StateLow {
		t.Fatalf("only the entries: %+v", got.Volumes)
	}
	if got.Volumes[0].Path != "/host/volume1" {
		t.Errorf("without a device root the path stays: %q", got.Volumes[0].Path)
	}
	// Below the device's root a volume is reported by the device's own path (ADR-0271); a path outside stays.
	opt.DeviceRoot = "/host"
	opt.Volumes = append(opt.Volumes, VolumeSpec{ID: "data", Path: "/hostdata"})
	h.sizes["/hostdata"] = [2]int64{100 << 30, 50 << 30}
	got = read(context.Background(), h, opt, now)
	if got.Volumes[0].Path != "/volume1" || got.Volumes[0].State != StateLow || got.Volumes[1].Path != "/hostdata" {
		t.Errorf("device paths: %+v", got.Volumes)
	}
	opt.OnlyEntries, opt.DeviceRoot, opt.Volumes = false, "", opt.Volumes[:1]
	if got := read(context.Background(), h, opt, now); len(got.Volumes) != 2 || got.Volumes[0].ID != VolumeSystem {
		t.Fatalf("with the host's own: %+v", got.Volumes)
	}
}
