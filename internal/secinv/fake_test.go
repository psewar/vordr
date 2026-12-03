package secinv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"time"
)

// fakeSys is a made-up Windows host: files and folders by path, the uninstall list, services, loaded modules and
// winget's answer. It records every path that was opened or asked about, so that tests can tell what was read.
type fakeSys struct {
	env        map[string]string
	machine    map[string]string
	files      map[string]*fakeFile
	dirs       map[string]string
	unreadable map[string]bool
	products   []InstalledProduct
	services   []Service
	modules    []Module
	denied     int
	user       bool     // not elevated
	notFixed   []string // drives that are not fixed disks, "E:"
	winget     WingetList
	touched    []string
}

type fakeFile struct {
	path    string
	data    []byte
	version VersionInfo
	mod     time.Time
}

var fixedTime = time.Date(2026, 11, 2, 3, 4, 5, 0, time.UTC)

func newFake() *fakeSys {
	f := &fakeSys{
		env: map[string]string{"programfiles": `C:\Program Files`, "programfiles(x86)": `C:\Program Files (x86)`,
			"programdata": `C:\ProgramData`, "systemdrive": "C:", "systemroot": `C:\Windows`, "computername": "HOST-A"},
		machine: map[string]string{}, files: map[string]*fakeFile{}, dirs: map[string]string{},
		unreadable: map[string]bool{}, winget: WingetList{State: WingetOK, Packages: []WingetPackage{}},
	}
	f.dir(`C:\Windows\System32`)
	return f
}

func (f *fakeSys) dir(path string) {
	for p := cleanPath(path); p != ""; p = dirOf(p) {
		f.dirs[pathKey(p)] = p
	}
}

func (f *fakeSys) file(path, data string) *fakeFile {
	ff := &fakeFile{path: cleanPath(path), data: []byte(data), mod: fixedTime}
	f.files[pathKey(path)] = ff
	f.dir(dirOf(path))
	return ff
}

func (f *fakeSys) Getenv(name string) string     { return f.env[strings.ToLower(name)] }
func (f *fakeSys) MachineEnv(name string) string { return f.machine[name] }

func (f *fakeSys) ReadDir(dir string) ([]Entry, error) {
	f.touched = append(f.touched, dir)
	key := pathKey(dir)
	switch {
	case f.unreadable[key]:
		return nil, errors.New("access denied")
	case f.dirs[key] == "":
		return nil, &fs.PathError{Op: "readdir", Path: dir, Err: fs.ErrNotExist}
	}
	var out []Entry
	seen := map[string]bool{}
	for k, p := range f.dirs {
		if p != "" && pathKey(dirOf(p)) == key && k != key && !seen[k] {
			seen[k] = true
			out = append(out, Entry{Name: baseOf(p), Dir: true})
		}
	}
	for _, ff := range f.files {
		if pathKey(dirOf(ff.path)) == key {
			out = append(out, Entry{Name: baseOf(ff.path)})
		}
	}
	return out, nil
}

func (f *fakeSys) Stat(path string) (FileInfo, error) {
	f.touched = append(f.touched, path)
	if ff := f.files[pathKey(path)]; ff != nil {
		return FileInfo{Size: int64(len(ff.data)), Modified: ff.mod}, nil
	}
	if f.dirs[pathKey(path)] != "" {
		return FileInfo{Dir: true}, nil
	}
	return FileInfo{}, &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
}

func (f *fakeSys) Open(path string) (io.ReadCloser, error) {
	f.touched = append(f.touched, path)
	if ff := f.files[pathKey(path)]; ff != nil {
		return io.NopCloser(bytes.NewReader(ff.data)), nil
	}
	return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
}

func (f *fakeSys) FixedDrive(path string) bool {
	f.touched = append(f.touched, path)
	for _, d := range f.notFixed {
		if strings.HasPrefix(strings.ToLower(path), strings.ToLower(d)) {
			return false
		}
	}
	return true
}

func (f *fakeSys) FileVersion(path string) VersionInfo {
	f.touched = append(f.touched, path)
	if ff := f.files[pathKey(path)]; ff != nil {
		return ff.version
	}
	return VersionInfo{}
}

func (f *fakeSys) Products() []InstalledProduct        { return f.products }
func (f *fakeSys) Services() []Service                 { return f.services }
func (f *fakeSys) Modules() ([]Module, int)            { return f.modules, f.denied }
func (f *fakeSys) Elevated() bool                      { return !f.user }
func (f *fakeSys) Winget(_ context.Context) WingetList { return f.winget }
func (f *fakeSys) product(name, version, location string) {
	f.products = append(f.products, InstalledProduct{Name: name, Version: version, Location: location,
		Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` + strings.ReplaceAll(name, " ", "")})
}
