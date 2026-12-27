package inventory

import (
	"encoding/json"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/psewar/vordr/internal/versions"
)

// maxDepsJSON bounds one *.deps.json; a large application's has a few MB.
const maxDepsJSON = 32 << 20

// depsJSON is what the agent reads of a .NET application's *.deps.json: the libraries it was built with ("package"
// ones came from NuGet, "project" ones are its own) and, per target, what each library depends on.
type depsJSON struct {
	Targets   map[string]map[string]depsTarget `json:"targets"`
	Libraries map[string]struct {
		Type string `json:"type"`
	} `json:"libraries"`
}

type depsTarget struct {
	Dependencies map[string]string `json:"dependencies"`
}

// readDotnet reads the NuGet packages of a .NET application folder from its *.deps.json files (ADR-0243). Direct: a
// package one of the application's own projects names; the others carry the direct package they came with in Via.
// Nothing is restored, built or run.
func readDotnet(loc *Location) {
	files, _ := filepath.Glob(filepath.Join(loc.Path, "*.deps.json")) // the pattern is fixed and valid
	if len(files) == 0 {
		loc.Code = CodeUnreadable
		return
	}
	c := newCollector(loc)
	for _, f := range files {
		d, ok := readDepsJSON(f)
		if !ok {
			loc.Code = CodeUnreadable
			continue
		}
		for _, p := range d.packages() {
			c.add(p)
		}
	}
}

func readDepsJSON(path string) (depsJSON, bool) {
	f, err := openRegular(path)
	if err != nil {
		return depsJSON{}, false
	}
	defer f.Close()
	var d depsJSON
	if json.NewDecoder(io.LimitReader(f, maxDepsJSON)).Decode(&d) != nil {
		return depsJSON{}, false
	}
	return d, true
}

// packages lists the "package" libraries, keyed in deps.json as "<id>/<version>".
func (d depsJSON) packages() []Package {
	deps := map[string][]string{} // "<id>/<version>" -> the same keys of what it depends on, over every target
	for _, target := range d.Targets {
		for key, t := range target {
			for id, version := range t.Dependencies {
				deps[key] = append(deps[key], id+"/"+version)
			}
		}
	}
	isPackage := func(key string) bool {
		lib, ok := d.Libraries[key]
		return ok && strings.EqualFold(lib.Type, "package")
	}
	var direct []string
	for key, lib := range d.Libraries {
		if strings.EqualFold(lib.Type, "project") {
			for _, dep := range deps[key] {
				if isPackage(dep) {
					direct = append(direct, dep)
				}
			}
		}
	}
	slices.Sort(direct)
	via := map[string]string{}
	for _, top := range direct {
		via[top] = ""
	}
	for _, top := range direct { // breadth first, so a package gets the first direct one it is reached from
		queue := []string{top}
		for len(queue) > 0 {
			key := queue[0]
			queue = queue[1:]
			for _, dep := range deps[key] {
				if _, seen := via[dep]; !seen && isPackage(dep) {
					via[dep] = nameOf(top)
					queue = append(queue, dep)
				}
			}
		}
	}
	var out []Package
	for key := range d.Libraries {
		if !isPackage(key) {
			continue
		}
		name, version, ok := strings.Cut(key, "/")
		if !ok {
			continue
		}
		v, reached := via[key]
		out = append(out, Package{Name: name, Version: version, Direct: reached && v == "", Via: v})
	}
	return out
}

func nameOf(key string) string {
	name, _, _ := strings.Cut(key, "/")
	return name
}

// isDotnetApp: a folder with a *.deps.json is a .NET application (or several published into one folder).
func isDotnetApp(dir string) bool {
	m, _ := filepath.Glob(filepath.Join(dir, "*.deps.json"))
	return len(m) > 0
}

// EcosystemOf: the ecosystem of a location kind.
func EcosystemOf(kind string) versions.Ecosystem {
	switch kind {
	case KindNpmGlobal, KindNpmDir:
		return versions.Npm
	case KindDotnetApp:
		return versions.NuGet
	case KindGoBinaries:
		return versions.Go
	case KindRustBinaries:
		return versions.CratesIO
	case KindGemHome:
		return versions.RubyGems
	case KindJavaArchives:
		return versions.Maven
	case KindContainer:
		return versions.OCI
	}
	return versions.PyPI
}
