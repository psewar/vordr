package inventory

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// maxGoFiles bounds the files of one folder the agent looks into for build information; /usr/local/bin has dozens.
const maxGoFiles = 2000

// goStdlib is the module OSV writes the advisories of the Go toolchain's standard library under.
const goStdlib = "stdlib"

// readGo reads the modules Go programs in a folder were built with, from the build information the toolchain embeds
// in every binary (ADR-0244): the program's own module is direct, its dependencies and the standard library it was
// built with carry the program's module in Via. A replaced module counts as its replacement. Nothing is run.
func readGo(loc *Location) {
	entries, err := os.ReadDir(loc.Path)
	if err != nil {
		loc.Code = CodeUnreadable
		return
	}
	c := newCollector(loc)
	seen := 0
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if seen++; seen > maxGoFiles {
			break
		}
		info, err := buildInfo(filepath.Join(loc.Path, e.Name()))
		if err != nil {
			continue // not a Go program: most files of a bin folder
		}
		program := info.Main.Path
		if v, ok := goVersion(info.Main.Version); ok && program != "" {
			c.add(Package{Name: program, Version: v, Direct: true})
		}
		if v, ok := goToolchain(info.GoVersion); ok {
			c.add(Package{Name: goStdlib, Version: v, Via: program})
		}
		for _, d := range info.Deps {
			if d.Replace != nil {
				d = d.Replace
			}
			if v, ok := goVersion(d.Version); ok {
				c.add(Package{Name: d.Path, Version: v, Via: program})
			} else {
				loc.Skipped++ // a local replacement (../lib) has no version OSV knows
			}
		}
	}
}

// goVersion: a module version as OSV writes it, without the "v"; "(devel)", an empty one and the like are none.
func goVersion(v string) (string, bool) {
	if !strings.HasPrefix(v, "v") || len(v) < 6 {
		return "", false
	}
	return v[1:], true
}

var goRelease = regexp.MustCompile(`^go([0-9]+)\.([0-9]+)(?:\.([0-9]+))?$`)

// goToolchain: the release of the toolchain a program was built with as OSV writes stdlib's versions, "go1.22" as
// 1.22.0; a pre-release (go1.23rc1) or a toolchain built from source is none.
func goToolchain(v string) (string, bool) {
	v, _, _ = strings.Cut(v, " ") // "go1.22.4 X:boringcrypto"
	m := goRelease.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	patch := m[3]
	if patch == "" {
		patch = "0"
	}
	return m[1] + "." + m[2] + "." + patch, true
}

// isGoFolder: a folder with at least one Go program in its first maxGoFiles files.
func isGoFolder(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for i, e := range entries {
		if i >= maxGoFiles {
			break
		}
		if e.Type().IsRegular() {
			if _, err := buildInfo(filepath.Join(dir, e.Name())); err == nil {
				return true
			}
		}
	}
	return false
}
