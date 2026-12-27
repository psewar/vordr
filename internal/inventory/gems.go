package inventory

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// readGems reads the gems installed in a gem home (GEM_HOME, a Bundler path) from their specifications, the Ruby files
// RubyGems writes for each installed gem (ADR-0246): specifications/*.gemspec, and specifications/default for the
// gems that came with Ruby. A gem no other installed gem depends on is direct; default gems are not. Nothing is run:
// the files are read as text, never evaluated.
func readGems(loc *Location) {
	specs := filepath.Join(loc.Path, "specifications")
	type gem struct {
		name, version string
		builtin       bool
	}
	var gems []gem
	required := map[string]bool{}
	readable := false
	for _, sub := range []struct {
		dir     string
		builtin bool
	}{{specs, false}, {filepath.Join(specs, "default"), true}} {
		files, err := filepath.Glob(filepath.Join(sub.dir, "*.gemspec")) // the pattern is fixed and valid
		if err != nil {
			continue
		}
		if _, err := os.ReadDir(sub.dir); err == nil {
			readable = true
		}
		for _, f := range files {
			name, version, deps, ok := readGemspec(f)
			if !ok {
				loc.Skipped++
				continue
			}
			for _, d := range deps {
				required[d] = true
			}
			gems = append(gems, gem{name, version, sub.builtin})
		}
	}
	if !readable {
		loc.Code = CodeUnreadable
		return
	}
	c := newCollector(loc)
	for _, g := range gems {
		c.add(Package{Name: g.name, Version: g.version, Direct: !g.builtin && !required[g.name]})
	}
}

var (
	gemspecName    = regexp.MustCompile(`^\s*s\.name\s*=\s*"([^"]*)"`)
	gemspecVersion = regexp.MustCompile(`^\s*s\.version\s*=\s*"([^"]*)"`)
	gemspecDep     = regexp.MustCompile(`^\s*s\.add_(?:runtime_)?dependency\(\s*%q<([^>]+)>`)
)

// readGemspec takes name, version and runtime dependencies from the lines Gem::Specification#to_ruby writes.
func readGemspec(path string) (name, version string, deps []string, ok bool) {
	f, err := openRegular(path)
	if err != nil {
		return "", "", nil, false
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, maxManifest))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		if m := gemspecName.FindStringSubmatch(line); m != nil && name == "" {
			name = m[1]
		} else if m := gemspecVersion.FindStringSubmatch(line); m != nil && version == "" {
			version = m[1]
		} else if m := gemspecDep.FindStringSubmatch(line); m != nil {
			deps = append(deps, m[1])
		}
	}
	return name, version, deps, name != "" && version != ""
}

// gemHomes: dir itself when it is a gem home, else the gem homes of a Bundler project in it (vendor/bundle/ruby/*).
func gemHomes(dir string) []string {
	if isGemHome(dir) {
		return []string{dir}
	}
	var out []string
	m, _ := filepath.Glob(filepath.Join(dir, "vendor", "bundle", "ruby", "*")) // the pattern is fixed and valid
	for _, home := range m {
		if isGemHome(home) {
			out = append(out, home)
		}
	}
	return out
}

// isGemHome: a folder with a specifications folder that holds at least one gemspec.
func isGemHome(dir string) bool {
	m, _ := filepath.Glob(filepath.Join(dir, "specifications", "*.gemspec"))
	if len(m) == 0 {
		m, _ = filepath.Glob(filepath.Join(dir, "specifications", "default", "*.gemspec"))
	}
	return len(m) > 0
}
