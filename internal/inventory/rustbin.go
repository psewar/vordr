package inventory

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"debug/pe"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// auditSection is the section cargo-auditable writes into a Rust program: its dependency tree, zlib-compressed JSON.
const auditSection = ".dep-v0"

// maxAuditSection bounds the section, compressed and uncompressed; a program with a thousand crates has under 100 kB.
const maxAuditSection = 8 << 20

type auditInfo struct {
	Packages []struct {
		Name         string `json:"name"`
		Version      string `json:"version"`
		Source       string `json:"source"` // crates.io, git, local, registry
		Kind         string `json:"kind"`   // runtime (default) or build
		Root         bool   `json:"root"`
		Dependencies []int  `json:"dependencies"`
	} `json:"packages"`
}

// readRust reads the crates of the Rust programs in a folder that were built with cargo-auditable (ADR-0245): a root
// crate from crates.io (cargo install) is direct, the crates it runs with carry it in Via. Build-time crates
// (proc-macros, build scripts) are not in the program and are left out, as are crates from git or a path, which
// OSV's crates.io data does not cover. Files without the section are passed over; nothing is run.
func readRust(loc *Location) {
	entries, err := os.ReadDir(loc.Path)
	if err != nil {
		loc.Code = CodeUnreadable
		return
	}
	c := newCollector(loc)
	for i, e := range entries {
		if i >= maxGoFiles {
			break
		}
		if !e.Type().IsRegular() {
			continue
		}
		raw, ok := auditData(filepath.Join(loc.Path, e.Name()))
		if !ok {
			continue
		}
		info, ok := parseAudit(raw)
		if !ok {
			loc.Skipped++
			continue
		}
		program := ""
		for _, p := range info.Packages {
			if p.Root {
				program = p.Name
			}
		}
		for _, p := range info.Packages {
			if p.Source != "crates.io" || p.Kind == "build" {
				continue
			}
			pkg := Package{Name: p.Name, Version: p.Version, Direct: p.Root}
			if !p.Root {
				pkg.Via = program
			}
			c.add(pkg)
		}
	}
}

// auditData returns the raw section of an ELF or PE file; ok is false for any other file or one without it.
func auditData(path string) ([]byte, bool) {
	f, err := openRegular(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return nil, false
	}
	var r io.Reader
	switch {
	case bytes.Equal(magic[:], []byte(elf.ELFMAG)):
		ef, err := elf.NewFile(f)
		if err != nil {
			return nil, false
		}
		s := ef.Section(auditSection)
		if s == nil || s.Type == elf.SHT_NOBITS || s.Size > maxAuditSection {
			return nil, false
		}
		r = s.Open()
	case magic[0] == 'M' && magic[1] == 'Z':
		pf, err := pe.NewFile(f)
		if err != nil {
			return nil, false
		}
		s := pf.Section(auditSection)
		if s == nil || s.Size > maxAuditSection {
			return nil, false
		}
		r = s.Open()
	default:
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxAuditSection))
	return raw, err == nil
}

func parseAudit(raw []byte) (auditInfo, bool) {
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return auditInfo{}, false
	}
	defer zr.Close()
	var info auditInfo
	if json.NewDecoder(io.LimitReader(zr, maxAuditSection)).Decode(&info) != nil {
		return auditInfo{}, false
	}
	return info, true
}

// isRustFolder: a folder with at least one program built with cargo-auditable among its first maxGoFiles files.
func isRustFolder(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for i, e := range entries {
		if i >= maxGoFiles {
			break
		}
		if e.Type().IsRegular() {
			if _, ok := auditData(filepath.Join(dir, e.Name())); ok {
				return true
			}
		}
	}
	return false
}
