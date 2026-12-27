package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/wire"
)

// installableIDLen: hex digits of an InstallableID. It tells one set from the next at the same host, nothing is
// decided or trusted on it, so it is short enough to read.
const installableIDLen = 8

// target is one thing an install button would take: what it is, and the version (or build) it would move to.
type target struct{ name, to string }

// installableID names a set of targets (ADR-0274): the same for the same set in any order, another one as soon as a
// target joins, leaves or moves to another version. The installed versions are not part of it, so a skipped target
// stays skipped after a step back. Empty for no targets: there is nothing to name.
func installableID(targets []target) string {
	if len(targets) == 0 {
		return ""
	}
	lines := make([]string, 0, len(targets))
	for _, t := range targets {
		// Quoted: a name or version that holds the separator cannot pass for another set.
		lines = append(lines, strconv.Quote(t.name)+" "+strconv.Quote(t.to))
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])[:installableIDLen]
}

// systemTargets: the pending updates installableCount counts, by the same rules, from the whole report - the view
// carries only the first MaxPackages.
func systemTargets(c wire.Capabilities, sources []source.Report) []target {
	var takes func(src string, p source.Package) bool
	switch {
	case c.Install && c.DefaultScope == string(protocol.ScopeAll):
		takes = func(_ string, p source.Package) bool { return !p.KeptBack }
	case c.Install && c.DefaultScope == string(protocol.ScopePrograms):
		takes = func(src string, p source.Package) bool { return src == source.Winget && !p.KeptBack }
	case c.Install && c.DefaultScope == string(protocol.ScopeSecurity), c.InstallSecurity:
		takes = func(_ string, p source.Package) bool { return p.Security }
	default:
		return nil
	}
	var out []target
	for _, s := range sources {
		for _, p := range s.Packages {
			if takes(s.Source, p) {
				out = append(out, target{p.Name, p.To})
			}
		}
	}
	return out
}
