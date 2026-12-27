package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A lock file is read whole only up to its bound (ADR-0280): one above it counts as not there, like its siblings that
// are read line by line. A file of any size in a folder another account writes to would otherwise be read into the
// agent's memory at every check.
func TestALockFileAboveItsBoundIsNotRead(t *testing.T) {
	const lock = `{"default": {"requests": {"version": "==2.32.0"}}}`
	path := filepath.Join(t.TempDir(), "Pipfile.lock")
	for _, c := range []struct {
		size int
		pins int
	}{{len(lock), 1}, {maxProjectFile, 1}, {maxProjectFile + 1, 0}} {
		// Spaces after the document: the file stays a valid lock, whatever its size.
		if err := os.WriteFile(path, []byte(lock+strings.Repeat(" ", c.size-len(lock))), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := pipfileLockPins(path); len(got) != c.pins {
			t.Errorf("%d bytes: %d pins, want %d", c.size, len(got), c.pins)
		}
	}
}
