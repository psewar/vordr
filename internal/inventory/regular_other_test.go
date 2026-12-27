//go:build !windows

package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func pipe(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

// within runs read and fails the test when it has not returned in time: a read that waits for a pipe's writer never
// returns.
func within(t *testing.T, read func() Location) Location {
	t.Helper()
	done := make(chan Location, 1)
	go func() { done <- read() }()
	select {
	case loc := <-done:
		return loc
	case <-time.After(10 * time.Second):
		t.Fatal("the read waits for someone to write to a pipe")
		return Location{}
	}
}

// A pipe where a package's metadata belongs holds no read (ADR-0280): the entry counts as skipped, and the packages
// beside it are read. Any account that may write to a folder the agent reads could otherwise stop the host's checks,
// installs and reboots, which wait for the same lock.
func TestAPipeWhereMetadataBelongsHoldsNoRead(t *testing.T) {
	venv := filepath.Join(t.TempDir(), "venv")
	write(t, filepath.Join(venv, "pyvenv.cfg"), "home = /usr/bin\n")
	site := filepath.Join(venv, "lib", "python3.11", "site-packages")
	distInfo(t, site, "requests", "2.31.0")
	pipe(t, filepath.Join(site, "trap.egg-info"))
	pipe(t, filepath.Join(site, "held-1.0.dist-info", "METADATA"))
	loc := within(t, func() Location { return read("venv-x", KindVenv, venv) })
	if got := pkgs(loc); !slices.Equal(got, []string{"requests@2.31.0!"}) || loc.Skipped != 2 || loc.Code != "" {
		t.Errorf("got %v (skipped %d, code %q)", got, loc.Skipped, loc.Code)
	}

	nm := filepath.Join(t.TempDir(), "node_modules")
	npmPkg(t, filepath.Join(nm, "debug"), "debug", "4.4.2")
	pipe(t, filepath.Join(nm, "trap", "package.json"))
	loc = within(t, func() Location { return read("npm-global", KindNpmGlobal, nm) })
	if got := pkgs(loc); !slices.Equal(got, []string{"debug@4.4.2!"}) {
		t.Errorf("got %v (skipped %d, code %q)", got, loc.Skipped, loc.Code)
	}
}

// openRegular takes a regular file, also through a link, and refuses everything else without waiting: a pipe, a link
// to one, a folder, a device. readRegular refuses a file above its bound instead of cutting it.
func TestOnlyARegularFileIsOpened(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	write(t, file, "content")
	pipe(t, filepath.Join(dir, "pipe"))
	for name, target := range map[string]string{"to-file": file, "to-pipe": filepath.Join(dir, "pipe")} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		path string
		want error
	}{
		{file, nil}, {filepath.Join(dir, "to-file"), nil},
		{filepath.Join(dir, "pipe"), errNotRegular}, {filepath.Join(dir, "to-pipe"), errNotRegular},
		{dir, errNotRegular}, {os.DevNull, errNotRegular},
		{filepath.Join(dir, "missing"), os.ErrNotExist},
	} {
		got := make(chan error, 1)
		go func() {
			f, err := openRegular(c.path)
			if err == nil {
				_ = f.Close()
			}
			got <- err
		}()
		select {
		case err := <-got:
			if !errors.Is(err, c.want) {
				t.Errorf("%s: %v, want %v", c.path, err, c.want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the open waits", c.path)
		}
	}
	if raw, err := readRegular(file, 7); err != nil || string(raw) != "content" {
		t.Errorf("at its bound: %q, %v", raw, err)
	}
	if _, err := readRegular(file, 6); !errors.Is(err, errTooLarge) {
		t.Errorf("above its bound: %v", err)
	}
}
