package inventory

import (
	"archive/zip"
	"debug/buildinfo"
	"errors"
	"io"
	"os"
)

var (
	errNotRegular = errors.New("not a regular file")
	errTooLarge   = errors.New("larger than its bound")
)

// openRegular opens path for reading if it is a regular file, and never waits for it (ADR-0280). The agent reads
// folders that other accounts write to. A named pipe left where a package's metadata belongs would hold a plain open
// until someone writes to it, and with it the agent's check, which holds the run lock; a device would answer whatever
// it likes. A link is followed as before: what counts is what the open file is.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|openNoWait, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// readRegular reads a regular file of at most max bytes whole. A larger one is an error, not a text cut short.
func readRegular(path string, max int64) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errTooLarge
	}
	return raw, nil
}

// buildInfo reads the build information of a Go program that is a regular file (openRegular).
func buildInfo(path string) (*buildinfo.BuildInfo, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return buildinfo.Read(f)
}

// openArchive opens a zip archive that is a regular file (openRegular); done ends the read.
func openArchive(path string) (zr *zip.Reader, done func(), err error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err == nil {
		zr, err = zip.NewReader(f, st.Size())
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return zr, func() { _ = f.Close() }, nil
}
