package osv

import (
	"compress/gzip"
	"encoding/gob"
	"os"
	"path/filepath"
)

// IndexVersion changes whenever DB changes shape; an index of another version is rebuilt from the next download.
//
// 2: Affected.Upstream and Urgency (ADR-0120). 3: one gob message per package, and Affected.Versions without what the
// ranges cover (ADR-0287).
const IndexVersion = 3

// stored is the first message of the file: the index without its packages, and how many follow, each as a
// storedPackage. gob holds a whole message in memory, to write it as well as to read it: one message for the whole
// index took more memory than the index itself.
type stored struct {
	Version  int
	DB       *DB
	Packages int
}

type storedPackage struct {
	Name     string
	Affected []Affected
}

// Save writes the index next to path and renames it into place, so a reader never sees half a file.
func (db *DB) Save(path string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // gone after the rename; cleans up after a failure
	zw := gzip.NewWriter(tmp)
	if err := db.encode(gob.NewEncoder(zw)); err != nil {
		tmp.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (db *DB) encode(enc *gob.Encoder) error {
	head := *db
	head.Packages = nil
	if err := enc.Encode(stored{Version: IndexVersion, DB: &head, Packages: len(db.Packages)}); err != nil {
		return err
	}
	for name, affected := range db.Packages {
		if err := enc.Encode(storedPackage{Name: name, Affected: affected}); err != nil {
			return err
		}
	}
	return nil
}

// Load reads an index Save wrote. current is false when the file is of another index version: rebuild it.
func Load(path string) (db *DB, current bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, false, err
	}
	dec := gob.NewDecoder(zr)
	var s stored
	if err := dec.Decode(&s); err != nil {
		return nil, false, err
	}
	if s.Version != IndexVersion || s.DB == nil {
		return nil, false, nil
	}
	s.DB.Packages = make(map[string][]Affected)
	for range s.Packages {
		var p storedPackage
		if err := dec.Decode(&p); err != nil {
			return nil, false, err // also a file cut short
		}
		s.DB.Packages[p.Name] = p.Affected
	}
	return s.DB, true, nil
}
