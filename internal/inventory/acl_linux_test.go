//go:build linux

package inventory

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// aclEntry is one entry of an access control list as setACL writes it.
type aclEntry struct {
	tag, perm uint16
	id        uint32
}

const (
	aclUserObj = 0x01
	noID       = 0xffffffff
	rw         = 6
	ro         = 4
)

// setACL writes an access control list as the kernel keeps it. A file system that keeps none skips the test.
func setACL(t *testing.T, path, attr string, entries ...aclEntry) {
	t.Helper()
	raw := binary.LittleEndian.AppendUint32(nil, aclVersion)
	for _, e := range entries {
		raw = binary.LittleEndian.AppendUint16(raw, e.tag)
		raw = binary.LittleEndian.AppendUint16(raw, e.perm)
		raw = binary.LittleEndian.AppendUint32(raw, e.id)
	}
	err := syscall.Setxattr(path, attr, raw, 0)
	if errors.Is(err, syscall.ENOTSUP) {
		t.Skipf("%s keeps no access control lists", filepath.Dir(path))
	}
	if err != nil {
		t.Fatalf("%s on %s: %v", attr, path, err)
	}
}

// Where a group may write, the access control list says who that is (ADR-0282): with a list the group bits are only
// its mask. A named account or group that may write is someone else; one that may only read is not. A folder's
// default list counts for what the update creates there, and not for a folder above the location.
func TestAnAccessControlListIsRead(t *testing.T) {
	dir := t.TempDir()
	file, sub := filepath.Join(dir, "file"), filepath.Join(dir, "sub")
	write(t, file, "")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	gid := uint32(os.Getegid())
	me := account{uid: uint32(os.Geteuid()), group: gid, hasGroup: true} // the group of the files is its own
	list := func(named ...aclEntry) []aclEntry {
		out := []aclEntry{{aclUserObj, rw, noID}}
		for _, e := range named {
			if e.tag == aclUser {
				out = append(out, e)
			}
		}
		out = append(out, aclEntry{aclGroupObj, rw, noID})
		for _, e := range named {
			if e.tag == aclGroup {
				out = append(out, e)
			}
		}
		return append(out, aclEntry{aclMask, rw, noID}, aclEntry{aclOther, ro, noID})
	}
	for _, c := range []struct {
		name  string
		named []aclEntry
		why   string
	}{
		{"its own group alone", nil, ""},
		{"another account may read", []aclEntry{{aclUser, ro, 4242}}, ""},
		{"another account may write", []aclEntry{{aclUser, rw, 4242}}, "another account write (uid 4242)"},
		{"root may write", []aclEntry{{aclUser, rw, 0}}, ""},
		{"another group may write", []aclEntry{{aclGroup, rw, gid + 1}}, "a group write"},
		{"another group may read", []aclEntry{{aclGroup, ro, gid + 1}}, ""},
	} {
		setACL(t, file, aclAccess, list(c.named...)...)
		got := judge(t, file, me, inside)
		if (c.why == "") != (got == "") || !strings.Contains(got, c.why) {
			t.Errorf("%s: %q, want %q", c.name, got, c.why)
		}
	}
	// The same list that lets its group write, judged for an account whose own group is another one.
	setACL(t, file, aclAccess, list()...)
	if got := judge(t, file, account{uid: me.uid}, inside); !strings.Contains(got, "its group write") {
		t.Errorf("a group that is not the account's own: %q", got)
	}

	setACL(t, sub, aclDefault, list(aclEntry{aclUser, rw, 4242})...)
	if got := judge(t, sub, me, inside); !strings.Contains(got, "default access control list") {
		t.Errorf("a default list in the location: %q", got)
	}
	if got := judge(t, sub, me, above); got != "" {
		t.Errorf("a default list above the location: %q", got)
	}

	// The mask is the most a named account or a group gets: under a mask without the right to write, the entry that
	// names another account with it lets nobody write. What every account may do, no mask limits.
	masked := []aclEntry{{aclUserObj, rw, noID}, {aclUser, rw, 4242}, {aclGroupObj, rw, noID}, {aclMask, ro, noID},
		{aclOther, ro, noID}}
	setACL(t, file, aclAccess, masked...)
	if got := judge(t, file, me, inside); got != "" {
		t.Errorf("a list whose mask lets nobody write: %q", got)
	}
	setACL(t, sub, aclDefault, masked...)
	if got := judge(t, sub, me, inside); got != "" {
		t.Errorf("a default list whose mask lets nobody write: %q", got)
	}
	masked[len(masked)-1].perm = rw
	setACL(t, sub, aclDefault, masked...)
	if got := judge(t, sub, me, inside); !strings.Contains(got, "every account") {
		t.Errorf("a default list that lets every account write: %q", got)
	}
}
