//go:build linux

package inventory

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// The access control lists of an entry as Linux keeps them, in extended attributes (acl(5)).
const (
	aclAccess  = "system.posix_acl_access"  // who may do what with the entry
	aclDefault = "system.posix_acl_default" // a folder: what new entries in it take over
)

// A list is a version number and entries of eight bytes: a tag, the permissions and, for a named user or group, its
// id (posix_acl_xattr.h).
const (
	aclVersion  = 2
	aclUser     = 0x02 // a named user
	aclGroupObj = 0x04 // the group the entry belongs to
	aclGroup    = 0x08 // a named group
	aclMask     = 0x10 // the most a named user, the group or a named group gets
	aclOther    = 0x20 // every other account
	aclWrite    = 0x2
)

// aclLets reads the access control list attr of path and says whom it lets write besides a, root and a's own group;
// group is the group the entry belongs to. listed: the entry has such a list, and why is the whole answer to who may
// write through it ("": nobody else).
func aclLets(path, attr string, a account, group uint32) (why string, listed bool) {
	list := "has an access control list"
	if attr == aclDefault {
		list = "has a default access control list, which new entries take over,"
	}
	// Whether an entry has a list only reading it says: ENODATA for none, ENOTSUP on a file system that keeps none.
	size, err := syscall.Getxattr(path, attr, nil)
	if errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.ENOTSUP) || (err == nil && size == 0) {
		return "", false
	}
	raw := make([]byte, max(size, 0))
	if err == nil {
		size, err = syscall.Getxattr(path, attr, raw)
	}
	if err != nil {
		return list + " that cannot be read: " + err.Error(), true
	}
	raw = raw[:size]
	if len(raw) < 4 || (len(raw)-4)%8 != 0 || binary.LittleEndian.Uint32(raw) != aclVersion {
		return list + " that the agent cannot read", true
	}
	raw = raw[4:]
	mask := uint16(aclWrite) // a list without a mask limits nothing
	for i := 0; i < len(raw); i += 8 {
		if binary.LittleEndian.Uint16(raw[i:]) == aclMask {
			mask = binary.LittleEndian.Uint16(raw[i+2:])
		}
	}
	for i := 0; i < len(raw); i += 8 {
		tag, perm := binary.LittleEndian.Uint16(raw[i:]), binary.LittleEndian.Uint16(raw[i+2:])
		id := binary.LittleEndian.Uint32(raw[i+4:])
		switch {
		case tag == aclOther && perm&aclWrite != 0:
			return list + " that lets every account write", true
		case perm&mask&aclWrite == 0:
		case tag == aclUser && id != 0 && id != a.uid:
			return fmt.Sprintf("%s that lets another account write (uid %d)", list, id), true
		case tag == aclGroupObj && !a.own(group):
			return fmt.Sprintf("%s that lets its group write (gid %d)", list, group), true
		case tag == aclGroup && !a.own(id):
			return fmt.Sprintf("%s that lets a group write (gid %d)", list, id), true
		}
	}
	return "", true
}
