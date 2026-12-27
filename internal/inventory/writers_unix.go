//go:build !windows

package inventory

import (
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// account is the account a command for a location runs as.
type account struct {
	uid  uint32
	name string // "" when the account database does not know it
	// group: its own group - its primary group, named like the account. That is the test by which a system lets a
	// group write by default (user private groups); a right of this group to write counts as the account's own, a
	// right of any other group does not. Whom the administrator added to that group is the administrator's decision.
	group    uint32
	hasGroup bool
}

func (a account) String() string {
	if a.name == "" {
		return "uid " + strconv.FormatUint(uint64(a.uid), 10)
	}
	return a.name
}

// runsAs: the account a command for dir runs as - the agent's own, or the owner of dir where asOwner hands the
// command to that owner.
func runsAs(dir string) (account, error) {
	a := account{uid: uint32(os.Geteuid())}
	uid, _, other, err := otherOwner(dir)
	if err != nil {
		return a, err
	}
	if other {
		a.uid = uid
	}
	// The account database has no question "is there such an account" apart from the lookup itself. Without an entry
	// the account has no name and no group of its own; then no group's right to write is taken as its own.
	u, err := user.LookupId(strconv.FormatUint(uint64(a.uid), 10))
	if err != nil {
		return a, nil
	}
	a.name = u.Username
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if g, gerr := user.LookupGroupId(u.Gid); err == nil && gerr == nil && g.Name == u.Username {
		a.group, a.hasGroup = uint32(gid), true
	}
	return a, nil
}

func (a account) own(gid uint32) bool { return a.hasGroup && gid == a.group }

// othersChange says why an account other than a, and other than root, can change the entry at path; "" when none
// can. It reads the owner, the permission bits and, where a group may write, the access control list (aclLets): with
// such a list the group bits are its mask, and who may write is in the list.
//
//   - The entry belongs to a or to root. A link has no permissions of its own; who can replace it, its folder says.
//   - Nobody else may write: not every account, and no group but a's own.
//   - A folder of a location has no default list that would let others write what the update creates there.
//   - A folder above may let others write if it is sticky, like /tmp: they can add entries there, and cannot put
//     another one in the place of an entry that is not theirs.
func othersChange(path string, info fs.FileInfo, a account, p part) string {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "cannot be judged: no owner known"
	}
	if st.Uid != 0 && st.Uid != a.uid {
		return fmt.Sprintf("belongs to another account (uid %d)", st.Uid)
	}
	mode := info.Mode()
	if mode&fs.ModeSymlink != 0 || (p == above && mode&fs.ModeSticky != 0) {
		return ""
	}
	perm := mode.Perm()
	if perm&0o002 != 0 {
		return fmt.Sprintf("can be written by every account (mode %04o)", perm)
	}
	if perm&0o020 != 0 {
		why, listed := aclLets(path, aclAccess, a, st.Gid)
		switch {
		case why != "":
			return why
		case !listed && !a.own(st.Gid):
			return fmt.Sprintf("can be written by its group (gid %d, mode %04o)", st.Gid, perm)
		}
	}
	if p == inside && mode.IsDir() {
		if why, _ := aclLets(path, aclDefault, a, st.Gid); why != "" {
			return why
		}
	}
	return ""
}
