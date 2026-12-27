//go:build linux

package inventory

import (
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

// handTo gives dir to the owner of like, so that a command running as that owner (asOwner) can write into it.
func handTo(dir, like string) error {
	uid, gid, other, err := otherOwner(like)
	if err != nil || !other {
		return err
	}
	return os.Chown(dir, int(uid), int(gid))
}

// otherOwner: the owner of dir and dir's group, when a command for dir runs as that owner instead of as the agent -
// the agent runs as root, and dir belongs to someone else. asOwner and the check of who can change a location
// (runsAs, ADR-0282) both ask here, so that the check judges for the account the command then runs as.
func otherOwner(dir string) (uid, gid uint32, other bool, err error) {
	if dir == "" || os.Geteuid() != 0 {
		return 0, 0, false, nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return 0, 0, false, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return 0, 0, false, nil
	}
	return st.Uid, st.Gid, true, nil
}

// asOwner makes cmd run as the owner of dir when the agent runs as root and dir belongs to someone else, with that
// user's HOME (pip and npm keep caches there). It returns the environment for cmd.
func asOwner(cmd *exec.Cmd, dir string) ([]string, error) {
	env := os.Environ()
	uid, gid, other, err := otherOwner(dir)
	if err != nil {
		return nil, err
	}
	if !other {
		return env, nil
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil, err // an owner without an account: do not guess one
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	out := env[:0:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, "HOME=") && !strings.HasPrefix(kv, "USER=") && !strings.HasPrefix(kv, "LOGNAME=") {
			out = append(out, kv)
		}
	}
	return append(out, "HOME="+u.HomeDir, "USER="+u.Username, "LOGNAME="+u.Username), nil
}
