//go:build !linux

package inventory

import (
	"os"
	"os/exec"
)

// asOwner: outside Linux the command runs as the agent. Under Windows that is LocalSystem, so a location is only
// updated when no other account can change what the update starts (ADR-0282); files it writes into a folder inherit
// the folder's permissions (design 11.4).
func asOwner(*exec.Cmd, string) ([]string, error) { return os.Environ(), nil }

// handTo: nothing to hand over where commands run as the agent.
func handTo(string, string) error { return nil }

// otherOwner: no command runs as another account than the agent's here.
func otherOwner(string) (uid, gid uint32, other bool, err error) { return 0, 0, false, nil }
