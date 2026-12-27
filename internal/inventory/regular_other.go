//go:build !windows

package inventory

import "syscall"

// openNoWait: the open of a pipe nobody writes to returns at once instead of waiting for a writer, and a terminal
// does not become the agent's own. It changes nothing for a regular file.
const openNoWait = syscall.O_NONBLOCK | syscall.O_NOCTTY
