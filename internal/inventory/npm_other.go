//go:build !windows

package inventory

import "os/exec"

// npmMissing: what a refused update says when there is no npm.
const npmMissing = "npm not found"

// npmCommand: npm on the search path of the agent's service. ADR-0282 judges the file found.
func npmCommand() (string, []string, bool) {
	p, err := exec.LookPath("npm")
	return p, nil, err == nil
}
