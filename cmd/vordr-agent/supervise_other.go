//go:build !linux

package main

import (
	"fmt"
	"os"
)

// supervise runs the agent in a container on Linux only (ADR-0273).
func supervise([]string) int {
	fmt.Fprintln(os.Stderr, "supervise runs the agent in a Linux container; here the service manager runs it")
	return 2
}
