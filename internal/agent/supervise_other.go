//go:build !linux

package agent

// The supervisor runs on Linux only, in a container (ADR-0273); elsewhere no agent runs under it.

// Supervised: never outside Linux.
func Supervised() bool { return false }

// AskSupervisorToRestart: there is no supervisor to ask.
func AskSupervisorToRestart() (bool, error) { return false, nil }
