//go:build !windows

package winevents

// newVerifier is nil: only Windows can check the signature of a PowerShell script.
func newVerifier() verifier { return nil }
