//go:build !windows

package secinv

// Local: the inventory reads Windows hosts only (ADR-0215); elsewhere there is none.
func Local() (System, bool) { return nil, false }
