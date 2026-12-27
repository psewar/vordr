//go:build !linux && !windows

package inventory

// The agent is built for Linux and Windows. Elsewhere the permission bits are judged, and no access control list
// is read.
const (
	aclAccess  = ""
	aclDefault = ""
)

func aclLets(string, string, account, uint32) (why string, listed bool) { return "", false }
