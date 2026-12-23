package hub

import "github.com/psewar/vordr/internal/protocol"

// Roles of Home Assistant clients. The host's local policy has the last word anyway; the role limits what a taken-over
// Home Assistant could make the hub sign. Home Assistant, with its add-ons and custom integrations, is a large attack
// surface, so it gets only what it needs.
const (
	RoleObserve = "observe" // views only, no commands
	RoleOperate = "operate" // check, install, remove, agent update, investigate, control - the default
	RoleAdmin   = "admin"   // also reboot, the agent release for a new host and, where hub.yaml allows it, approving hosts
)

// AdminRoleForbids: the client's role does not allow the command. AdminUnknownRole: no such role.
const (
	AdminRoleForbids AdminCode = "role_forbids"
	AdminUnknownRole AdminCode = "unknown_role"
)

// ValidRole reports whether r names a role.
func ValidRole(r string) bool { return r == RoleObserve || r == RoleOperate || r == RoleAdmin }

// EffectiveRole is the role a client has: operate when none was set (clients admitted before roles existed).
func EffectiveRole(r string) string {
	if r == "" {
		return RoleOperate
	}
	return r
}

// RoleAllows reports whether a client with role may start verb.
func RoleAllows(role string, verb protocol.Verb) bool {
	switch EffectiveRole(role) {
	case RoleAdmin:
		return true
	case RoleOperate:
		// remove takes away only what the host itself finds unused (ADR-0228), so it needs no more than an install.
		// investigate changes nothing on the host and reads only what agent.yaml names (ADR-0252).
		// control touches only what agent.yaml names (ADR-0257).
		return verb == protocol.VerbControl || verb == protocol.VerbCheck || verb == protocol.VerbInstall || verb == protocol.VerbRemove ||
			verb == protocol.VerbAgentUpdate || verb == protocol.VerbInvestigate
	}
	return false
}

// RoleAllowsAgentDownload reports whether a client with role may fetch the agent release to install a new host
// (ADR-0167): admin only. The client sets up a host with it, which is more than any button on a known host does.
func RoleAllowsAgentDownload(role string) bool { return EffectiveRole(role) == RoleAdmin }

// RoleAllowsHostApproval reports whether a client with role may approve a waiting host where hub.yaml allows it
// (ADR-0192): admin only, as for the agent release that sets the host up.
func RoleAllowsHostApproval(role string) bool { return EffectiveRole(role) == RoleAdmin }

// RoleAllowsReleaseHold reports whether a client with role may hold a release a host offers only in another branch
// (ADR-0208): operate and admin, as for the install button. It decides about the host's updates and changes nothing on
// the host.
func RoleAllowsReleaseHold(role string) bool {
	r := EffectiveRole(role)
	return r == RoleOperate || r == RoleAdmin
}

// RoleAllowsKnownCall reports whether a client with role may mark a call that matched a rule as known (ADR-0259):
// operate and admin. It only changes the views; nothing of it reaches the host.
func RoleAllowsKnownCall(role string) bool {
	r := EffectiveRole(role)
	return r == RoleOperate || r == RoleAdmin
}

// RoleAllowsFindings reports whether a client with role may hand the hub the findings list of a host (ADR-0216):
// operate and admin. The list only changes the views; nothing of it reaches the host.
func RoleAllowsFindings(role string) bool {
	r := EffectiveRole(role)
	return r == RoleOperate || r == RoleAdmin
}

// SetRole gives a client a role.
func (r *ClientRegistry) SetRole(name, role string) AdminCode {
	if !ValidRole(role) {
		return AdminUnknownRole
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.clients[name]
	switch {
	case c == nil:
		return AdminUnknownNode
	case EffectiveRole(c.Role) == role:
		return AdminAlready
	}
	old := c.Role
	c.Role = role
	if err := r.save(); err != nil {
		c.Role = old
		return AdminStoreFailed
	}
	return AdminOK
}
