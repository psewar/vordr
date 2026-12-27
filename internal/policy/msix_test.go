package policy

import (
	"slices"
	"testing"
)

// The switch for MSIX updates in the user's session (ADR-0276) is off unless agent.yaml sets it, and only Windows has it.
func TestMSIXInUserSession(t *testing.T) {
	defer func(was string) { goos = was }(goos)
	for _, c := range []struct {
		system, line string
		on           bool
		issues       int
	}{
		{"windows", "", false, 0},
		{"windows", "  msix_in_user_session: true\n", true, 0},
		{"linux", "  msix_in_user_session: true\n", true, 1},
	} {
		goos = c.system
		cfg, issues := Parse([]byte("install:\n  allowed_scopes: [all]\n  default_scope: all\n" + c.line))
		issues = slices.DeleteFunc(issues, func(i Issue) bool { return i.Field != "install.msix_in_user_session" })
		if cfg.Install.MSIXInUserSession != c.on || len(issues) != c.issues {
			t.Errorf("%s %q: on %v, issues %v", c.system, c.line, cfg.Install.MSIXInUserSession, issues)
		}
	}
}
