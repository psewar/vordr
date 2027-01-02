package target

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/software"
)

func listServices(t *testing.T, f *sshFake, answer string) ([]software.Entry, Result) {
	t.Helper()
	path := filepath.Join(f.dir, "services")
	write(t, path, answer, 0o644)
	t.Setenv("FAKE_SERVICES", path)
	return f.driver().(ServiceLister).Services(context.Background())
}

func TestPfsenseServices(t *testing.T) {
	f := newSSHFake(t)
	got, res := listServices(t, f, "answered_at=1300\nservices_checked_at=1000\nservices_count=3\n"+
		"service=dns running auto DNS Resolver\nservice=proxy stopped unknown Load Balancer\nservice=openvpn-server1 stopped auto \n")
	want := []software.Entry{
		{Name: "dns", Description: "DNS Resolver", State: software.StateRunning, Start: software.StartAuto},
		{Name: "proxy", Description: "Load Balancer", State: software.StateStopped, Start: software.StartUnknown},
		{Name: "openvpn-server1", State: software.StateStopped, Start: software.StartAuto},
	}
	if !res.OK() || !slices.Equal(got, want) {
		t.Fatalf("%+v %+v", res, got)
	}
	if got, res = listServices(t, f, "answered_at=1300\nservices_checked_at=1000\nservices_count=0\n"); !res.OK() || len(got) != 0 {
		t.Fatalf("a firewall that lists none: %+v %+v", res, got)
	}
}

// What is no complete and recent list is refused: it must not pass for a firewall without services (ADR-0290).
func TestPfsenseServicesRefusesWhatIsNoList(t *testing.T) {
	f := newSSHFake(t)
	const head = "answered_at=1300\nservices_checked_at=1000\n"
	for answer, want := range map[string]string{
		"answered_at=1300\nservices_checked_at=never\n":                  "not listed the services yet",
		"answered_at=1300\n":                                             "names no time",
		"services_checked_at=1000\nservices_count=0\n":                   "names no time",
		"answered_at=1901\nservices_checked_at=1000\nservices_count=0\n": "older than 15m0s",
		head + "services_error=255\n":                                    "php ended 255",
		head:                                                             `counts "" services but names 0`,
		head + "services_count=2\nservice=dns running auto DNS\n":        `counts "2" services but names 1`,
		head + "services_count=1\nservice=dns running\n":                 "service line 1 is not",
		head + "services_count=1\nservice=dns resting auto DNS\n":        "a state the root job does not write",
		head + "services_count=1\nservice=dns running sometimes DNS\n":   "a start the root job does not write",
	} {
		if got, res := listServices(t, f, answer); res.OK() || got != nil || !strings.Contains(res.Detail, want) {
			t.Errorf("%q: %+v %+v, want %q", answer, res, got, want)
		}
	}
	t.Setenv("FAKE_SSH", "refuse") // as a forced command that does not know the call
	if got, res := listServices(t, f, head+"services_count=0\n"); res.OK() || got != nil {
		t.Errorf("an older forced command: %+v %+v", res, got)
	}
}
