package software

import (
	"slices"
	"testing"
)

func TestNamed(t *testing.T) {
	dns := Entry{Name: "dns", Description: "DNS Resolver", State: StateRunning, Start: StartAuto}
	dhcp4 := Entry{Name: "dhcp4", State: StateRunning, Start: StartAuto}
	proxy := Entry{Name: "proxy", Description: "Load Balancer", State: StateStopped}
	got := Named([]Entry{dns, dhcp4, proxy}, []string{"dhcp*", "load balancer", "vpn", "radius*"})
	want := []Entry{dhcp4, proxy, {Name: "vpn", State: StateMissing, Start: StartUnknown}}
	if !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
}
