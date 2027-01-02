package hub

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/wire"
)

// ADR-0291: the view names the machine as the agent reported it, says nothing when there is nothing, and keeps it when
// the view is cut, unless not even the policy fits.
func TestTheViewNamesTheHardware(t *testing.T) {
	server := facts.Hardware{Vendor: "Example Corp", Model: "Server 100", CPU: "Example CPU 6100", Memory: 64 << 30}
	f := newViewFixture(t)
	f.host(t, "web", nil, wire.PolicySummary{}, true)
	v := f.view(t, "web", f.now)
	if raw, err := json.Marshal(v); err != nil || strings.Contains(string(raw), "hardware") {
		t.Fatalf("nothing is known, err %v: %s", err, raw)
	}

	e, _ := f.srv.Reg.Get("web")
	e.Facts.Hardware = server
	v = f.srv.HostView(e, f.now)
	raw, err := json.Marshal(v.Device)
	want := `"hardware":{"vendor":"Example Corp","model":"Server 100","cpu":"Example CPU 6100","memory":68719476736}`
	if err != nil || !strings.Contains(string(raw), want) {
		t.Fatalf("err %v: %s", err, raw)
	}
	if got := reducedView(v).Device.Hardware; got != server {
		t.Fatalf("cut view: %+v", got)
	}
	if got := bareView(v).Device.Hardware; got != (facts.Hardware{}) {
		t.Fatalf("view with nothing but checked names: %+v", got)
	}
}
