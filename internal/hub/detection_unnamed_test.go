package hub

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/detection"
)

func unnamedRule(n int, category, detect string) string {
	return fmt.Sprintf("title: Synthetic\nid: 00000000-0000-4000-8000-%012d\nstatus: test\nlevel: high\n"+
		"logsource: {product: windows, category: %s}\ndetection:\n%s", n, category, detect)
}

// A rule on Data matches the classic PowerShell log, and the match keeps the values it looked at under the names the
// event has them.
func TestAMatchShowsTheValuesWithoutAName(t *testing.T) {
	rules := t.TempDir()
	for name, rule := range map[string]string{
		"400.yml": unnamedRule(400, "ps_classic_start", "  sel:\n    Data|contains: 'HostName=ConsoleHost'\n"+
			"  filter:\n    Data|contains: 'HostApplication=powershell'\n  condition: sel and not filter\n"),
		"600.yml": unnamedRule(600, "ps_classic_provider_start", "  sel:\n    Data|contains|all: ['ProviderName=WSMan', 'Started']\n  condition: sel\n"),
		"800.yml": unnamedRule(800, "ps_module", "  sel:\n    Data|contains: ['Get-Other', 'Get-Thing']\n  condition: sel\n"),
	} {
		if err := os.WriteFile(filepath.Join(rules, name), []byte(rule), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	cfg := DetectionConfig{Rules: rules}
	cfg.applyDefaults()
	d, err := NewDetection(t.TempDir(), cfg, func() time.Time { return at }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	event := func(id int, values ...string) detection.Event {
		f := map[string]string{}
		for i, v := range values {
			f[fmt.Sprint("Data", i+1)] = v
		}
		return detection.Event{Channel: "Windows PowerShell", ID: id, Record: 7, Time: at, Provider: "PowerShell", Fields: f}
	}
	host := "\tHostName=ConsoleHost\r\n\tHostApplication="
	long := host + `C:\x\other.exe ` + strings.Repeat("ä", maxDetectionFieldLen)
	got := take(t, d,
		event(400, "Available", "None", host+"powershell.exe"), // excluded by the filter
		event(400, "Available", "None", long),
		event(403, "Stopped", "Available", long), // of no rule
		event(600, "WSMan", "Started", "\tProviderName=WSMan\r\n"),
		event(600, "Registry", "Started", "\tProviderName=Registry\r\n"),
		event(800, "Get-Thing", host+"powershell.exe", "CommandInvocation(Get-Thing)"))
	if len(got) != 3 {
		t.Fatalf("matches %+v", got)
	}
	want := map[int][]string{
		400: {"Available", "None", long},
		600: {"WSMan", "Started", "\tProviderName=WSMan\r\n"},
		800: {"Get-Thing", host + "powershell.exe", "CommandInvocation(Get-Thing)"},
	}
	for _, m := range d.View("web").Matches {
		values := want[m.EventID]
		if m.Count != 1 || len(m.Calls) != 1 || m.Calls[0].ID != "" || len(m.Fields) != len(values) {
			t.Fatalf("%d: %+v", m.EventID, m)
		}
		for i, v := range values {
			name := fmt.Sprint("Data", i+1)
			kept := m.Fields[name]
			if kept == "" || !strings.HasPrefix(v, kept) || len(v) <= maxDetectionFieldLen && kept != v ||
				len(kept) > maxDetectionFieldLen || m.Calls[0].Fields[name] != kept {
				t.Errorf("%d: %s is %q", m.EventID, name, kept)
			}
		}
	}
}
