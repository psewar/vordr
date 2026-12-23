package winevents

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/detection"
)

const eventNS = `xmlns="http://schemas.microsoft.com/win/2004/08/events/event"`

func eventXML(id, body string) string {
	return `<Event ` + eventNS + `><System><Provider Name="Synthetic-Provider" Guid="{00000000-0000-0000-0000-000000000001}"/>` +
		`<EventID Qualifiers="0">` + id + `</EventID><Level>0</Level>` +
		`<TimeCreated SystemTime="2026-03-04T05:06:07.1234567Z"/><EventRecordID>42</EventRecordID>` +
		`<Channel>Security</Channel><Computer>host.example</Computer></System>` + body + `</Event>`
}

func TestParseEventNamedData(t *testing.T) {
	raw := eventXML("4624", `<EventData><Data Name="TargetUserName">someone</Data><Data Name="LogonType">3</Data>`+
		`<Data Name="IpAddress">192.0.2.10</Data></EventData>`)
	ev, _, ok := parseEvent("Security", []byte(raw))
	if !ok {
		t.Fatal("refused")
	}
	want := time.Date(2026, 3, 4, 5, 6, 7, 123456700, time.UTC)
	if ev.Channel != "Security" || ev.ID != 4624 || ev.Record != 42 || !ev.Time.Equal(want) ||
		ev.Time.Location() != time.UTC || ev.Provider != "Synthetic-Provider" {
		t.Fatalf("header: %+v", ev)
	}
	if len(ev.Fields) != 3 || ev.Fields["TargetUserName"] != "someone" || ev.Fields["LogonType"] != "3" ||
		ev.Fields["IpAddress"] != "192.0.2.10" {
		t.Fatalf("fields: %v", ev.Fields)
	}
}

func TestParseEventUnnamedData(t *testing.T) {
	raw := eventXML("400", `<EventData><Data>Available</Data><Data>None</Data><Data Name="Kept">x</Data>`+
		`<Data>third</Data><Binary>00FF</Binary></EventData>`)
	ev, _, ok := parseEvent("Windows PowerShell", []byte(raw))
	if !ok {
		t.Fatal("refused")
	}
	want := map[string]string{"Data1": "Available", "Data2": "None", "Kept": "x", "Data3": "third"}
	if fmt.Sprint(ev.Fields) != fmt.Sprint(want) {
		t.Fatalf("fields: %v", ev.Fields)
	}
}

func TestParseEventUserData(t *testing.T) {
	raw := eventXML("1102", `<UserData><LogFileCleared xmlns="http://manifests.example/schema">`+
		`<SubjectUserName> someone </SubjectUserName><SubjectDomainName>EXAMPLE</SubjectDomainName>`+
		`</LogFileCleared></UserData>`)
	ev, _, ok := parseEvent("Security", []byte(raw))
	if !ok {
		t.Fatal("refused")
	}
	if len(ev.Fields) != 2 || ev.Fields["SubjectUserName"] != "someone" || ev.Fields["SubjectDomainName"] != "EXAMPLE" {
		t.Fatalf("fields: %v", ev.Fields)
	}
}

func TestParseEventWithoutFields(t *testing.T) {
	ev, _, ok := parseEvent("System", []byte(eventXML("104", "")))
	if !ok || ev.Fields != nil {
		t.Fatalf("ok=%v fields=%v", ok, ev.Fields)
	}
}

func TestParseEventCutsNamesAndValues(t *testing.T) {
	long := strings.Repeat("n", detection.MaxFieldNameLen+10)
	value := strings.Repeat("a", detection.MaxFieldLen-1) + "é" + "tail"
	raw := eventXML("4104", `<EventData><Data Name="`+long+`">v</Data><Data Name="ScriptBlockText">`+value+
		`</Data></EventData>`)
	ev, _, ok := parseEvent("Microsoft-Windows-PowerShell/Operational", []byte(raw))
	if !ok {
		t.Fatal("refused")
	}
	if ev.Fields[long[:detection.MaxFieldNameLen]] != "v" {
		t.Fatalf("name not cut: %v", len(ev.Fields))
	}
	got := ev.Fields["ScriptBlockText"]
	if got != strings.Repeat("a", detection.MaxFieldLen-1) {
		t.Fatalf("value cut to %d bytes, want %d without the split character", len(got), detection.MaxFieldLen-1)
	}
}

// The hub refuses a whole message for one provider name beyond its bound.
func TestParseEventCutsTheProvider(t *testing.T) {
	raw := strings.Replace(eventXML("7045", ""), "Synthetic-Provider", strings.Repeat("p", detection.MaxProviderLen+1), 1)
	ev, _, ok := parseEvent("System", []byte(raw))
	if !ok || len(ev.Provider) != detection.MaxProviderLen {
		t.Fatalf("ok=%v, a provider of %d bytes", ok, len(ev.Provider))
	}
}

func TestParseEventKeepsAtMostMaxFields(t *testing.T) {
	var b strings.Builder
	b.WriteString("<EventData>")
	for i := range detection.MaxFields + 5 {
		fmt.Fprintf(&b, `<Data Name="F%d">%d</Data>`, i, i)
	}
	b.WriteString("</EventData>")
	ev, _, ok := parseEvent("Security", []byte(eventXML("4688", b.String())))
	if !ok {
		t.Fatal("refused")
	}
	if len(ev.Fields) != detection.MaxFields {
		t.Fatalf("fields: %d", len(ev.Fields))
	}
	if _, kept := ev.Fields[fmt.Sprintf("F%d", detection.MaxFields)]; kept {
		t.Fatal("kept a field beyond the limit instead of the first ones")
	}
}

func TestParseEventKeepsFirstOfDuplicateNames(t *testing.T) {
	raw := eventXML("4624", `<EventData><Data Name="A">first</Data><Data Name="A">second</Data></EventData>`)
	ev, _, _ := parseEvent("Security", []byte(raw))
	if ev.Fields["A"] != "first" {
		t.Fatalf("fields: %v", ev.Fields)
	}
}

func TestParseEventRefuses(t *testing.T) {
	cases := map[string]string{
		"not xml":        "<Event><System>",
		"empty":          "",
		"no id":          strings.Replace(eventXML("1", ""), `<EventID Qualifiers="0">1</EventID>`, "", 1),
		"id not numeric": eventXML("abc", ""),
		"negative id":    eventXML("-1", ""),
		"no record":      strings.Replace(eventXML("1", ""), "<EventRecordID>42</EventRecordID>", "", 1),
		"bad time":       strings.Replace(eventXML("1", ""), "2026-03-04T05:06:07.1234567Z", "yesterday", 1),
	}
	for name, raw := range cases {
		if ev, _, ok := parseEvent("Security", []byte(raw)); ok {
			t.Errorf("%s: accepted %+v", name, ev)
		}
	}
}

func TestCutKeepsWholeCharacters(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{
		{"abc", 5, "abc"},
		{"abc", 2, "ab"},
		{"aé", 2, "a"},
		{"aé", 3, "aé"},
		{"€", 2, ""},
	} {
		if got := cut(c.in, c.n); got != c.want {
			t.Errorf("cut(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}
