package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/wire"
)

const sysmon = "Microsoft-Windows-Sysmon/Operational"

const whoamiRule = `title: Whoami run
id: 0f4c2a51-6b1e-4d2f-9a8e-1c2b3d4e5f60
status: test
level: high
author: someone
tags: [attack.discovery, attack.t1033, detection.threat-hunting]
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\whoami.exe'
  condition: sel
`

const lowRule = `title: Notepad run
id: 7e1d9c3b-2a4f-4b6e-8d0c-9f8e7d6c5b4a
status: test
level: low
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\notepad.exe'
  condition: sel
`

func rulesDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, rule := range map[string]string{"proc/whoami.yml": whoamiRule, "proc/notepad.yml": lowRule} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rule), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func processEvent(at time.Time, image string) detection.Event {
	return detection.Event{Channel: sysmon, ID: 1, Record: 7, Time: at, Provider: "Microsoft-Windows-Sysmon",
		Fields: map[string]string{"Image": image, "CommandLine": image + " /all", "User": "EXAMPLE\\someone"}}
}

func TestDetectionConfig(t *testing.T) {
	dir := rulesDir(t)
	for name, c := range map[string]struct {
		cfg  DetectionConfig
		want string
	}{
		"defaults":         {DetectionConfig{Rules: dir}, ""},
		"no rules":         {DetectionConfig{}, "detection.rules: required"},
		"rules not there":  {DetectionConfig{Rules: filepath.Join(dir, "none")}, "not a readable folder"},
		"rules a file":     {DetectionConfig{Rules: filepath.Join(dir, "proc", "whoami.yml")}, "not a readable folder"},
		"unknown level":    {DetectionConfig{Rules: dir, MinLevel: "severe"}, "detection.min_level"},
		"keep too long":    {DetectionConfig{Rules: dir, KeepDays: 366}, "detection.keep_days"},
		"reload too often": {DetectionConfig{Rules: dir, ReloadHours: -1}, "detection.reload_hours"},
	} {
		c.cfg.applyDefaults()
		got := strings.Join(c.cfg.check(), "; ")
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	d := DetectionConfig{Rules: dir}
	d.applyDefaults()
	if d.MinLevel != "medium" || d.KeepDays != 30 || d.ReloadHours != 24 {
		t.Fatalf("defaults %+v", d)
	}
	cfg, issues := ParseConfig([]byte("detection:\n  rules: " + dir + "\n  min_level: nope\n"))
	if cfg.Detection == nil || !strings.Contains(strings.Join(issues, ";"), "detection.min_level") {
		t.Fatalf("hub.yaml: %+v %v", cfg.Detection, issues)
	}
}

func TestEventsAreRefusedWhole(t *testing.T) {
	at := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		change     func(b *detection.Batch)
		field, why string
	}{
		"as sent":     {func(*detection.Batch) {}, "", ""},
		"empty":       {func(b *detection.Batch) { *b = detection.Batch{} }, "", ""},
		"line breaks": {func(b *detection.Batch) { b.Events[0].Fields["ScriptBlockText"] = "a\nb\tc" }, "", ""},
		"too many":    {func(b *detection.Batch) { b.Events = make([]detection.Event, detection.MaxEventsPerMessage+1) }, "events", dropTooMany},
		"long value":  {func(b *detection.Batch) { b.Events[0].Fields["Image"] = textOf(detection.MaxLongFieldLen + 1) }, "events[].fields.value", dropTooLong},
		"the longest command line": {func(b *detection.Batch) {
			b.Events[0].Fields["CommandLine"] = strings.Repeat("\u20ac", 32767)
		}, "", ""},
		"whole script": {func(b *detection.Batch) {
			b.Events[0] = scriptEvent(at, "", "", "")
			b.Events[0].Fields[detection.ScriptText] = textOf(detection.MaxScriptTextLen)
		}, "", ""},
		"whole script of PowerShell 7": {func(b *detection.Batch) {
			b.Events[0] = scriptEvent(at, "", "", "")
			b.Events[0].Channel = detection.PowerShell7Channel
			b.Events[0].Fields[detection.ScriptText] = textOf(detection.MaxScriptTextLen)
		}, "", ""},
		"script too long": {func(b *detection.Batch) {
			b.Events[0] = scriptEvent(at, "", "", "")
			b.Events[0].Fields[detection.ScriptText] = textOf(detection.MaxScriptTextLen + 1)
		}, "events[].fields.value", dropTooLong},
		"long path of a script": {func(b *detection.Batch) {
			b.Events[0] = scriptEvent(at, "", "", textOf(detection.MaxLongFieldLen+1))
		}, "events[].fields.value", dropTooLong},
		"long script text in another event": {func(b *detection.Batch) {
			b.Events[0].Fields[detection.ScriptText] = textOf(detection.MaxLongFieldLen + 1)
		}, "events[].fields.value", dropTooLong},
		"bad name":    {func(b *detection.Batch) { b.Events[0].Fields["a\x1b"] = "x" }, "events[].fields.name", dropCharacters},
		"bad id":      {func(b *detection.Batch) { b.Events[0].ID = -1 }, "events[].id", dropValue},
		"bad channel": {func(b *detection.Batch) { b.Events[0].Channel = "a\nb" }, "events[].channel", dropCharacters},
		"bad state":   {func(b *detection.Batch) { b.Channels[0].State = "Not Read" }, "channels[].state", dropCharacters},
		"dropped < 0": {func(b *detection.Batch) { b.Dropped = -1 }, "dropped", dropValue},
		"the most an agent sends": {func(b *detection.Batch) {
			b.Dropped, b.Events[0].Provider = detection.MaxDropped, textOf(detection.MaxProviderLen)
		}, "", ""},
		"dropped too many": {func(b *detection.Batch) { b.Dropped = detection.MaxDropped + 1 }, "dropped", dropValue},
		"long provider": {func(b *detection.Batch) { b.Events[0].Provider = textOf(detection.MaxProviderLen + 1) },
			"events[].provider", dropTooLong},
		"a script": {func(b *detection.Batch) {
			b.Events[0].Script, b.Events[0].User = textOf(detection.MaxScriptLen), textOf(detection.MaxUserLen)
		}, "", ""},
		"long script": {func(b *detection.Batch) { b.Events[0].Script = textOf(detection.MaxScriptLen + 1) },
			"events[].script", dropTooLong},
		"long user": {func(b *detection.Batch) { b.Events[0].User = textOf(detection.MaxUserLen + 1) },
			"events[].user", dropTooLong},
		"many fields": {func(b *detection.Batch) {
			for i := range detection.MaxFields {
				b.Events[0].Fields[fmt.Sprint("F", i)] = "x"
			}
		}, "events[].fields", dropTooMany},
	} {
		b := detection.Batch{Events: []detection.Event{processEvent(at, `C:\Windows\System32\whoami.exe`)},
			Channels: []detection.Channel{{Name: sysmon, State: detection.ChannelOK}}}
		c.change(&b)
		o := boundEvents(&b)
		if c.field == "" && !o.whole() || c.field != "" && (o.taken() || o.refused[c.field] != c.why) {
			t.Errorf("%s: %v", name, o.notTaken())
		}
	}
}

func detectionFixture(t *testing.T) (*viewFixture, string) {
	t.Helper()
	f := newViewFixture(t)
	dir := t.TempDir()
	cfg := DetectionConfig{Rules: rulesDir(t)}
	cfg.applyDefaults()
	d, err := NewDetection(dir, cfg, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Detection = d
	return f, dir
}

// Over the tunnel: an approved host's events are evaluated, only the matches are kept, with the fields the rule looks
// at, counted per rule; they survive a restart of the hub, age out after keep_days and go with the host.
func TestDetectionThroughTheHub(t *testing.T) {
	f, dir := detectionFixture(t)
	for _, want := range []string{wire.FeatureDetection, wire.FeatureScriptText, wire.FeatureLongFields, wire.FeaturePowerShell7} {
		if !slices.Contains(f.srv.features(), want) {
			t.Fatalf("features %v", f.srv.features())
		}
	}
	if v := f.srv.HubView(nil).Detection; v == nil || v.Rules != 1 || v.Skipped["level"] != 1 {
		t.Fatalf("rules view %+v", v)
	}
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())
	conn, fp := agentSession(t, f, ts, "web", false)
	batch := detection.Batch{Events: []detection.Event{processEvent(f.now.Add(-time.Minute), `C:\Windows\System32\whoami.exe`),
		processEvent(f.now, `C:\Windows\System32\WHOAMI.EXE`), processEvent(f.now, `C:\Windows\notepad.exe`)},
		Dropped: 4, Channels: []detection.Channel{{Name: sysmon, State: detection.ChannelOK},
			{Name: "Security", State: detection.ChannelDenied}}}
	sendHandled(t, conn, wire.Events{T: wire.TEvents, Batch: batch})
	if f.srv.Detection.View("web") != nil {
		t.Fatal("kept for a host nobody approved")
	}
	if code := f.srv.Reg.Decide("web", wire.StateApproved, fp, f.now); code != AdminOK {
		t.Fatal(code)
	}
	sendHandled(t, conn, wire.Events{T: wire.TEvents, Batch: batch})
	v := f.view(t, "web", f.now).Detection
	if v == nil || len(v.Matches) != 1 || v.Dropped != 4 || len(v.Channels) != 2 || v.Channels[1].State != detection.ChannelDenied {
		t.Fatalf("view %+v", v)
	}
	m := v.Matches[0]
	if m.Count != 2 || m.Level != "high" || m.Author != "someone" || m.Path != "proc/whoami.yml" || m.EventID != 1 ||
		!m.First.Equal(f.now.Add(-time.Minute)) || !m.Last.Equal(f.now) ||
		fmt.Sprint(m.Tags) != "[attack.discovery attack.t1033]" ||
		fmt.Sprint(m.Fields) != `map[CommandLine:C:\Windows\System32\WHOAMI.EXE /all Image:C:\Windows\System32\WHOAMI.EXE User:EXAMPLE\someone]` {
		t.Fatalf("match %+v", m)
	}
	if e := eventOf(t, f, "detection", "web"); !strings.Contains(fmt.Sprint(e["rules"]), "count:2") ||
		strings.Contains(fmt.Sprint(e), "whoami.exe") {
		t.Fatalf("event %v", e)
	}

	f.now = f.now.Add(time.Hour)
	sendHandled(t, conn, wire.Events{T: wire.TEvents, Batch: batch})
	if v := f.srv.Detection.View("web"); v.Matches[0].Count != 4 || v.Dropped != 8 {
		t.Fatalf("second batch %+v", v)
	}

	big := detection.Batch{Events: []detection.Event{processEvent(f.now, strings.Repeat("x", detection.MaxLongFieldLen+1))}}
	sendHandled(t, conn, wire.Events{T: wire.TEvents, Batch: big})
	if got := eventOf(t, f, "events_refused", "web"); fmt.Sprint(got["fields"]) != "map[events[].fields.value:too_long]" {
		t.Fatalf("refused: %v", got)
	}
	if online, _ := f.srv.Online("web"); !online {
		t.Fatal("the connection ended")
	}

	cfg := f.srv.Detection.cfg
	again, err := NewDetection(dir, cfg, func() time.Time { return f.now }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(f.srv.Detection.View("web"))
	after, _ := json.Marshal(again.View("web"))
	if string(before) != string(after) || string(before) == "null" {
		t.Fatalf("after a restart:\n%s\n%s", before, after)
	}

	f.now = f.now.AddDate(0, 0, 31)
	if v := f.srv.Detection.View("web"); len(v.Matches) != 0 || v.Dropped != 0 {
		t.Fatalf("after keep_days %+v", v)
	}
	if r := f.srv.Admin(AdminRequest{Cmd: "forget", Node: "web"}); r.Code != AdminOK {
		t.Fatal(r.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "detection", "web.json")); !os.IsNotExist(err) || f.srv.Detection.View("web") != nil {
		t.Fatalf("kept after forget: %v", err)
	}
}

// At most MaxDetectionMatches rules per host, the newest last match first; a long field is cut at a character.
func TestDetectionKeepsTheNewest(t *testing.T) {
	f, _ := detectionFixture(t)
	d := f.srv.Detection
	h := &hostDetection{}
	for i := range wire.MaxDetectionMatches + 5 {
		h.View.Matches = append(h.View.Matches, wire.DetectionMatchView{Rule: fmt.Sprint("r", i),
			Last: f.now.Add(-time.Minute - time.Duration(i)*time.Second)})
	}
	d.hosts["web"] = h
	long := strings.Repeat("ä", maxDetectionFieldLen)
	if _, err := d.Take("web", detection.Batch{Events: []detection.Event{processEvent(f.now, long+`\whoami.exe`)}}); err != nil {
		t.Fatal(err)
	}
	v := d.View("web")
	if len(v.Matches) != wire.MaxDetectionMatches || v.Matches[0].Rule != "0f4c2a51-6b1e-4d2f-9a8e-1c2b3d4e5f60" ||
		v.Matches[len(v.Matches)-1].Rule != "r98" {
		t.Fatalf("%d matches, first %s, last %s", len(v.Matches), v.Matches[0].Rule, v.Matches[len(v.Matches)-1].Rule)
	}
	if img := v.Matches[0].Fields["Image"]; len(img) > maxDetectionFieldLen || !strings.HasPrefix(long, img) {
		t.Fatalf("cut to %d bytes", len(img))
	}
}

// A hub without detection never announced it: an agent that sends events anyway breaks the protocol.
func TestEventsWithoutTheFeature(t *testing.T) {
	f := newViewFixture(t)
	for _, f := range f.srv.features() {
		if f == wire.FeatureDetection || f == wire.FeatureScriptText || f == wire.FeatureLongFields ||
			f == wire.FeaturePowerShell7 {
			t.Fatalf("announced %s without detection", f)
		}
	}
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()
	defer f.srv.Close(context.Background())
	conn, fp := agentSession(t, f, ts, "web", false)
	if code := f.srv.Reg.Decide("web", wire.StateApproved, fp, f.now); code != AdminOK {
		t.Fatal(code)
	}
	if err := conn.Send(wire.Events{T: wire.TEvents}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(eventsOf(t, f, "protocol_violation", "web")) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no protocol violation logged")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
