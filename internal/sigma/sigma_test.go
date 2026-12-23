package sigma

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/detection"
)

func ruleYAML(logsource, det string) string {
	var b strings.Builder
	b.WriteString("title: Synthetic test rule\nid: 00000000-0000-4000-8000-000000000001\nstatus: test\nlevel: high\n")
	b.WriteString("logsource:\n  product: windows\n  " + logsource + "\ndetection:\n")
	for _, l := range strings.Split(strings.Trim(det, "\n"), "\n") {
		b.WriteString("  " + l + "\n")
	}
	return b.String()
}

func procYAML(det string) string { return ruleYAML("category: process_creation", det) }

func mustParse(t *testing.T, y string) *Rule {
	t.Helper()
	r, reason := Parse([]byte(y), Informational)
	if reason != "" {
		t.Fatalf("skipped %q:\n%s", reason, y)
	}
	return r
}

func sysmon1(fields map[string]string) detection.Event {
	return detection.Event{Channel: chSysmon, ID: 1, Fields: fields}
}

func matches(r *Rule, e detection.Event) bool { return len(New([]*Rule{r}).Match(e)) == 1 }

func TestValues(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	cases := []struct {
		name, det string
		fields    map[string]string
		want      bool
	}{
		{"exact folds case", "sel:\n  Image: 'C:\\Tools\\A.exe'", map[string]string{"Image": `c:\tools\a.EXE`}, true},
		{"exact is whole value", "sel:\n  Image: 'a.exe'", map[string]string{"Image": `c:\a.exe`}, false},
		{"star", "sel:\n  Image: '*\\a.exe'", map[string]string{"Image": `C:\x\A.exe`}, true},
		{"question mark", "sel:\n  Image: 'a?c'", map[string]string{"Image": "aÄc"}, true},
		{"question mark is one character", "sel:\n  Image: 'a?c'", map[string]string{"Image": "abbc"}, false},
		{"glob in the middle", "sel:\n  CommandLine: 'run * -x * end'", map[string]string{"CommandLine": "RUN a -x b c END"}, true},
		{"glob backtracks", "sel:\n  CommandLine: '*ab*abc'", map[string]string{"CommandLine": "xabxababc"}, true},
		{"escaped star is literal", "sel:\n  CommandLine: 'a\\*b'", map[string]string{"CommandLine": "a*b"}, true},
		{"escaped star does not glob", "sel:\n  CommandLine: 'a\\*b'", map[string]string{"CommandLine": "axxb"}, false},
		{"escaped backslash before star", "sel:\n  CommandLine: 'a\\\\*'", map[string]string{"CommandLine": `a\anything`}, true},
		{"lone backslash stays", "sel:\n  CommandLine: 'a\\b'", map[string]string{"CommandLine": `a\b`}, true},
		{"number", "sel:\n  ProcessId: 42", map[string]string{"ProcessId": "42"}, true},
		{"list is or", "sel:\n  Image:\n    - x\n    - y", map[string]string{"Image": "Y"}, true},
		{"map is and", "sel:\n  Image: x\n  User: u", map[string]string{"Image": "x", "User": "v"}, false},
		{"list of maps is or", "sel:\n  - Image: x\n  - User: u", map[string]string{"User": "u"}, true},
		{"absent field", "sel:\n  Image: x", map[string]string{}, false},
		{"null matches absent", "sel:\n  Image: null", map[string]string{}, true},
		{"null matches empty", "sel:\n  Image: null", map[string]string{"Image": ""}, true},
		{"null refuses a value", "sel:\n  Image: null", map[string]string{"Image": "x"}, false},
		{"empty string", "sel:\n  Image: ''", map[string]string{"Image": ""}, true},
		{"contains", "sel:\n  CommandLine|contains: ' -ENC '", map[string]string{"CommandLine": "p -enc abc"}, true},
		{"contains with wildcard", "sel:\n  CommandLine|contains: 'a*c'", map[string]string{"CommandLine": "xxabbcxx"}, true},
		{"startswith", "sel:\n  CommandLine|startswith: 'cmd'", map[string]string{"CommandLine": "CMD /c"}, true},
		{"startswith refuses", "sel:\n  CommandLine|startswith: 'cmd'", map[string]string{"CommandLine": "x cmd"}, false},
		{"endswith", "sel:\n  Image|endswith: '\\b.exe'", map[string]string{"Image": `C:\B.EXE`}, true},
		{"contains all", "sel:\n  CommandLine|contains|all:\n    - a1\n    - b2", map[string]string{"CommandLine": "b2 a1"}, true},
		{"contains all refuses", "sel:\n  CommandLine|contains|all:\n    - a1\n    - b2", map[string]string{"CommandLine": "a1"}, false},
		{"cased", "sel:\n  CommandLine|cased: Abc", map[string]string{"CommandLine": "abc"}, false},
		{"cased matches", "sel:\n  CommandLine|contains|cased: Abc", map[string]string{"CommandLine": "xAbcx"}, true},
		{"re is unanchored", "sel:\n  CommandLine|re: 'a[0-9]+b'", map[string]string{"CommandLine": "xa12bx"}, true},
		{"re is case-sensitive", "sel:\n  CommandLine|re: 'abc'", map[string]string{"CommandLine": "ABC"}, false},
		{"re i", "sel:\n  CommandLine|re|i: 'abc'", map[string]string{"CommandLine": "ABC"}, true},
		{"windash dash", "sel:\n  CommandLine|windash|contains: ' -exec'", map[string]string{"CommandLine": "x /exec"}, true},
		{"windash en dash", "sel:\n  CommandLine|windash|contains: ' -exec'", map[string]string{"CommandLine": "x \u2013exec"}, true},
		{"windash em dash", "sel:\n  CommandLine|windash|contains: ' -exec'", map[string]string{"CommandLine": "x \u2014exec"}, true},
		{"windash bar", "sel:\n  CommandLine|windash|contains: ' -exec'", map[string]string{"CommandLine": "x \u2015exec"}, true},
		{"windash keeps inner dash", "sel:\n  CommandLine|windash: 'a-b'", map[string]string{"CommandLine": "a/b"}, false},
		{"windash refuses other", "sel:\n  CommandLine|windash|contains: ' -exec'", map[string]string{"CommandLine": "x +exec"}, false},
		{"exists", "sel:\n  User|exists: true", map[string]string{"User": ""}, true},
		{"exists false", "sel:\n  User|exists: false", map[string]string{"User": "x"}, false},
		{"exists false absent", "sel:\n  User|exists: false", map[string]string{}, true},
		{"gt", "sel:\n  ProcessId|gt: 10", map[string]string{"ProcessId": "11"}, true},
		{"gt hex", "sel:\n  ProcessId|gt: 10", map[string]string{"ProcessId": "0x10"}, true},
		{"gt refuses equal", "sel:\n  ProcessId|gt: 10", map[string]string{"ProcessId": "10"}, false},
		{"gte", "sel:\n  ProcessId|gte: 10", map[string]string{"ProcessId": "10"}, true},
		{"lt", "sel:\n  ProcessId|lt: 10", map[string]string{"ProcessId": "9.5"}, true},
		{"lte", "sel:\n  ProcessId|lte: 10", map[string]string{"ProcessId": "11"}, false},
		{"gt not a number", "sel:\n  ProcessId|gt: 10", map[string]string{"ProcessId": "x"}, false},
		{"cidr v4", "sel:\n  IpAddress|cidr: 192.0.2.0/24", map[string]string{"IpAddress": "192.0.2.7"}, true},
		{"cidr v4 mapped", "sel:\n  IpAddress|cidr: 192.0.2.0/24", map[string]string{"IpAddress": "::ffff:192.0.2.7"}, true},
		{"cidr outside", "sel:\n  IpAddress|cidr: 192.0.2.0/24", map[string]string{"IpAddress": "198.51.100.1"}, false},
		{"cidr v6", "sel:\n  IpAddress|cidr: '2001:db8::/32'", map[string]string{"IpAddress": "2001:db8::1"}, true},
		{"cidr not an address", "sel:\n  IpAddress|cidr: 192.0.2.0/24", map[string]string{"IpAddress": "-"}, false},
		{"base64", "sel:\n  CommandLine|base64: 'secret'", map[string]string{"CommandLine": b64([]byte("secret"))}, true},
		{"base64 is cased", "sel:\n  CommandLine|base64|contains: 'secret'", map[string]string{"CommandLine": strings.ToLower(b64([]byte("secret")))}, false},
		{"wide base64", "sel:\n  CommandLine|wide|base64|contains: 'ab'", map[string]string{"CommandLine": "x " + b64([]byte{'a', 0, 'b', 0})}, true},
		{"keyword", "keywords:\n  - 'mimi'\n  - 'other'", map[string]string{"A": "x", "B": "a MIMI b"}, true},
		{"keyword refuses", "keywords:\n  - 'mimi'", map[string]string{"A": "x"}, false},
		{"single keyword", "keywords: 'mimi'", map[string]string{"A": "mimi"}, true},
	}
	for _, c := range cases {
		cond := "sel"
		if strings.HasPrefix(c.det, "keywords") {
			cond = "keywords"
		}
		r := mustParse(t, procYAML(c.det+"\ncondition: "+cond))
		if got := matches(r, sysmon1(c.fields)); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestBase64Offset(t *testing.T) {
	r := mustParse(t, procYAML("sel:\n  CommandLine|base64offset|contains: 'payload'\ncondition: sel"))
	for off := range 3 {
		text := strings.Repeat("x", off) + "payload" + "tail"
		enc := base64.StdEncoding.EncodeToString([]byte(text))
		if !matches(r, sysmon1(map[string]string{"CommandLine": "-e " + enc})) {
			t.Errorf("offset %d: %s not found", off, enc)
		}
	}
	other := base64.StdEncoding.EncodeToString([]byte("xxpayloxdtail"))
	if matches(r, sysmon1(map[string]string{"CommandLine": other})) {
		t.Error("matched other bytes")
	}
	if got := base64Offsets([]byte("payload")); !slices.Equal(got, []string{"cGF5bG9hZ", "BheWxvYW", "wYXlsb2Fk"}) {
		t.Errorf("offsets %q", got)
	}
}

func TestRefused(t *testing.T) {
	cases := []struct{ name, det, want string }{
		{"unknown modifier", "sel:\n  A|expand: x\ncondition: sel", ReasonModifier},
		{"two operators", "sel:\n  A|contains|startswith: x\ncondition: sel", ReasonModifier},
		{"repeated modifier", "sel:\n  A|contains|contains: x\ncondition: sel", ReasonModifier},
		{"base64offset without contains", "sel:\n  A|base64offset: x\ncondition: sel", ReasonModifier},
		{"base64 with wildcard", "sel:\n  A|base64|contains: 'a*'\ncondition: sel", ReasonModifier},
		{"wide without base64", "sel:\n  A|wide|contains: x\ncondition: sel", ReasonModifier},
		{"windash with base64", "sel:\n  A|windash|base64: x\ncondition: sel", ReasonModifier},
		{"re with transform", "sel:\n  A|re|windash: x\ncondition: sel", ReasonModifier},
		{"re flag without re", "sel:\n  A|contains|i: x\ncondition: sel", ReasonModifier},
		{"re not RE2", "sel:\n  A|re: 'a(?=b)'\ncondition: sel", ReasonRegex},
		{"cidr not a prefix", "sel:\n  A|cidr: 192.0.2.1\ncondition: sel", ReasonModifier},
		{"gt not a number", "sel:\n  A|gt: x\ncondition: sel", ReasonModifier},
		{"exists not bool", "sel:\n  A|exists: yes-please\ncondition: sel", ReasonModifier},
		{"exists with contains", "sel:\n  A|exists|contains: true\ncondition: sel", ReasonModifier},
		{"null with modifier", "sel:\n  A|contains: null\ncondition: sel", ReasonModifier},
		{"keyword with modifier", "sel:\n  '|contains': x\ncondition: sel", ReasonModifier},
		{"nested map value", "sel:\n  A:\n    B: x\ncondition: sel", ReasonDetection},
		{"empty list", "sel:\n  A: []\ncondition: sel", ReasonDetection},
		{"mixed list", "sel:\n  - A: x\n  - y\ncondition: sel", ReasonDetection},
		{"count", "sel:\n  A: x\ncondition: sel | count() > 5", ReasonAggregation},
		{"near", "sel:\n  A: x\ncondition: sel | near other", ReasonAggregation},
		{"timeframe", "sel:\n  A: x\ntimeframe: 5m\ncondition: sel", ReasonAggregation},
		{"no condition", "sel:\n  A: x", ReasonCondition},
		{"unknown identifier", "sel:\n  A: x\ncondition: sel and other", ReasonCondition},
		{"any of", "sel:\n  A: x\ncondition: any of sel*", ReasonCondition},
		{"2 of", "sel:\n  A: x\ncondition: 2 of sel*", ReasonCondition},
		{"pattern without match", "sel:\n  A: x\ncondition: 1 of filter*", ReasonCondition},
		{"unbalanced", "sel:\n  A: x\ncondition: (sel", ReasonCondition},
		{"dangling and", "sel:\n  A: x\ncondition: sel and", ReasonCondition},
		{"pattern as identifier", "sel:\n  A: x\ncondition: sel*", ReasonCondition},
		{"too deep", "sel:\n  A: x\ncondition: " + strings.Repeat("(", 100) + "sel" + strings.Repeat(")", 100), ReasonCondition},
	}
	for _, c := range cases {
		if _, got := Parse([]byte(procYAML(c.det)), Informational); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCondition(t *testing.T) {
	det := `
sel_a:
  A: 'yes'
sel_b:
  B: 'yes'
filter_c:
  C: 'yes'
_hidden:
  D: 'yes'
`
	cases := []struct {
		cond string
		set  string
		want bool
	}{
		{"not sel_a and sel_b", "B", true},
		{"not sel_a and sel_b", "AB", false},
		{"not (sel_a and sel_b)", "AB", false},
		{"not (sel_a and sel_b)", "A", true},
		{"sel_a or sel_b and filter_c", "A", true},
		{"sel_a or sel_b and filter_c", "B", false},
		{"(sel_a or sel_b) and filter_c", "A", false},
		{"(sel_a or sel_b) and filter_c", "AC", true},
		{"1 of sel_* and not filter_c", "B", true},
		{"1 of sel_* and not filter_c", "BC", false},
		{"all of sel_*", "A", false},
		{"all of sel_*", "AB", true},
		{"1 of them", "D", false},
		{"1 of them", "C", true},
		{"all of them", "ABC", true},
		{"all of _*", "D", true},
		{"not not sel_a", "A", true},
		{"1 of sel_a", "A", true},
	}
	for _, c := range cases {
		r := mustParse(t, procYAML(det+"condition: "+c.cond))
		f := map[string]string{}
		for _, ch := range c.set {
			f[string(ch)] = "yes"
		}
		if got := matches(r, sysmon1(f)); got != c.want {
			t.Errorf("%q on %s: got %v", c.cond, c.set, got)
		}
	}
	r := mustParse(t, procYAML("sel_a:\n  A: 'yes'\nsel_b:\n  B: 'yes'\ncondition:\n  - sel_a\n  - sel_b"))
	if !matches(r, sysmon1(map[string]string{"B": "yes"})) {
		t.Error("a list of conditions is their or")
	}
}

func TestSecurity4688(t *testing.T) {
	r := mustParse(t, procYAML(`
sel:
  Image|endswith: '\tool.exe'
  ParentImage|endswith: '\parent.exe'
  CommandLine|contains: ' -run'
  User: someone
  ProcessId: '0x10'
  ParentProcessId: '0x4'
filter:
  OriginalFileName: tool.exe
condition: sel and not filter`))
	ev := detection.Event{Channel: chSecurity, ID: 4688, Fields: map[string]string{
		"NewProcessName": `C:\x\tool.exe`, "ParentProcessName": `C:\x\parent.exe`, "CommandLine": "tool -run",
		"SubjectUserName": "someone", "NewProcessId": "0x10", "ProcessId": "0x4",
		// A Sysmon name on 4688 is not read: the alias table is closed.
		"OriginalFileName": "tool.exe",
	}}
	if !matches(r, ev) {
		t.Error("4688 did not match through the aliases")
	}
	ev.Fields["ProcessId"] = "0x10"
	if matches(r, ev) {
		t.Error("ProcessId of 4688 is the parent's")
	}
	if !matches(r, sysmon1(map[string]string{
		"Image": `C:\x\tool.exe`, "ParentImage": `C:\x\parent.exe`, "CommandLine": "tool -run", "User": "someone",
		"ProcessId": "0x10", "ParentProcessId": "0x4",
	})) {
		t.Error("Sysmon 1 did not match")
	}
	want := []string{"CommandLine", "Image", "NewProcessId", "NewProcessName", "OriginalFileName", "ParentImage",
		"ParentProcessId", "ParentProcessName", "ProcessId", "SubjectUserName", "User"}
	if got := r.fields; !slices.Equal(got, want) {
		t.Errorf("fields %q", got)
	}
}

func TestSkipped(t *testing.T) {
	ok := procYAML("sel:\n  A: x\ncondition: sel")
	cases := []struct{ name, y, want string }{
		{"usable", ok, ""},
		{"not yaml", "title: [", ReasonUnparsable},
		{"empty", "", ReasonUnparsable},
		{"not a mapping", "- a\n- b", ReasonUnparsable},
		{"wrong type", strings.Replace(ok, "title: Synthetic test rule", "title: [a]", 1), ReasonUnparsable},
		{"too large", ok + "description: " + strings.Repeat("x", MaxRuleSize), ReasonTooLarge},
		{"collection", "action: global\ntitle: x\n---\n" + ok, ReasonNotRule},
		{"two documents", ok + "---\n" + ok, ReasonNotRule},
		{"correlation", "title: x\ncorrelation:\n  type: event_count\n", ReasonNotRule},
		{"filter", "title: x\nfilter:\n  rules: [a]\n", ReasonNotRule},
		{"linux", strings.Replace(ok, "product: windows", "product: linux", 1), ReasonNotWindows},
		{"deprecated", strings.Replace(ok, "status: test", "status: deprecated", 1), ReasonStatus},
		{"unsupported", strings.Replace(ok, "status: test", "status: unsupported", 1), ReasonStatus},
		{"low", strings.Replace(ok, "level: high", "level: low", 1), ReasonLevel},
		{"no level", strings.Replace(ok, "level: high\n", "", 1), ReasonLevel},
		{"unknown category", ruleYAML("category: something_else", "sel:\n  A: x\ncondition: sel"), ReasonLogsource},
		{"unknown service", ruleYAML("service: something-else", "sel:\n  A: x\ncondition: sel"), ReasonLogsource},
		{"service and category", ruleYAML("service: security\n  category: process_creation", "sel:\n  A: x\ncondition: sel"), ReasonLogsource},
		{"no detection", strings.Split(ok, "detection:")[0], ReasonDetection},
		{"network connection", ruleYAML("category: network_connection", "sel:\n  A: x\ncondition: sel"), ReasonNotCovered},
		{"security id outside the catalog", ruleYAML("service: security", "sel:\n  EventID: 4663\ncondition: sel"), ReasonNotCovered},
		{"application", ruleYAML("service: application", "sel:\n  A: x\ncondition: sel"), ReasonNotCovered},
		{"ps_module ids", ruleYAML("category: ps_module", "sel:\n  EventID: 800\ncondition: sel"), ReasonNotCovered},
	}
	for _, c := range cases {
		if _, got := Parse([]byte(c.y), Medium); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func keysOf(r *Rule) []string {
	var out []string
	for _, k := range r.keys {
		out = append(out, fmt.Sprintf("%s/%d", k.channel, k.id))
	}
	return out
}

func TestTargets(t *testing.T) {
	cases := []struct {
		ls, det string
		want    []string
	}{
		{"category: process_creation", "sel:\n  A: x\ncondition: sel", []string{chSysmon + "/1", "Security/4688"}},
		{"category: registry_event", "sel:\n  A: x\ncondition: sel", []string{chSysmon + "/12", chSysmon + "/13", chSysmon + "/14"}},
		{"category: ps_script", "sel:\n  A: x\ncondition: sel", []string{chPowerShell + "/4104", chPowerShell7 + "/4104"}},
		{"category: ps_module", "sel:\n  A: x\ncondition: sel", []string{chPowerShell + "/4103", chPowerShell7 + "/4103"}},
		{"service: powershell", "sel:\n  EventID: 4104\ncondition: sel", []string{chPowerShell + "/4104", chPowerShell7 + "/4104"}},
		{"service: powershell-classic", "sel:\n  EventID: 800\ncondition: sel", []string{chPSClassic + "/800"}},
		{"service: system", "sel:\n  A: x\ncondition: sel", []string{"System/104", "System/7034", "System/7040", "System/7045"}},
		{"service: security", "sel:\n  EventID:\n    - 4624\n    - 4663\ncondition: sel", []string{"Security/4624"}},
		{"service: security", "sel:\n  EventID: 4624\nsel2:\n  EventID: 4625\ncondition: 1 of sel*", []string{"Security/4624", "Security/4625"}},
		{"service: security", "sel:\n  EventID: 4624\nsel2:\n  A: x\ncondition: sel and sel2", []string{"Security/4624"}},
		{"service: system", "sel:\n  A: x\nfilter:\n  EventID: 7045\ncondition: sel and not filter", []string{"System/104", "System/7034", "System/7040", "System/7045"}},
		{"service: system", "sel:\n  EventID: 7045\nsel2:\n  A: x\ncondition: sel or sel2", []string{"System/104", "System/7034", "System/7040", "System/7045"}},
	}
	for _, c := range cases {
		r := mustParse(t, ruleYAML(c.ls, c.det))
		if got := keysOf(r); !slices.Equal(got, c.want) {
			t.Errorf("%s %q: %q", c.ls, c.det, got)
		}
	}
}

func TestIndex(t *testing.T) {
	r := mustParse(t, ruleYAML("service: security", "sel:\n  EventID: 4625\n  TargetUserName: someone\ncondition: sel"))
	s := New([]*Rule{r, nil})
	if s.Len() != 1 {
		t.Errorf("len %d", s.Len())
	}
	f := map[string]string{"TargetUserName": "someone"}
	if got := s.Match(detection.Event{Channel: chSecurity, ID: 4625, Fields: f}); len(got) != 1 || got[0] != r {
		t.Errorf("4625: %v", got)
	}
	if got := s.Match(detection.Event{Channel: chSecurity, ID: 4624, Fields: f}); got != nil {
		t.Errorf("4624 reached the rule: %v", got)
	}
	if got := s.Match(detection.Event{Channel: "System", ID: 4625, Fields: f}); got != nil {
		t.Errorf("another channel reached the rule: %v", got)
	}
}

func TestNoAllocationForUnindexedEvent(t *testing.T) {
	s := New(syntheticRules(t, 300))
	e := detection.Event{Channel: chSysmon, ID: 3, Fields: map[string]string{"Image": "x"}}
	if n := testing.AllocsPerRun(100, func() { s.Match(e) }); n != 0 {
		t.Errorf("%v allocations", n)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ok := procYAML("sel:\n  A: x\ncondition: sel")
	write("windows/process_creation/a.yml", ok)
	write("windows/builtin/b.yaml", strings.Replace(ruleYAML("service: security", "sel:\n  EventID: 4625\ncondition: sel"),
		"000000000001", "000000000002", 1))
	write("windows/builtin/copy.yml", ok)
	write("windows/broken.yml", "title: [")
	write("linux/c.yml", strings.Replace(ok, "product: windows", "product: linux", 1))
	write("README.md", "not a rule")
	write("big.yml", ok+"description: "+strings.Repeat("x", MaxRuleSize))

	s, skipped, err := Load(dir, Medium)
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 2 {
		t.Errorf("loaded %d", s.Len())
	}
	want := Skipped{ReasonUnparsable: 1, ReasonNotWindows: 1, ReasonDuplicate: 1, ReasonTooLarge: 1}
	if fmt.Sprint(skipped) != fmt.Sprint(want) {
		t.Errorf("skipped %v", skipped)
	}
	got := s.Match(sysmon1(map[string]string{"A": "x"}))
	// WalkDir goes in lexical order; of two rules with one id the first is kept.
	if len(got) != 1 || got[0].Path != "windows/builtin/copy.yml" {
		t.Errorf("match %v", got)
	}

	if _, _, err := Load(filepath.Join(dir, "missing"), Medium); err == nil {
		t.Error("a missing directory loaded")
	}
	if _, _, err := Load(filepath.Join(dir, "README.md"), Medium); err != ErrNotDir {
		t.Errorf("a file: %v", err)
	}
}

func TestLevel(t *testing.T) {
	if l, ok := ParseLevel("critical"); !ok || l.Rank() != 4 {
		t.Error("critical")
	}
	if _, ok := ParseLevel("severe"); ok {
		t.Error("severe is no level")
	}
	r := mustParse(t, strings.Replace(procYAML("sel:\n  A: x\ncondition: sel"), "level: high", "level: High", 1))
	if r.Level != High || r.Title != "Synthetic test rule" || r.ID == "" {
		t.Errorf("rule %+v", r)
	}
}

func syntheticRules(tb testing.TB, n int) []*Rule {
	var rules []*Rule
	for i := range n {
		var y string
		switch i % 4 {
		case 0, 1:
			y = procYAML(fmt.Sprintf(`
sel_img:
  - Image|endswith: '\tool%d.exe'
  - OriginalFileName: 'tool%d.exe'
sel_cli:
  CommandLine|contains|all:
    - ' -flag%d '
    - 'value'
filter:
  ParentImage|startswith: 'C:\Program Files\'
condition: all of sel_* and not filter`, i, i, i))
		case 2:
			y = procYAML(fmt.Sprintf("sel:\n  CommandLine|re: 'x%d[0-9]+y'\ncondition: sel", i))
		case 3:
			y = ruleYAML("service: security", fmt.Sprintf(
				"sel:\n  EventID: 4625\n  TargetUserName|contains: 'user%d'\n  IpAddress|cidr: 192.0.2.0/24\ncondition: sel", i))
		}
		r, reason := Parse([]byte(y), Informational)
		if reason != "" {
			tb.Fatalf("synthetic rule %d: %s", i, reason)
		}
		rules = append(rules, r)
	}
	return rules
}

func BenchmarkMatch(b *testing.B) {
	s := New(syntheticRules(b, 3000))
	events := []detection.Event{
		sysmon1(map[string]string{"Image": `C:\x\tool8.exe`, "CommandLine": "tool8 -flag8  value", "ParentImage": `C:\x\p.exe`}),
		sysmon1(map[string]string{"Image": `C:\Windows\System32\other.exe`, "CommandLine": "other.exe /quiet /norestart something long enough", "ParentImage": `C:\Windows\explorer.exe`}),
		{Channel: chSecurity, ID: 4688, Fields: map[string]string{"NewProcessName": `C:\x\tool12.exe`, "CommandLine": "tool12 -flag12  value"}},
		{Channel: chSecurity, ID: 4625, Fields: map[string]string{"TargetUserName": "user7", "IpAddress": "192.0.2.9"}},
		{Channel: chSysmon, ID: 3, Fields: map[string]string{"Image": "x"}},
		{Channel: chSecurity, ID: 4624, Fields: map[string]string{"TargetUserName": "someone"}},
	}
	for i, e := range events {
		if got, want := len(s.Match(e)) > 0, i == 0 || i == 2 || i == 3; got != want {
			b.Fatalf("event %d matched: %v", i, got)
		}
	}
	for i := 0; b.Loop(); i++ {
		s.Match(events[i%len(events)])
	}
}
