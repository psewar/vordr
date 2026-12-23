package sigma

import (
	"slices"
	"strconv"

	"github.com/psewar/vordr/internal/detection"
)

const (
	chSecurity    = "Security"
	chSysmon      = "Microsoft-Windows-Sysmon/Operational"
	chPowerShell  = detection.ScriptBlockChannel
	chPowerShell7 = detection.PowerShell7Channel
	chPSClassic   = "Windows PowerShell" // PowerShell 7 does not write to it
)

// target is a channel and the event ids a logsource stands for; nil ids: every catalog id of the channel, narrowed by
// the EventID the rule selects.
type target struct {
	channel string
	ids     []int
}

var services = map[string][]target{
	"security":           {{channel: chSecurity}},
	"system":             {{channel: "System"}},
	"application":        {{channel: "Application"}},
	"powershell":         {{channel: chPowerShell}, {channel: chPowerShell7}},
	"powershell-classic": {{channel: chPSClassic}},
	"sysmon":             {{channel: chSysmon}},
	"windefend":          {{channel: "Microsoft-Windows-Windows Defender/Operational"}},
	"wmi":                {{channel: "Microsoft-Windows-WMI-Activity/Operational"}},
	"taskscheduler":      {{channel: "Microsoft-Windows-TaskScheduler/Operational"}},
	"bits-client":        {{channel: "Microsoft-Windows-Bits-Client/Operational"}},
}

func sysmon(ids ...int) []target { return []target{{chSysmon, ids}} }

// categories includes the Sysmon events the catalog leaves out (network connections, image loads, DNS queries), so
// their rules count as not covered rather than as unknown logsources.
var categories = map[string][]target{
	"process_creation":          {{chSysmon, []int{1}}, {chSecurity, []int{4688}}},
	"file_change":               sysmon(2),
	"network_connection":        sysmon(3),
	"sysmon_status":             sysmon(4, 16),
	"process_termination":       sysmon(5),
	"driver_load":               sysmon(6),
	"image_load":                sysmon(7),
	"create_remote_thread":      sysmon(8),
	"raw_access_thread":         sysmon(9),
	"process_access":            sysmon(10),
	"file_event":                sysmon(11),
	"registry_add":              sysmon(12),
	"registry_delete":           sysmon(12),
	"registry_set":              sysmon(13),
	"registry_rename":           sysmon(14),
	"registry_event":            sysmon(12, 13, 14),
	"create_stream_hash":        sysmon(15),
	"pipe_created":              sysmon(17, 18),
	"wmi_event":                 sysmon(19, 20, 21),
	"dns_query":                 sysmon(22),
	"file_delete":               sysmon(23, 26),
	"clipboard_capture":         sysmon(24),
	"process_tampering":         sysmon(25),
	"file_block_executable":     sysmon(27),
	"file_block_shredding":      sysmon(28),
	"file_executable_detected":  sysmon(29),
	"ps_script":                 {{chPowerShell, []int{4104}}, {chPowerShell7, []int{4104}}},
	"ps_module":                 {{chPowerShell, []int{4103}}, {chPowerShell7, []int{4103}}}, // not 800, which has other fields and texts (ADR-0264)
	"ps_classic_start":          {{chPSClassic, []int{400}}},
	"ps_classic_provider_start": {{chPSClassic, []int{600}}},
}

// aliases maps the field names a rule uses to those of an event that is not the one the rule was written for. The
// table is closed: on such an event a field it does not list is absent, because an equal name there can mean another
// thing (ProcessId of 4688 is the parent's).
var aliases = map[key]map[string]string{
	{chSecurity, 4688}: {
		"Image":           "NewProcessName",
		"ParentImage":     "ParentProcessName",
		"CommandLine":     "CommandLine",
		"User":            "SubjectUserName",
		"ProcessId":       "NewProcessId",
		"ParentProcessId": "ProcessId",
	},
}

// Fields that are not in Event.Fields but taken from the event itself.
const (
	fieldEventID  = "EventID"
	fieldChannel  = "Channel"
	fieldProvider = "Provider_Name"
)

// fieldUnnamed is how a rule names the values an event gives no name (ADR-0263): any of them. Event.Fields has them as
// Data1, Data2, ... in their order.
const fieldUnnamed = "Data"

var unnamedNames = func() (names [detection.MaxFields]string) {
	for i := range names {
		names[i] = fieldUnnamed + strconv.Itoa(i+1)
	}
	return names
}()

// unnamedOf returns the names in fields of the values that the rule's field name stands for: none unless it is Data, and
// none if the event itself names a value so.
func unnamedOf(name string, fields map[string]string) []string {
	if name != fieldUnnamed {
		return nil
	}
	if _, named := fields[name]; named {
		return nil
	}
	n := 0
	for n < len(unnamedNames) {
		if _, ok := fields[unnamedNames[n]]; !ok {
			break
		}
		n++
	}
	return unnamedNames[:n:n]
}

var catalog = func() map[string][]int {
	m := map[string][]int{}
	for _, q := range detection.Catalog {
		m[q.Channel] = append(m[q.Channel], q.IDs...)
	}
	return m
}()

func logsourceTargets(service, category string) ([]target, string) {
	switch {
	case service != "" && category != "", service == "" && category == "":
		return nil, ReasonLogsource
	case service != "":
		t, ok := services[service]
		if !ok {
			return nil, ReasonLogsource
		}
		return t, ""
	}
	t, ok := categories[category]
	if !ok {
		return nil, ReasonLogsource
	}
	return t, ""
}

// coveredKeys are the (channel, id) pairs of the targets that are in the catalog and that the condition's EventID
// selections allow.
func coveredKeys(targets []target, cond node) []key {
	sel, constrained := eventIDs(cond)
	var keys []key
	for _, t := range targets {
		ids := t.ids
		if ids == nil {
			ids = catalog[t.channel]
		}
		for _, id := range ids {
			if slices.Contains(catalog[t.channel], id) && (!constrained || sel[id]) {
				keys = append(keys, key{t.channel, id})
			}
		}
	}
	return keys
}

// eventIDs is the set of event ids a condition can match, derived from plain EventID selections; constrained is false
// when any id can match. Negations give no constraint, so a rule that filters an id out is not narrowed to it.
func eventIDs(n node) (map[int]bool, bool) {
	switch t := n.(type) {
	case mapSel:
		var set map[int]bool
		for _, f := range t {
			if f.ids == nil {
				continue
			}
			set = intersect(set, f.ids)
		}
		return set, set != nil
	case orNode:
		set := map[int]bool{}
		for _, c := range t {
			s, ok := eventIDs(c)
			if !ok {
				return nil, false
			}
			for id := range s {
				set[id] = true
			}
		}
		return set, true
	case andNode:
		var set map[int]bool
		for _, c := range t {
			if s, ok := eventIDs(c); ok {
				set = intersect(set, s)
			}
		}
		return set, set != nil
	}
	return nil, false
}

func intersect(set, with map[int]bool) map[int]bool {
	out := map[int]bool{}
	for id := range with {
		if set == nil || set[id] {
			out[id] = true
		}
	}
	return out
}

// eventFields names the rule's fields as the events of keys carry them.
func eventFields(used map[string]bool, keys []key) []string {
	set := map[string]bool{}
	for name := range used {
		if name == fieldEventID || name == fieldChannel || name == fieldProvider {
			continue
		}
		for _, k := range keys {
			alias, ok := aliases[k]
			if !ok {
				set[name] = true
			} else if n, ok := alias[name]; ok {
				set[n] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}
