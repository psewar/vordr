// Package detection is what agent and hub share about live detection (ADR-0251): the Windows events an agent reads and
// forwards, and the bounds the hub holds them to. The agent judges nothing; the hub evaluates its Sigma rules on what
// arrives and keeps only the matches.
package detection

import "time"

// Event is one Windows event as the agent forwards it. Fields holds the named values of EventData or UserData; an
// event without names (classic providers) has them as Data1, Data2, ... in their order.
//
// A PowerShell script that Windows logs in several events arrives as one: the first of them, with the text of all as
// ScriptText. A text longer than the hub takes arrives in pieces that overlap, with the same Record (ADR-0261).
type Event struct {
	Channel  string            `json:"channel"`
	ID       int               `json:"id"`
	Record   uint64            `json:"record"`
	Time     time.Time         `json:"time"`
	Provider string            `json:"provider,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
	// Script and User are set for a PowerShell script block that the agent read completely (ADR-0260). Script is the
	// SHA-256 of the whole script, over all the events PowerShell splits it into; User is the SID it ran as.
	Script string `json:"script,omitempty"`
	User   string `json:"user,omitempty"`
	// Signer is a Signer... code when the text of that script carries the valid signature of the publisher (ADR-0268).
	Signer string `json:"signer,omitempty"`
}

// SignerMicrosoft: signed by Microsoft itself, up to one of its own root certificates.
const SignerMicrosoft = "microsoft"

// ScriptBlockChannel and PowerShell7Channel are the logs of Windows PowerShell and of PowerShell 7, which write the same
// events (ADR-0265). ScriptBlockID is the event with a script they ran, ScriptText its field with the text.
const (
	ScriptBlockChannel = "Microsoft-Windows-PowerShell/Operational"
	PowerShell7Channel = "PowerShellCore/Operational"
	ScriptBlockID      = 4104
	ScriptText         = "ScriptBlockText"
)

// IsScriptBlock says whether e is a script that one of the two logged.
func (e Event) IsScriptBlock() bool {
	return e.ID == ScriptBlockID && (e.Channel == ScriptBlockChannel || e.Channel == PowerShell7Channel)
}

// ChannelState says whether the agent can read a channel of the catalog.
type ChannelState string

const (
	ChannelOK ChannelState = "ok"
	// ChannelMissing: the channel does not exist on the host, e.g. Sysmon or PowerShell 7 is not installed. The agent
	// looks for it every minute (ADR-0266).
	ChannelMissing ChannelState = "missing"
	// ChannelDenied: the channel exists, but the agent may not read it; it tries again with its next start.
	ChannelDenied ChannelState = "denied"
	// ChannelFailed: subscribing or reading failed for another reason; the agent tries again every minute.
	ChannelFailed ChannelState = "failed"
)

// Channel is the state of one catalog channel on the host.
type Channel struct {
	Name  string       `json:"name"`
	State ChannelState `json:"state"`
}

// Query is one channel of the catalog and the event ids read from it. Windows filters by them before the agent sees an
// event, so an id that is not listed costs the host nothing.
type Query struct {
	Channel string
	IDs     []int
}

// Catalog is what an agent reads: the events the Sigma rules for Windows look at, without those that come by the
// thousand on an ordinary server (Sysmon network connections, image loads and DNS queries). A rule on an event that is
// not listed never matches; the hub counts such rules as not covered.
var Catalog = []Query{
	{Channel: "Security", IDs: []int{
		1102, 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4699, 4700, 4702, 4719, 4720, 4722, 4723, 4724, 4725, 4726,
		4728, 4732, 4738, 4740, 4756, 4768, 4769, 4771, 4776, 4781, 5140,
	}},
	{Channel: "System", IDs: []int{104, 7034, 7040, 7045}},
	{Channel: ScriptBlockChannel, IDs: []int{4103, ScriptBlockID}}, // 4103: a call of a cmdlet (ADR-0264)
	{Channel: PowerShell7Channel, IDs: []int{4103, ScriptBlockID}},
	{Channel: "Windows PowerShell", IDs: []int{400, 403, 600, 800}},
	{Channel: "Microsoft-Windows-Sysmon/Operational", IDs: []int{
		1, 2, 6, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29,
	}},
	{Channel: "Microsoft-Windows-Windows Defender/Operational", IDs: []int{1006, 1015, 1116, 1117, 5001, 5007, 5010, 5012}},
	{Channel: "Microsoft-Windows-WMI-Activity/Operational", IDs: []int{5857, 5858, 5859, 5860, 5861}},
	{Channel: "Microsoft-Windows-TaskScheduler/Operational", IDs: []int{106, 129, 140, 141, 200, 201}},
	{Channel: "Microsoft-Windows-Bits-Client/Operational", IDs: []int{3, 59, 60}},
}

// Bounds of what an agent sends and the hub takes (ADR-0195). An agent cuts a longer value to what its hub takes
// (Limits) and leaves out fields beyond MaxFields; the hub refuses a message that still exceeds them.
const (
	MaxEventsPerMessage = 500
	MaxFields           = 64
	MaxFieldNameLen     = 64
	// MaxFieldLen bounds a value at a hub that did not announce wire.FeatureLongFields.
	MaxFieldLen = 4096
	// MaxLongFieldLen bounds it at one that did: the longest command line of Windows, 32 767 characters of UTF-16, of
	// which each takes at most three bytes in UTF-8 (ADR-0262).
	MaxLongFieldLen = 96 << 10
	// MaxScriptTextLen bounds the ScriptText of a script block instead, at a hub that announced wire.FeatureScriptText.
	// Written as JSON, where one character can take six bytes, it still fits into one message.
	MaxScriptTextLen = 256 << 10
	MaxChannelLen    = 128
	MaxProviderLen   = 128
	MaxScriptLen     = 64  // a SHA-256 in hex
	MaxUserLen       = 184 // the longest SID
	MaxChannels      = 32
	// DefaultEventsPerMinute and MaxEventsPerMinute: the agent's budget (agent.yaml detection.max_events_per_minute).
	// What comes beyond it in a minute is not read further but counted as dropped, so that a flood of events costs the
	// host no more than the budget.
	DefaultEventsPerMinute = 600
	MaxEventsPerMinute     = 10000
	// MaxDropped bounds the count of one message. After a long time without a hub it can be higher; the agent then
	// sends MaxDropped, since the hub would refuse the events along with a higher one.
	MaxDropped = 60 * MaxEventsPerMinute
)

// Limits is how many bytes of a value a hub takes: of the ScriptText of a script block, and of any other field.
type Limits struct{ Script, Field int }

// Batch is what an agent sends with one events message: the events since the last one, how many it dropped over its
// budget or buffer in that time, and the state of every catalog channel. Dropped also counts an event that goes with cut
// values because too many long ones waited: the rules did not see all of it.
type Batch struct {
	Events   []Event   `json:"events,omitempty"`
	Dropped  int       `json:"dropped,omitempty"`
	Channels []Channel `json:"channels,omitempty"`
}
