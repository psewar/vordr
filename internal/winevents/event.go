package winevents

import (
	"encoding/xml"
	"maps"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/detection"
)

type renderedEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID string `xml:"EventRecordID"`
		Execution     struct {
			ProcessID string `xml:"ProcessID,attr"`
		} `xml:"Execution"`
		Security struct {
			UserID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	EventData *struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
			Raw   string `xml:",innerxml"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData *struct {
		Elements []element `xml:",any"`
	} `xml:"UserData"`
}

type element struct {
	XMLName  xml.Name
	Text     string    `xml:",chardata"`
	Children []element `xml:",any"`
}

// parseEvent turns the XML that EvtRender gives for one event into the event the agent forwards. It refuses XML that
// does not parse or lacks the event id, the record number or the time. The part is nil unless the event is one of a
// PowerShell script block.
func parseEvent(channel string, raw []byte) (detection.Event, *scriptPart, bool) {
	var r renderedEvent
	if xml.Unmarshal(raw, &r) != nil {
		return detection.Event{}, nil, false
	}
	id, err := strconv.Atoi(strings.TrimSpace(r.System.EventID))
	if err != nil || id < 0 {
		return detection.Event{}, nil, false
	}
	record, err := strconv.ParseUint(strings.TrimSpace(r.System.EventRecordID), 10, 64)
	if err != nil {
		return detection.Event{}, nil, false
	}
	created, err := time.Parse(time.RFC3339Nano, r.System.TimeCreated.SystemTime)
	if err != nil {
		return detection.Event{}, nil, false
	}
	ev := detection.Event{
		Channel:  channel,
		ID:       id,
		Record:   record,
		Time:     created.UTC(),
		Provider: cut(r.System.Provider.Name, detection.MaxProviderLen),
	}
	f := fields{}
	if r.EventData != nil {
		unnamed := 0
		for _, d := range r.EventData.Data {
			name := d.Name
			if name == "" {
				unnamed++
				name = "Data" + strconv.Itoa(unnamed)
			}
			if isScriptText(ev, name) {
				f.put(name, d.Value) // Take cuts it into pieces
				continue
			}
			f.add(name, d.Value)
		}
	}
	if r.UserData != nil && len(r.UserData.Elements) > 0 {
		for _, c := range r.UserData.Elements[0].Children {
			f.add(c.XMLName.Local, strings.TrimSpace(c.Text))
		}
	}
	if len(f) > 0 {
		ev.Fields = f
	}
	return ev, scriptPartOf(&r, ev), true
}

type fields map[string]string

// add takes the longest value any hub does; Take cuts it to what its hub takes.
func (f fields) add(name, value string) { f.put(name, cut(value, detection.MaxLongFieldLen)) }

func (f fields) put(name, value string) {
	name = cut(name, detection.MaxFieldNameLen)
	if len(f) >= detection.MaxFields || name == "" {
		return
	}
	if _, seen := f[name]; seen {
		return
	}
	f[name] = value
}

// cutFields cuts the values of ev to at most limit bytes, but for the text of a script block, which goes in pieces.
func cutFields(ev detection.Event, limit int) detection.Event {
	ev.Fields = maps.Clone(ev.Fields) // the event may stay for the next Take
	for name, value := range ev.Fields {
		if !isScriptText(ev, name) {
			ev.Fields[name] = cut(value, limit)
		}
	}
	return ev
}

// longText is how many bytes the values of ev take that not every hub takes whole.
func longText(ev detection.Event) int {
	n := 0
	for name, value := range ev.Fields {
		if len(value) > detection.MaxFieldLen && !isScriptText(ev, name) {
			n += len(value)
		}
	}
	return n
}

func isScriptText(ev detection.Event, name string) bool {
	return name == detection.ScriptText && ev.IsScriptBlock()
}

// cut shortens s to at most n bytes without splitting a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
