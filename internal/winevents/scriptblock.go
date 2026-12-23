package winevents

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/detection"
)

const (
	// partWait is how long the first events of a script block wait for the rest. PowerShell logs them in one go, so a
	// block that is still incomplete then lost events to the budget.
	partWait = 5 * time.Second
	// maxOpenBlocks bounds the script blocks that wait at the same time.
	maxOpenBlocks = 32
)

// scriptPart is one event of a PowerShell script block (4104). PowerShell splits a long block into several events, at a
// length it draws anew each time: one event alone does not say which script ran, and a rule may need the text of two.
type scriptPart struct {
	block         string // the process and the ScriptBlockId
	number, total int
	user          string // the SID it ran as
	text          string // as the event's XML has it: not cut, line breaks unchanged
}

// scriptBlock joins consecutive events of one block until its last one has come.
type scriptBlock struct {
	block       string
	since       time.Time
	first, next int // the number of the first event read, and of the one that continues it
	total       int
	path        string
	user        string
	event       detection.Event // the first event read
	raw         strings.Builder
}

// takes says whether p continues b: the next number of the same script.
func (b *scriptBlock) takes(ev detection.Event, p *scriptPart) bool {
	return p.number == b.next && p.total == b.total && p.user == b.user && ev.Fields["Path"] == b.path
}

// scriptPartOf is nil for an event that is no script block, or does not say which part of which block it is.
func scriptPartOf(r *renderedEvent, ev detection.Event) *scriptPart {
	if !ev.IsScriptBlock() || r.EventData == nil {
		return nil
	}
	number, err1 := strconv.Atoi(ev.Fields["MessageNumber"])
	total, err2 := strconv.Atoi(ev.Fields["MessageTotal"])
	id, user := ev.Fields["ScriptBlockId"], r.System.Security.UserID
	if err1 != nil || err2 != nil || number < 1 || number > total || id == "" || user == "" || len(user) > detection.MaxUserLen {
		return nil
	}
	if _, ok := ev.Fields[detection.ScriptText]; !ok {
		return nil
	}
	for _, d := range r.EventData.Data {
		if d.Name == detection.ScriptText {
			return &scriptPart{block: r.System.Execution.ProcessID + "/" + id, number: number, total: total, user: user, text: d.Raw}
		}
	}
	return nil
}

// addPart joins ev to its block, which goes on as one event when its last part has come. A part that does not continue
// the block starts another one: what was read in order stays together. The caller holds w.mu.
func (w *Watcher) addPart(ev detection.Event, p *scriptPart) {
	i := slices.IndexFunc(w.blocks, func(b *scriptBlock) bool { return b.block == p.block })
	if i >= 0 && !w.blocks[i].takes(ev, p) {
		w.release(i)
		i = -1
	}
	if i < 0 {
		if len(w.blocks) >= maxOpenBlocks {
			w.release(0)
		}
		i = len(w.blocks)
		w.blocks = append(w.blocks, &scriptBlock{block: p.block, since: w.now(), first: p.number, next: p.number,
			total: p.total, path: ev.Fields["Path"], user: p.user, event: ev})
	}
	b := w.blocks[i]
	b.raw.WriteString(p.text)
	b.next++
	w.waiting++
	if p.number == p.total {
		w.release(i)
	}
}

// release passes on the block at i as one event with the text of all its parts. It names the script when none is missing
// (ADR-0260).
func (w *Watcher) release(i int) {
	b := w.blocks[i]
	w.blocks = slices.Delete(w.blocks, i, i+1)
	w.waiting -= b.next - b.first
	raw, ev := b.raw.String(), b.event
	ev.Fields[detection.ScriptText] = textOf(raw)
	if b.first == 1 && b.next > b.total {
		sum := sha256.Sum256([]byte(raw))
		ev.Script, ev.User = hex.EncodeToString(sum[:]), b.user
		w.askSigner(ev.Script, raw)
	}
	w.events = append(w.events, ev)
}

// textOf reads the joined XML of several events as if it had been one: a line break split between two of them stays one.
func textOf(raw string) string {
	var t struct {
		Text string `xml:",chardata"`
	}
	if xml.Unmarshal([]byte("<t>"+raw+"</t>"), &t) != nil {
		return raw // each part parsed on its own, so this does not happen; the rules see the text in any case
	}
	return t.Text
}

// releaseLate passes on the blocks that waited long enough.
func (w *Watcher) releaseLate() {
	for len(w.blocks) > 0 && w.now().Sub(w.blocks[0].since) >= partWait {
		w.release(0)
	}
}

// nextPiece cuts the text of a script block to at most limit bytes and returns what is left for the next piece, nil after
// the last one. Each piece repeats the last quarter of the one before, so that a pattern up to that length is whole in
// one of them.
func nextPiece(ev detection.Event, limit int) (piece detection.Event, rest *detection.Event) {
	text := ev.Fields[detection.ScriptText]
	if !ev.IsScriptBlock() || len(text) <= limit {
		return ev, nil
	}
	head := cut(text, limit)
	left := withText(ev, text[len(cut(head, limit-limit/4)):])
	return withText(ev, head), &left
}

func withText(ev detection.Event, text string) detection.Event {
	ev.Fields = maps.Clone(ev.Fields)
	ev.Fields[detection.ScriptText] = text
	return ev
}
