package winevents

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"slices"
	"strconv"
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
// length it draws anew each time: one event alone does not say which script ran.
type scriptPart struct {
	block         string // the process and the ScriptBlockId
	number, total int
	user          string // the SID it ran as
	text          string // as the event's XML has it: not cut, line breaks unchanged
}

// scriptBlock holds the events of one block until its last one has come.
type scriptBlock struct {
	block  string
	since  time.Time
	total  int
	path   string
	user   string
	sum    hash.Hash
	events []detection.Event
}

// takes says whether p continues b: the next number of the same script.
func (b *scriptBlock) takes(ev detection.Event, p *scriptPart) bool {
	return p.number == len(b.events)+1 && p.total == b.total && p.user == b.user && ev.Fields["Path"] == b.path
}

// scriptPartOf is nil for an event that is no script block, or does not say which part of which block it is.
func scriptPartOf(r *renderedEvent, ev detection.Event) *scriptPart {
	if ev.Channel != detection.ScriptBlockChannel || ev.ID != detection.ScriptBlockID || r.EventData == nil {
		return nil
	}
	number, err1 := strconv.Atoi(ev.Fields["MessageNumber"])
	total, err2 := strconv.Atoi(ev.Fields["MessageTotal"])
	id, user := ev.Fields["ScriptBlockId"], r.System.Security.UserID
	if err1 != nil || err2 != nil || number < 1 || number > total || id == "" || user == "" || len(user) > detection.MaxUserLen {
		return nil
	}
	for _, d := range r.EventData.Data {
		if d.Name == "ScriptBlockText" {
			return &scriptPart{block: r.System.Execution.ProcessID + "/" + id, number: number, total: total, user: user, text: d.Raw}
		}
	}
	return nil
}

// addPart lets ev wait until its block is complete, and then names the script in all its events. An event that does not
// continue its block goes on without: a script is named only when all of it was read, in order. The caller holds w.mu.
func (w *Watcher) addPart(ev detection.Event, p *scriptPart) {
	i := slices.IndexFunc(w.blocks, func(b *scriptBlock) bool { return b.block == p.block })
	if i < 0 {
		if p.number != 1 {
			w.events = append(w.events, ev)
			return
		}
		if len(w.blocks) >= maxOpenBlocks {
			w.release(0, "")
		}
		i = len(w.blocks)
		w.blocks = append(w.blocks, &scriptBlock{block: p.block, since: w.now(), total: p.total, path: ev.Fields["Path"],
			user: p.user, sum: sha256.New()})
	}
	b := w.blocks[i]
	if !b.takes(ev, p) {
		w.release(i, "")
		w.events = append(w.events, ev)
		return
	}
	b.sum.Write([]byte(p.text))
	b.events = append(b.events, ev)
	w.waiting++
	if p.number == p.total {
		w.release(i, hex.EncodeToString(b.sum.Sum(nil)))
	}
}

// release passes on the events of the block at i, with the name of the script unless it is empty.
func (w *Watcher) release(i int, script string) {
	b := w.blocks[i]
	w.blocks = slices.Delete(w.blocks, i, i+1)
	w.waiting -= len(b.events)
	for _, ev := range b.events {
		if script != "" {
			ev.Script, ev.User = script, b.user
		}
		w.events = append(w.events, ev)
	}
}

// releaseLate passes on the blocks that waited long enough.
func (w *Watcher) releaseLate() {
	for len(w.blocks) > 0 && w.now().Sub(w.blocks[0].since) >= partWait {
		w.release(0, "")
	}
}
