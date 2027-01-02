package software

import (
	"maps"
	"time"
)

// Interval is the time between two looks, TargetInterval that for the services of an appliance, where each look is a login
// (ADR-0290), and LookTimeout what one may take.
const (
	Interval       = time.Minute
	TargetInterval = 5 * time.Minute
	LookTimeout    = 30 * time.Second
)

// unsteadyLooks: an entry no two looks in a row agreed on for so long is reported as it is. A container that crashes and
// starts again all the time would otherwise never show.
const unsteadyLooks = 5

// Settler reports a change once two looks in a row agree on it, each entry for itself: what is over within a minute, such
// as a restart, changes nothing, and one restless container holds back no other.
type Settler struct {
	Config Config
	at     time.Time
	kinds  map[Kind]*settling
}

type settling struct {
	settled  Found
	known    bool // settled holds something
	last     Found
	looked   bool
	unsteady map[string]int
}

// Add takes a look in.
func (s *Settler) Add(look Look, at time.Time) {
	if s.kinds == nil {
		s.kinds = map[Kind]*settling{}
	}
	s.at = at
	for k, f := range look {
		st := s.kinds[k]
		if st == nil {
			st = &settling{unsteady: map[string]int{}}
			s.kinds[k] = st
		}
		st.add(f)
	}
}

func (st *settling) add(now Found) {
	before, looked := st.last, st.looked
	st.last, st.looked = now, true
	if !looked || before.Unread != now.Unread {
		return
	}
	if now.Unread != "" {
		st.settled, st.known = now, true
		clear(st.unsteady)
		return
	}
	settled := map[string]Entry{}
	if st.settled.Unread == "" {
		maps.Copy(settled, st.settled.Entries)
	}
	names := map[string]bool{}
	for _, m := range []map[string]Entry{settled, before.Entries, now.Entries} {
		for n := range m {
			names[n] = true
		}
	}
	for n := range names {
		b, inBefore := before.Entries[n]
		e, inNow := now.Entries[n]
		if b != e || inBefore != inNow {
			if st.unsteady[n]++; st.unsteady[n] < unsteadyLooks {
				continue
			}
			if inBefore && b.Down && !e.Down {
				e, inNow = b, true // of the two, the one that says that something is wrong
			}
		}
		delete(st.unsteady, n)
		if inNow {
			settled[n] = e
		} else {
			delete(settled, n)
		}
	}
	st.settled, st.known = Found{Entries: settled, RunningOnly: now.RunningOnly}, true
}

// Report is what two looks agreed on; false before that for every kind.
func (s *Settler) Report() (Report, bool) {
	look := Look{}
	for _, k := range s.Config.Kinds() {
		st := s.kinds[k]
		if st == nil || !st.known {
			return Report{}, false
		}
		look[k] = st.settled
	}
	return report(s.Config, look, s.at), true
}
