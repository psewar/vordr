---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, accepted with the merge); proposed by Claude
---

# The rules see a command line of any length

Extends the live detection of [ADR-0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md) and
closes what [ADR-0261](0261-the-rules-see-the-whole-text-of-a-powershell-script.md) left open: values other than the text
of a script. Marks on calls ([ADR-0259](0259-a-match-says-what-ran-and-one-exact-call-can-be-known.md)) stay as they are.

## Context and Problem Statement

The agent cuts each value of an event to 4096 bytes. A command line in Windows can have 32 767 characters. Whoever puts
4 KiB of harmless arguments in front of a command hides it from every rule. That holds for a process start (Security
4688, Sysmon 1) and for the classic PowerShell log, and as well for the other places a command line stands in: a new
service, a scheduled task, a WMI subscription.

A hub refuses a whole message for one value beyond its bound, so an agent cannot just send more.

How do the rules see all of it, at the same ceiling for host and network?

## Decision Drivers

* A pattern is found wherever it stands in a command line, whatever event carries it.
* An older hub gets what it got before, and refuses nothing.
* Two commands that differ only behind a cut never pass for one; marks a person has set stay valid.
* The buffer and the size of a message stay bounded, and what is lost is counted.

## Considered Options

1. Every value may be as long as the longest command line, at a hub that announces it.
2. Only the fields known to hold a command line may be longer.
3. The agent sends a long value in overlapping pieces, as a script to an older hub (ADR-0261).

## Decision Outcome

Chosen: **option 1**.

* **The bound.** A value may have 96 KiB: 32 767 characters of UTF-16 take at most three bytes each in UTF-8. The text of a
  script block keeps its own bound of 256 KiB.
* **Older hubs.** The hub announces the feature `long_fields`. The agent keeps the values whole and cuts them when it
  sends: to a hub without the feature to 4096 bytes, as before.
* **Messages.** What does not fit into a message (2 MiB) waits for the next one. Should an event alone be larger, all its
  values are cut to 4096 bytes instead of losing it. Windows writes no event of that size.
* **The buffer.** With 4 MiB waiting in values longer than 4096 bytes, as much as two messages carry, further events come
  with their values cut to 4096 bytes and count as dropped. So no event is missing that came before, and the view shows
  that the rules did not see all. Scripts have their own bound and do not keep command lines out.
* **Marks.** A start with a value beyond 4092 bytes still gets no `id`. The hub cannot tell whether such a value is whole:
  an older agent cuts it, and what logs a start may do so too, as Sysmon has done with long command lines. Every `id`
  given so far stays the same.

Not chosen:

* **Option 2,** because agent and hub would need the same list of fields, and one it lacks would be a gap nobody sees. The
  message bounds what a hub takes either way.
* **Option 3,** because a rule with several conditions, a `not`, or a look at the end of the line would decide on a piece,
  and one start would count several times.

### Consequences

* Good, because padding in front of a command no longer hides it, in any event of the catalog.
* Good, because the hub evaluates as before: only a bound changes.
* Bad, because a start with a long command line cannot be marked as known, now that more of them can match.
* Bad, because the agent sends more of each command line to the hub, secrets in it included. The hub keeps no more of it
  than before: 512 bytes of a match.
* Bad, because the view shows the start of the value, not the place the rule matched.
* Bad, because a host that keeps starting programs with very long command lines fills its messages sooner, and other events
  wait longer behind them. The ceiling, one message of 2 MiB every 30 seconds, stays.
* Neutral: what Windows or Sysmon does not log, no rule sees. The classic PowerShell log, for example, takes no entry
  beyond about 31 800 characters.
* Neutral: hub and agent can be updated in any order; the whole value needs both.

### Confirmation

* `internal/winevents`: `TestAPatternIsFoundAnywhereInACommandLine` (at any place of a line of 32 767 characters, for
  process starts, a new service and the classic PowerShell log, for new and older hubs),
  `TestLongCommandLinesFitIntoMessages`, `TestAnEventBeyondAMessageIsCut`, `TestBufferedLongValuesAreBounded`, and on
  Windows `TestARealCommandLineIsWhole` with PowerShell itself.
* `internal/hub`: `TestTheEndOfALongCommandLineMatches`, `TestLongCommandLinesAreNotOneCall`,
  `TestTheIDOfAStartStays`, `TestEventsAreRefusedWhole`.
* `internal/agent`: `TestEventsAskForWhatTheHubTakes`.
