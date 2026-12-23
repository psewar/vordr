---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for marks on PowerShell scripts; accepted with the merge); proposed by Claude
---

# A PowerShell script is known by its whole text

Extends [ADR-0259](0259-a-match-says-what-ran-and-one-exact-call-can-be-known.md) to the script blocks PowerShell logs
(event 4104). What it decided about marks stays: one rule, one host, a required reason, an end after `keep_days`.

## Context and Problem Statement

Only a process start can be marked as known. A match on a script block stays open, although management tools and signed
modules run such scripts every day, and rules of level high match some of them. An operator then has an alarm that
nobody can answer.

A mark needs to know exactly what it covers. The event of a script block does not offer that by itself:

* PowerShell splits a long script into several events, at a length it draws anew each time. The same script gives other
  events with each run, and a rule matches now one of them and now none.
* The agent cuts each value to 4096 bytes. What stands behind the cut is unknown to the hub.

How does the hub recognize the same script, without a blind spot for one that only looks like it?

## Decision Drivers

* An exception covers what was judged and nothing beside it (ADR-0259).
* The hub gets no more of a script than before, and the host pays little.
* Older hubs, agents and clients keep working.

## Considered Options

1. The agent puts the events of a script block together and sends a hash of the whole text with each of them.
2. The hub hashes the text of the single event.
3. A mark covers the file the script came from.
4. A mark covers scripts with a valid signature of a chosen publisher.

## Decision Outcome

Chosen: **option 1**.

* **The agent** hashes the uncut text of the events of one script block (same process and `ScriptBlockId`) in order.
  When the last one has come, each of them carries `script`, the SHA-256, and `user`, the SID it ran as. When one is
  missing, repeated, or names another file or user, none carries them.
* **Waiting.** The events of an incomplete block wait at most until the first batch after 5 seconds, and at most 32
  blocks wait at a time. Then they go on without `script`: nothing is held back from the rules.
* **The hub** gives a call an `id` over `script`, `user` and the file (`Path`, empty for a script without one), and keeps
  the file and the SID (`UserID`) for the person who judges it. Without `script` a match stays open and has no `id`.
* **Clients** mark it with `known_call` like a process start.

Not chosen:

* **Option 2,** because the events of the same script differ with each run, and because the text is cut.
* **Option 3,** because the file can change between the mark and the next run.
* **Option 4,** because it covers scripts nobody looked at, and the event does not say who signed it.

### Consequences

* Good, because a harmless script of a tool can be marked, and a single changed character is reported again.
* Bad, because a script whose text changes with each run, or with an update of its module, has to be judged again.
* Bad, because the arguments a script was started with are not in the event: a mark covers the script with any of them.
* Bad, because an event dropped over the budget leaves its script open.
* Bad, because Windows writes a control character in the event as `_`: scripts that differ only in that have one hash.
* Neutral: PowerShell can split a character beyond the basic plane, such as an emoji, in two. That script then has
  another hash and stays open.
* Neutral: an older hub ignores `script` and `user`; with an older agent script blocks stay open as before.

### Confirmation

* `internal/winevents`: `TestAScriptHasOneNameHoweverItIsSplit`, `TestAnIncompleteScriptHasNoName`,
  `TestTakeWaitsForTheRestOfAScript`, `TestScriptsLoggedAtTheSameTime`, `TestWaitingScriptsAreBounded`, and on Windows
  `TestARealScriptHasOneName` with PowerShell itself.
* `internal/hub`: `TestAKnownScriptCoversOnlyItself`, `TestAScriptThatIsNotExactHasNoID`, `TestTheIDOfAStartStays`.
