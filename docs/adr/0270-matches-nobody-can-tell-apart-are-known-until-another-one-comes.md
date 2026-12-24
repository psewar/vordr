---
status: accepted
date: 2026-12-24
decision-makers: maintainer (2026-12-24, asked for it; accepted with the merge); proposed by Claude
---

# Matches nobody can tell apart are known until another one comes

Extends [ADR-0259](0259-a-match-says-what-ran-and-one-exact-call-can-be-known.md), where the matches without an `id` could not be
marked. A mark on a call with an `id` stays as
[ADR-0267](0267-a-known-call-is-known-on-every-host-and-for-every-rule-it-had-matched.md) has it.

## Context and Problem Statement

A rule's matches on a host are split by what ran. What has no exact call goes into one entry without an `id`: starts with a command
line that may be cut, kinds of events that name no process, scripts the agent did not read completely, and what an older agent
or hub left behind. This rest stays open, whatever a person finds out about it, until its last match is older than `keep_days`.

A host with such an entry of level high therefore shows an alarm for weeks after its cause is explained or gone, and a new alarm
on it does not stand out. How does a person close what they have looked at, without hiding what comes next?

## Decision Drivers

* What a person did not see stays open (ADR-0267).
* An exception covers what was judged and nothing beside it (ADR-0259).
* Older clients keep working.

## Considered Options

1. The rest can be marked, and the next match in it opens it again.
2. The rest can be marked like a call, for as long as it goes on.
3. A shorter `keep_days`.
4. A person deletes matches.

## Decision Outcome

Chosen: **option 1**.

* **What the mark covers.** The matches without an `id` of one rule on one host, as many as the person saw. The next one that is
  counted there opens all of them again, also a late one from before the mark, and also an open call that loses its `id` because the
  host has too many.
* **The person's count.** `known_call` with an empty `call` marks the rest. It carries `count`, the number the person saw. When the
  rest has another by then, the hub refuses with `call_changed`, so nobody closes a match that came while they were reading.
* **As for a call:** a reason is required, the roles are operate and admin, the event log says who and why, and the mark can be taken
  back.
* **Where it is kept.** With the host's matches in `<state_dir>/detection`. It goes with them after `keep_days`.
* **Clients.** The hub names the feature `known_rest`. The view has the mark in `known`, as for a call, so an older client shows
  the rest as known; it can neither set the mark nor take it back.

Not chosen:

* **Option 2,** because nobody knows what the next match in the rest is: it could be anything the rule matches.
* **Option 3,** because marks end after `keep_days` too, and a tool that runs once a month would have to be marked each time.
* **Option 4,** because a deleted match can no longer be looked up, and nothing says who judged it.

### Consequences

* Good, because a host whose alarms are all explained shows none.
* Bad, because the view shows only the newest match of the rest. The person judges the others by the count, the times and what else
  they know.
* Neutral: a rest that grows all the time, such as a scheduled task with a very long command line, is open again soon after each mark.
* Neutral: a hub from before this decision opens every marked rest when it starts.

### Confirmation

* `internal/hub`: `TestTheRestIsKnownUntilMoreOfItComes`, `TestTheMarkOfTheRestIsTakenBack`, `TestACallWithoutRoomOpensTheRest`,
  `TestKnownCallThroughTheHub`.
