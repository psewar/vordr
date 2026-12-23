---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked that rules see the whole script; accepted with the merge); proposed by Claude
---

# The rules see the whole text of a PowerShell script

Extends the live detection of [ADR-0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md) and
builds on [ADR-0260](0260-a-powershell-script-is-known-by-its-whole-text.md), in which the agent already puts the events
of a script together to name it. Names and marks stay as they are.

## Context and Problem Statement

The agent cuts each value of an event to 4096 bytes. PowerShell logs a long script in several events (4104) of about
10 000 to 20 000 characters, split at another place each time, and the hub evaluates its rules on each event alone. So
the rules see only the start of each part:

* Whoever puts a comment of 4 KiB in front of a command hides the command from every rule.
* The same script matches with one split and not with the next.
* A rule that needs two texts, or excludes one with `not`, decides on a part and not on the script.

How do the rules see all of a script, at the same ceiling for host and network?

## Decision Drivers

* A pattern is found wherever it stands and however PowerShell splits the script.
* A rule with several conditions is evaluated on the whole script; one run counts once.
* The budget, the buffer and the size of a message stay bounded, and what is lost is counted.
* Older hubs and agents keep working.

## Considered Options

1. The agent sends a script as one event with its whole text, and overlapping pieces only where that is not possible.
2. The agent sends every text in overlapping pieces of at most 4096 bytes.
3. The agent sends the parts uncut, and the hub puts them together.
4. The agent evaluates the rules on scripts itself.

## Decision Outcome

Chosen: **option 1**.

* **One event per script.** The agent joins the parts of a script block and sends the first event with the text of all of
  them as `ScriptBlockText`, up to 256 KiB. It joins them before it decodes the XML, so the text is the same with every
  split, except where PowerShell splits an emoji or the like in two (ADR-0260).
* **A longer script** comes in pieces of 256 KiB, each repeating the last quarter of the one before. They carry the same
  record number, and the hub counts a rule once for the pieces of one message.
* **An incomplete script** (a part was lost to the budget) goes on without a name, as ADR-0260 decided. The parts that
  were read one after the other stay together.
* **Older hubs.** The hub announces the feature `script_text`. To a hub without it the agent sends pieces of at most 4096
  bytes, which overlap in the same way: a single pattern is found there too.
* **Bounds.** 256 KiB fit into one message (2 MiB) even if JSON writes every character with six bytes. What does not fit
  into a message waits for the next one and is no longer dropped. With 8 MiB of script text waiting, further scripts
  count as dropped; events of other channels still come. The budget counts events as before.

Not chosen:

* **Option 2** alone, because a rule with several conditions would decide on 4 KiB of the script, a `not` would miss what
  it excludes, and one run would count several times. It serves older hubs, where there is nothing better.
* **Option 3,** because the hub would keep the parts of every host across messages, and the agent joins them anyway.
* **Option 4,** for the reasons ADR-0251 gives against rules on the host.

### Consequences

* Good, because neither the place of a pattern nor the split decides whether a rule matches.
* Good, because the hub evaluates as before: only the bound of one field changes.
* Bad, because a rule whose conditions are further apart than a piece of a script beyond 256 KiB does not match, and one
  on the start or end of the text looks at the piece.
* Bad, because the agent now sends the whole text of each script to the hub, secrets in it included. The hub keeps no
  more of it than before: 512 bytes of a match.
* Bad, because the view shows the start of the script, not the place the rule matched.
* Bad, because the hub compares more text. Its ceiling, one message of 2 MiB per host every 30 seconds, stays.
* Neutral: a rule can match scripts now that it did not see before. Harmless ones can be marked as known (ADR-0260).
* Neutral: every other value, such as a command line, is still cut to 4096 bytes.
* Neutral: hub and agent can be updated in any order; an older agent sends the cut parts as before.

### Confirmation

* `internal/winevents`: `TestAPatternIsFoundWhereverItStands` (at any place, with random splits and one inside the
  pattern, for new and older hubs), `TestARuleSeesTheWholeScript`, `TestPiecesOverlap`, `TestLongScriptsFitIntoMessages`,
  `TestBufferedTextIsBounded`, `TestAnIncompleteScriptHasNoName`, `TestAnEventThatIsNoPartIsNotCut`, and on Windows
  `TestARealScriptHasOneName` with PowerShell itself.
* `internal/hub`: `TestEventsAreRefusedWhole`, `TestPiecesOfAScriptCountOnce`, `TestDetectionThroughTheHub`.
* `internal/agent`: `TestEventsAskForWhatTheHubTakes`.
