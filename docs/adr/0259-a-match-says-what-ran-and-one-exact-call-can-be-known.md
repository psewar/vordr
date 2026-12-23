---
status: accepted
date: 2026-12-22
decision-makers: maintainer (2026-12-22, accepted with the merge); proposed by Claude
---

# A match says what ran, and one exact call can be marked as known

Extends the live detection of [ADR-0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md),
which stays as it is: rules, catalog and budget do not change. Follows
[ADR-0258](0258-the-agents-powershell-scripts-stand-in-plain-text-on-the-command-line.md): no rule is switched off and
no process is exempt.

## Context and Problem Statement

Sigma rules match ordinary administration as well as an attack. Vördr was a case itself: its PowerShell scripts, and
`appcmd list apppool /xml` for the live view
([ADR-0256](0256-a-host-shows-its-load-and-its-services-while-someone-watches.md)), looked like an attack until the
agent asked in a plainer form. The scripts and tools of others, such as a nightly export or a setup, cannot all be
changed that way. A list full of such matches hides the one that matters.

The hub keeps one entry per rule with only the fields the rule looks at. So nobody sees which program started the
matched one, and leaving out a rule would hide the real attack with it. How does an operator tell harmless matches
from others, and get the harmless ones out of the way without a blind spot?

## Decision Drivers

* An exception covers what was judged and nothing beside it.
* Nothing disappears: what is explained stays visible, with who explained it.
* No process is exempt by itself, the agent included (ADR-0258).
* Older hubs, agents and clients keep working.

## Considered Options

1. The hub splits a rule's matches by the exact process start, and a client marks a single start as known.
2. Exceptions per rule, or patterns for paths and command lines, in `hub.yaml`.
3. Vördr avoids commands that rules match.
4. The agent notes the commands it starts itself, and the hub takes their matches as explained.

## Decision Outcome

Chosen: **option 1**.

* **Who started it.** Of a process start (Security 4688, Sysmon 1) the hub also keeps the program, command line, parent
  process and user, and with Sysmon the parent's command line, each cut to 512 bytes as before.
* **Calls.** Each match carries `calls`: one with an `id` per exact start, one without for the rest. The `id` is a
  hash over the program, command line, parent process and user. A start that lacks one of them, or whose value is as
  long as an agent sends at most and so may be cut, gets no `id`.
* **Known calls.** `known_call {request_id, node, rule, call, known, reason}` marks one call of one rule on one host, or
  takes the mark back. Roles operate and admin may; a reason is required; the event log has who, what and why. The hub
  announces the feature `known_call` to clients that may.
* **A mark ends by itself** with the call it is on: when that did not happen for `keep_days`, it is reported again on
  its return.
* **Bounds.** At most 100 calls with an `id` and 50 known ones per host. Beyond that the oldest open calls count with
  the rest of their rule, where they stay open; a known one is never displaced by an open one.
* **Clients** decide what they raise: whatever is not known asks for a person.

Not chosen:

* **Option 2,** because a pattern covers what nobody looked at, and an attacker only has to fit it.
* **Option 3** alone, because not every command has a form that no rule matches, and because rules change. Where a
  plainer form exists, as in ADR-0258, it stays the better answer.
* **Option 4,** because code that runs inside the agent's process could note its own starts and go unseen, the reason
  ADR-0258 exempts no process. Little is left to gain: the agent's fixed commands can be marked like any other.

### Consequences

* Good, because the first question about a match, who started it, has an answer in the view.
* Good, because a changed command line, parent or user is reported although a similar call is known.
* Bad, because command lines and user names of matched starts are now always kept, also where the rule does not look at
  them. A command line can hold a secret; every approved client sees it, as before with the rules that look at it.
* Bad, because a program with changing arguments cannot be marked once for all.
* Bad, because a harmless call has to be marked on each host where it happens.
* Neutral: only the hub changes; every agent serves. Matches kept by an earlier hub count as open.

### Confirmation

* `internal/hub`: `TestAKnownCallCoversOnlyItself`, `TestACallThatIsNotExactHasNoID`,
  `TestCallsAreBounded`, `TestAnOldMatchIsOpen`, `TestKnownCallThroughTheHub`.
