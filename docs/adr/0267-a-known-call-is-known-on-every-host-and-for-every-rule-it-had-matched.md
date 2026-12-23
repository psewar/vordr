---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for fewer false alarms and chose this; accepted with the merge); proposed by Claude
---

# A known call is known on every host and for every rule it had matched

Changes the reach of a mark from
[ADR-0259](0259-a-match-says-what-ran-and-one-exact-call-can-be-known.md), which was one rule on one host, and what
[ADR-0260](0260-a-powershell-script-is-known-by-its-whole-text.md) took over from it. The rest of both stays: a mark covers one
exact call, needs a reason, and ends when the call no longer happens.

## Context and Problem Statement

The same management tool runs on every host, and one of its scripts matches several rules. With a mark per rule and host, a
person judges the same script again for each of them, and the list of open calls grows with the number of hosts. Who has to
confirm the same thing dozens of times stops reading.

Some calls cannot be marked for good at all, because a part of them is drawn anew for each run: a build agent writes its
script to a file with a random name, and .NET gives its compiler the arguments in one. Others differ on each host only in the
name of the computer account under which the system runs.

How does one judgement hold wherever the same thing runs, without a blind spot?

## Decision Drivers

* An exception covers what was judged and nothing beside it (ADR-0259).
* The same call is judged once.
* What a person did not see stays open.
* Older agents and clients keep working.

## Considered Options

1. A mark holds on every host, for the rules the call had matched when it was set.
2. A mark holds on every host and for every rule, also later ones.
3. The client sends the same mark for each host and rule.
4. Patterns for paths and command lines in `hub.yaml`.

## Decision Outcome

Chosen: **option 1**.

* **One list of marks.** The hub keeps them in `<state_dir>/detection-known.json`: the `id` of the call, the rules, who, when
  and why, and when a host last ran it. `known_call` names one host and one rule, where the person saw the call. The mark
  covers every rule under which any host shows it, and the event log names them. Taking it back ends all of it.
* **A new rule opens the call again.** When a rule matches a known call that had not matched it before, the call is open under
  that rule. A script that a later rule recognizes as malicious is not hidden by an earlier judgement. Marking it again adds
  the rule, and the newest reason counts for the whole mark.
* **It ends** when no host ran the call for `keep_days`.
* **What the `id` leaves out.** In its place stands a fixed word; the views show the value as logged:
  * in a command line, the name of a file directly in a folder `Temp` or `_temp`, with the numbered folder of a session, when
    it is a GUID with `.ps1`, or eight random characters with `.cmdline` in the form .NET uses for its compiler
  * in the file of a script, a folder or file named by a GUID; the text of the script is in the `id` as before
  * the user of a process start in the Security log, when it is the system, the local service or the network service: their
    SID stands for the name, which holds the computer or depends on the language
* **Nothing else is left out.** A GUID in braces names a class or a product and stays. So does the random name of a program:
  a program with such a name in `Temp` is what malware looks like.
* **Bounds.** 500 marks at the hub. A host's view shows the newest 50 known calls and at most 100 calls with an `id`. A known
  call that has no room there keeps its mark and is only counted; the oldest open ones count with the rest, where they stay open.
* **Marks of an earlier hub** are taken over and then hold on every host.
* **A damaged file** does not keep the hub from starting: the log says so, and every call is open until someone marks it again.

Not chosen:

* **Option 2,** because the judgement was made with what the rules said then.
* **Option 3,** because it needs a mark for each host that joins later, and each client would do it its own way.
* **Option 4,** for the reason ADR-0259 gives: a pattern covers what nobody looked at.

### Consequences

* Good, because one judgement ends a false alarm everywhere, also on a host that is added later.
* Good, because the random names of one tool no longer push other calls out of the view.
* Bad, because the same path can hold another program on another host. The mark names the program by its path, as on one host.
* Bad, because the mark of a start with a random script file says nothing about the script. Its text comes as an event of its
  own, which the rules see; the policy *Turn on PowerShell Script Block Logging* has to be on for that. What .NET compiles is
  in no event; the script with `Add-Type` that caused it is.
* Bad, because the role `operate` now ends an alarm for all hosts with one command. The reason and the rules stand in the event
  log.
* Neutral: only the hub changes. The `id` of a start by a service account is another one than before, so such a call has to be
  marked once more.
* Neutral: a hub from before this decision does not read the new file; going back to one means setting the marks again.

### Confirmation

* `internal/hub`: `TestAMarkHoldsOnEveryHost`, `TestAMarkCoversTheRulesMatchedSoFar`, `TestAMarkLastsWhileAnyHostRunsTheCall`,
  `TestNamesDrawnAnewAreOneCall`, `TestMarksAreBounded`, `TestCallsAreBounded`, `TestMarksOfAnEarlierHubAreTakenOver`,
  `TestAMarkThatCannotBeSavedIsNotSet`, `TestDamagedMarksOpenEveryCall`, `TestTheIDOfAStartStays`.
