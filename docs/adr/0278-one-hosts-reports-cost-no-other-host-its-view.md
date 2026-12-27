---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for an analysis of the attack vectors and for targeted hardening; accepted with the merge); proposed by Claude
---

# One host's reports cost no other host its view

Written as number 0268 and renumbered before it was published: a pull request accepted in the public repository
had taken that number.

Builds on the bounds of
[ADR-0195](0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md), which bound each field of what a
host sends, and on the views that are bounded where they are made
([ADR-0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md),
[ADR-0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md)).

## Context and Problem Statement

The hub sends every approved client the view of every host, first all of them in one message, the snapshot, then each
view again when it changes. A client reads a message of at most 4 MiB (`wire.MaxMessage`); a larger one ends the
connection. The client connects again and gets the same snapshot.

Each field of a report is bounded (ADR-0195), and some views are cut to a size of their own. Their sum is not. A
reboot signal may name 1,024 packages of 1,024 bytes each, which the hub takes whole and passes on whole: a megabyte
in one host's view. A run's summary may hold as much again. A few hosts that report within every bound, or one whose
reports are at several bounds at once, make a snapshot no client can read, and Home Assistant loses every host, for as
long as the reports stand and across restarts of the hub and of Home Assistant. The hub's threat model says that a
host that was taken over forges its own state and reaches no other host.

How does what the hub sends stay within what a client reads, whatever the hosts report?

## Decision Drivers

* One host's reports reach that host's view and nothing else: the other hosts stay visible and usable.
* The bound holds for the whole view, also for a field added later: no list of fields that someone has to keep
  complete.
* The operator learns which host it is and what to do, in Home Assistant and in the event log.
* A host that reports as hosts do never meets the bound.
* A client that does not know the change keeps working.
* Entities and what people set on them are not removed for a state that passes.

## Considered Options

* Bound every list in the view where it is made, as the newer views do.
* Send the snapshot in several messages.
* Bound each host's view as a whole in bytes, and all of them together within one message; above it send who the host
  is and a problem of its own.

## Decision Outcome

Chosen option: "Bound each host's view as a whole", because it holds whatever the view is made of, and it is the only
option that needs nothing of the client. Bounding every list leaves the sum open again with the next field. A
snapshot in parts needs a new protocol version and an integration that takes it, and one host could still fill every
part.

* **The size of one view:** at most `wire.MaxHostView`, a sixteenth of a message (256 KiB), counted as the JSON the
  client gets. The views of hosts as agents report them are a few kilobytes to a few tens of kilobytes.
* **Above it the hub sends a reduced view:** who the host is (name, device, whether it is connected, its power state),
  what the hub and the host's policy say (capabilities, windows, the backup state, the agent release, what waits in
  the queue), of its last run what tells a client that it is the same run, and the problem `view_too_large`, first
  among the reasons the host had. Everything the host reports is left out, and `last_report` is empty: the entities
  that depend on a report stay as they are and show unknown.
* **If even that is too large** - a policy at the bounds of a hello - the hub sends a bare view: the host's name,
  whether it is connected, the problem, and of the run its job, verb and state. All of these are names the hub
  checked itself.
* **All views together** fit one message beside the hub's own view. When they do not, the largest are cut first, by
  the same steps, until they fit: that costs the fewest hosts their view. Equal ones go by name, so the same views
  give the same cut, in the snapshot and in every change after it.
* **In one place:** `fitViews` (`internal/hub/viewsize.go`), through which every view passes on its way to a client.
  The hub's own judgement - rings, automatic installs, the command line - keeps the whole view: the cut is of what is
  sent, not of what the hub knows.
* **The event log** names each cut host with `host_view_cut` (`cut`: `reduced` or `bare`, `bytes` of the whole view,
  `sent`, and `limit` where the view alone was above it), at most once an hour per host. `snapshot_too_large` says
  that even bare views are too many for one message.
* **Home Assistant** has texts for `view_too_large`: the reason and the next step on the problem sensor, a repair, and
  the event's message. An integration that does not know the reason shows its text for an unknown one.

### Consequences

* Good, because a host at its bounds costs itself its view and no one else anything, and the operator is told which
  host and why.
* Good, because the bound needs no list of fields: a view field added later is inside it.
* Good, because sixteen hosts can each be at the bound before the views together are, and then the largest go first.
* Bad, because the entities of a cut host that depend on what it reports besides its packages - container images,
  free space and watched folders - are removed while the view is cut and come back with the next whole one, under the
  same ids.
* Bad, because with more hosts than fit one message with whole views, hosts that report honestly lose their view,
  largest first. That is a limit of the snapshot as one message; `snapshot_too_large` and `host_view_cut` say so. A
  snapshot in parts would be a new decision.
* Neutral, because a host that is a canary and has this problem holds back later rings only if the hub's own view
  names a problem too: the cut is not part of the hub's judgement.

### Confirmation

`internal/hub/viewsize_test.go`: over the real endpoints, five hosts whose reports are within every bound of a message
and whose views together are larger than a client reads leave a snapshot within `wire.MaxMessage`, each of their views
reduced and named in the event log once, and the view of a sixth host whole
(`TestHostsAtTheirBoundsCostNoOtherHostItsView`, which fails without the bound); `fitViews` keeps a view within its
size, cuts as few as it takes with the largest first and the same ones each time, falls back to the bare view, and
says when even those do not fit (`TestViewsFitTheirBoundAndOneMessage`). `ha/tests/test_view_too_large.py`: the cut
view is a problem with its own text in both languages and removes no entity that depends on a report;
`ha/tests/test_texts.py` checks that every language has the texts.
