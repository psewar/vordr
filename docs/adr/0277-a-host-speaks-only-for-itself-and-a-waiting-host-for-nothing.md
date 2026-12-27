---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for an analysis of the attack vectors and for targeted hardening; accepted with the merge); proposed by Claude
---

# A host speaks only for itself, and a waiting host for nothing

Written as number 0267 and renumbered before it was published: a pull request accepted in the public repository
had taken that number.

Changes [ADR-0196](0196-the-hub-refuses-a-vet-request-out-of-bounds-whole.md) in one point, the answer to a host that
is not approved; the rest of ADR-0196 stays. Builds on the bounds of
[ADR-0191](0191-the-hub-bounds-every-field-of-an-agents-hello-before-it-keeps-it.md) and
[ADR-0195](0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md).

## Context and Problem Statement

The tunnel port takes a hello from anyone who reaches it. A key the hub does not know becomes a host that waits for
its approval, at most `max_pending` of them, and keeps its connection, so that it learns of the approval without
asking again. ADR-0191 bounds what such a hello may leave in the register.

What a waiting host sends after its hello was decided message type by message type. Reports and inventories were
skipped. A job status was not: its start of an install was written into the register, and the event log took a line.
A power message was kept. A `vet` request was answered with a statement signed with the hub's key (ADR-0196: "its
request in bounds gets the signed `no_running_update`"). Each of these is small. Together they mean that someone who
only reaches the port, and whom nobody approved, writes to the hub's register and event log as often as they like and
gets signatures from the key the agents trust.

Two more places let a message reach past its sender. A self-update that waits for the host's next agent was found by
its job id alone, so an approved host could settle the update of another one by naming that id. And the fields of an
event went into its line after the line's own `time`, `event` and `node`, so a field of that name took their place: a
report names its sources itself.

What may a host's message reach, before its approval and after?

## Decision Drivers

* Approval is the line. Before it, a host changes nothing the hub keeps, shows, logs or signs.
* One rule in one place, not one per message type: a message type added later is covered without anyone thinking of
  it.
* A waiting host still learns of its approval, and stays visible as waiting.
* After approval a message reaches its sender's own entries and no one else's.
* The event log is the record of what happened: a host does not choose what a line says about when, what and who.

## Considered Options

* Keep deciding per message type, and close the gaps found.
* End a waiting host's connection after the hello; it connects again to ask.
* Keep the connection and take nothing but the heartbeat until the host is approved.

## Decision Outcome

Chosen option: "Keep the connection and take nothing but the heartbeat", because it is one check before any message is
read, it keeps the approval reaching the agent at once, and it needs no change in the agent. Ending the connection
would turn every waiting host into a stream of new hellos, each of which the hub has to check.

* **A host that is not approved is heard and nothing else.** In the hub's loop for a host's connection, every message
  but the heartbeat is dropped before it is decoded, while the register does not hold the host as approved: it is not
  stored, not logged, not answered and not signed for, whatever its type. The check reads the register for each
  message, so an approval holds from the next message on, on the same connection, and so does a rejection until the
  connection ends.
* **The register** writes the start of an install only for an approved host, also when asked directly: a second line
  behind the loop.
* **A `vet` request of a host that is not approved gets no answer** (changes ADR-0196). Before, it got the signed
  `no_running_update`. Such a host has no job of the hub's, so no update waits for the answer; an agent that asks
  anyway refuses its update when none comes. The function that vets keeps its answer for a caller that reaches it.
* **A job's result counts only from the host the job went to.** A self-update that waits for the next agent is found
  by host and job id together; another host that names the id reaches nothing.
* **An event's `time`, `event` and `node` are the hub's.** Fields are written first, those three last; a field of that
  name is not written.

### Consequences

* Good, because reaching the port gets one register entry of bounded size, among at most `max_pending`, and nothing
  after it: no line in the event log, no write of the register, no signature.
* Good, because a new message type needs no thought about waiting hosts.
* Good, because the hub's key signs only for hosts someone approved.
* Bad, because an agent that sends something before its approval gets no hint that it was dropped. It got none before
  for a report either; its log says that it waits for approval.
* Bad, because a result that arrives between a rejection and the end of the connection is not taken: that run ends by
  its time limit, not by its result.
* Neutral, because `max_pending` can still be filled by anyone who reaches the port
  ([ADR-0175](0175-a-host-can-join-with-a-one-time-token-issued-at-the-hub.md) is the proposal for that).

### Confirmation

`internal/hub/waiting_test.go`, over a real tunnel: a waiting host's job status, power message and `vet` request
change neither the register nor the event log, its connection stays and its heartbeat is answered, and after the
approval the same connection is taken (`TestAWaitingHostIsHeardAndNothingElse`); the register keeps no install of a
waiting host (`TestTheRegisterKeepsNoInstallOfAWaitingHost`); only the host of a job settles its waiting self-update
(`TestOnlyTheHostOfAJobSettlesItsWaitingSelfUpdate`); a field takes no place of an event's time, name or node
(`TestAFieldTakesNoPlaceOfAnEventsTimeNameOrNode`). Each fails without its part of the change.
