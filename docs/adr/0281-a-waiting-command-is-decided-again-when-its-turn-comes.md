---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for an analysis of the attack vectors and for targeted hardening; accepted with the merge); proposed by Claude
---

# A waiting command is decided again when its turn comes

Written as number 0271 and renumbered before it was published: a pull request accepted in the public repository
had taken that number.

Extends the roles of [ADR-0039](0039-ha-client-roles.md) and the queue of [ADR-0043](0043-queue-per-host.md).

## Context and Problem Statement

A command from Home Assistant for a host whose run is still going waits in the hub's queue and starts when that run
has ended (ADR-0043): minutes later, after an install with a backup longer. The hub checks the client's approval and
role (ADR-0039) when the command arrives. What waits in the queue was a function that only signs and sends.

The operator's way to stop a client is to change its role, reject it or forget it. A client's connection ends with a
rejection, and from then on it can ask for nothing. What it had waiting still started: a reboot queued behind an
install ran after the operator had taken the client's right to reboot.

When is it decided whether a client may start a command that waits?

## Decision Drivers

* Taking a client's approval or role takes effect on everything that has not started yet.
* Every request is decided on the register as it is, not as it was: the rule the hub already follows for requests
  that arrive.
* The queue keeps its order and hands on to the next command when one cannot start.

## Considered Options

* Decide when the command arrives, as before.
* Empty a client's waiting commands when its role or approval changes.
* Decide again when the command's turn comes.

## Decision Outcome

Chosen option: "Decide again when the command's turn comes", because it asks the one question that matters at the one
moment it matters, and needs no bookkeeping that every way of changing a client would have to remember. Emptying the
queue has to be called from each of those ways, and the next one added would miss it.

* **When its turn comes**, a waiting command first asks the client register again: the client is still approved with
  the key of the connection that sent the command, and its role still allows the verb. Only then is the job signed
  and sent.
* **If not**, nothing is signed. The event `queued_job_started` carries the code `client_not_approved` or
  `role_forbids`, as it carries the code of any waiting command that could not start, and the next waiting command
  has its turn.
* **The host's side** was decided again at that moment before already: the policy and the minimum interval are the
  agent's to enforce, and the reason for a run outside the window is set when the job goes out.

### Consequences

* Good, because a client that lost its role or approval starts nothing more, whatever it had waiting.
* Good, because no way of changing a client has to know about the queue.
* Bad, because a command already sent runs to its end: a signed job is not called back by a change of role.
* Neutral, because the person in Home Assistant sees the command leave the queue without a run; the reason is in the
  hub's event log.

### Confirmation

`TestAWaitingCommandStartsOnlyWhileItsClientMayStartIt` (`internal/hub/command_test.go`): a command that waits is not
started after its client's role changed to one that forbids it, nor after the client was forgotten, and the event
names the code; with the client unchanged it gets as far as before. The first two fail without the change.
