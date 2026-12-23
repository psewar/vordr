---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked that a channel is read again without a restart; accepted with the merge); proposed by Claude
---

# The agent subscribes again to a channel it cannot read

Extends the reading of the catalog of
[ADR-0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md). The consequence of
[ADR-0265](0265-the-rules-for-powershell-see-powershell-7.md) that the log of PowerShell 7 may stay unread until the agent's
next start no longer holds.

## Context and Problem Statement

The agent subscribed to each channel of the catalog once, at its start. A channel exists only while the event manifest of its
program is registered, and programs come and change while the agent runs:

* Sysmon or PowerShell 7 is installed: the channel appears.
* PowerShell 7 is updated: its installer removes the manifest (`wevtutil um`) and registers it again (`wevtutil im`).

What Windows does with an open subscription (`EvtSubscribe`) then:

| Event | The open subscription |
|---|---|
| Channel removed | Windows sets its signal; reading gives "channel not found" |
| Channel removed and registered again | the same; the subscription stays dead, a new one works |
| Manifest registered again without a removal | goes on |
| Channel disabled and enabled | goes on, without what was not logged meanwhile |
| Channel cleared | goes on |

So a subscription does not end silently in any of these cases. How does the agent read such a channel again without a restart?

## Decision Drivers

* A channel that appears is read without anyone acting on the host.
* The host pays next to nothing for a channel that never appears.
* No event is read twice.

## Considered Options

1. The agent subscribes again every minute to a channel that is missing or failed, and reads what is logged from then on.
2. As option 1, but it goes on at a bookmark after the last event it read.
3. The agent watches the registry key with the channels of Windows and subscribes when it changes.
4. The agent renews every subscription from time to time.
5. The agent stays as it is; whoever installs or updates such a program restarts it.

## Decision Outcome

Chosen: **option 1**.

* **Again every minute.** This holds for `missing` and `failed`, whether the channel was so at the start or became so later.
  An attempt takes a few milliseconds at most, less for a channel that does not exist.
* **Not for `denied`.** Which rights the agent has is settled when its service starts. It tries again with its next start.
* **A removed channel is `missing`,** not `failed`, because that is what Windows says when the agent reads. `failed` stays for
  every other error.
* **A channel is read completely or not at all.** Where its ids need several subscriptions, all of them are closed when one
  ends, and all are made anew. So none is open twice.
* **From then on.** A new subscription gets only events logged after it, as at the agent's start. What it reads cannot have
  been read before.

Not chosen:

* **Option 2,** because it closes a gap of at most a minute, only in a channel that had an event before, and needs a second way
  for when the event of the bookmark is gone. Whoever may remove a channel can also leave it removed; the gap gives them
  nothing they do not have.
* **Option 3,** because it relies on where Windows keeps its channels, which is not documented as an interface, to save an
  attempt that costs next to nothing.
* **Option 4,** because none of the cases above ends a subscription without saying so. Each renewal would open a gap or read
  events twice.
* **Option 5,** because nobody notices on the host that a restart is due, and the rules would not see the program meanwhile.

### Consequences

* Good, because Sysmon and PowerShell 7 are read within a minute after their installation or update.
* Good, because the hub sees each loss: the state stays for a minute at least, and a message goes out every 30 seconds.
* Bad, because events between the loss of a channel and the next attempt are not read, up to a minute. They stay in the log of
  the host. Nothing counts them; the state of the channel says that it was not read.
* Bad, because it is not known what a subscription does when the event log service itself is restarted. If it ends with an
  error, the agent subscribes again; if it goes silent, the channel stays unread until the agent's next start.
* Neutral: messages, states and configuration stay the same. Hub and agent can be updated in any order.

### Confirmation

* `internal/winevents`, with simulated time: `TestAChannelThatAppearsLaterIsRead`, `TestAChannelThatWasLostIsReadAgain`,
  `TestAChannelThatFailsAtOnceIsTriedOncePerInterval`, `TestADeniedChannelIsNotTriedAgain`, `TestFollowEndsWithItsContext`.
* On Windows as administrator with `VORDR_TEST_CHANNELS=1`: `TestALogThatAppearsIsRead` makes a log and reads its events once,
  `TestAChannelRegisteredAnewIsReadAgain` registers a manifest, removes it and registers it again.
