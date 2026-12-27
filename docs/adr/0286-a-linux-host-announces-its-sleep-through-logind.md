---
status: proposed
date: 2026-12-27
decision-makers: maintainer; proposed by a contributor with Claude
---

# A Linux host announces its sleep through logind, a personal one its power-off too

Extends [ADR-0051](0051-sleep-is-no-outage.md) to Linux.

## Context and Problem Statement

A PC that sleeps is no outage (ADR-0051), but only the Windows service says so before the connection drops. A Linux
laptop whose lid is closed is `offline` after ten minutes: an alarm at every sleep, until people stop reading them.
How does the agent on Linux learn that its host goes away, and which of these departures may count as expected?

Most Linux hosts are servers. A server that is off is what the problem `offline` exists for, also when it went down
in an orderly way: with the hypervisor below it, or for a reboot it did not come back from.

## Decision Drivers

* Report state instead of guessing it from a dropped connection.
* No outage of a server goes silent that was reported before.
* No other account on the host can make it look asleep.
* An existing `agent.yaml` keeps working without edits.

## Considered Options

1. systemd-logind over the system bus, with a delay lock; power-off only from devices people switch off
2. The same, and every power-off is announced, as on Windows
3. A key in `agent.yaml` that says the host may be away
4. A unit ordered before `sleep.target`, or a script in `system-sleep`, that starts the agent's binary

## Decision Outcome

Chosen: **option 1**.

* **Source:** the agent subscribes to `PrepareForSleep` and takes a delay lock (`Inhibit`, mode `delay`). It sends the
  message `power` and gives the lock back; after two seconds at most, also when the notice did not go out. logind sets
  its own limit (`InhibitDelayMaxSec`).
* **Sleep** is announced by every host: suspend and hibernation.
* **Power-off** is announced only where hostnamed gives the chassis as `desktop`, `laptop`, `convertible`, `tablet` or
  `handset`. That is a fact the system reports and its administrator can correct (`hostnamectl set-chassis`). Any
  other kind, and none, counts as a host that is expected to run.
* **A reboot is never announced.** It ends within `offline_after_min`, or something is wrong. Only
  `PrepareForShutdownWithMetadata` (systemd 255) tells it from a power-off; an older systemd announces sleep only.
* **Sender:** the bus delivers a signal any local account addresses to the agent, past its subscription. Taken is only
  one from the current owner of logind's name.
* **Heartbeats** pause for 30 seconds after the notice, on Windows too. The hub takes every later message as "awake
  again", so a heartbeat between notice and sleep would take the notice back. A host that stays up after all is awake
  again with the next one.
* **No logind** (a container): nothing is announced, the log says so, and the rule of ADR-0051 holds as before.
* **A proxy instance** announces nothing: its appliance does not sleep with the host it runs on.
* **Library:** `github.com/godbus/dbus/v5`, in Go alone and without modules of its own. The lock is a file descriptor
  passed over the bus, which `busctl` does not hand on.

Option 2 takes the alarm from a virtual machine whose hypervisor shut it down and did not start it again. Option 3
would hide a crash and a lost network with it, and asks for an edit on every laptop. Option 4 is a second file to
install that a self-update does not bring, and a second process that would need the agent's session with the hub.

### Consequences

* Good, because a laptop that sleeps raises no alarm, without a setting.
* Good, because what a server reports stays as it was.
* Bad, because a laptop without a connection to the hub when it goes to sleep cannot announce it and is `offline`.
* Bad, because the agent has one more module.
* Neutral, because a virtual desktop has the chassis `vm`: its power-off is announced only after
  `hostnamectl set-chassis desktop`.

### Confirmation

`internal/logind` runs against a message bus of its own with a stand-in for logind and hostnamed:
`TestSleepWaitsForTheEventEveryTime`, `TestPowerOffOfAPersonalDeviceIsAnEvent`, `TestRebootIsNoEvent`,
`TestOnlyAPersonalDeviceAnnouncesItsPowerOff`, `TestSignalOfAnotherSenderIsNoEvent`, `TestNoLogindIsAnError`,
`TestRunEndsWithTheBus`. In `internal/agent`: `TestNoHeartbeatRightAfterThePowerNotice` and
`TestPowerNoticeOverTheTunnel`.
