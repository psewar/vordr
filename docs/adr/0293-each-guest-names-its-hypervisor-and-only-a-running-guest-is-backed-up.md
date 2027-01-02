---
status: accepted
date: 2026-12-28
decision-makers: maintainer (2026-12-28, asked for the extension; accepted with the merge); proposed by Claude
---

# Each guest names its hypervisor, and only a running guest is backed up

Written as number 0286 and renumbered before it was published: a pull request accepted in the public repository
had taken that number.

Refines [ADR-0096](0096-fresh-backup-right-before-the-install.md), which knows one hypervisor for all guests.

## Context and Problem Statement

Before a guest installs, the hub has the hypervisor's agent back it up. `backup.before_install.hypervisor` names one
node for every guest. With a second hypervisor, or while guests move from one to another, that is wrong for some of
them:

* **The old host keeps a stopped copy of the moved guest,** the usual way back after a move. Its agent finds the guest's
  configuration, `vzdump` backs up the stopped copy without complaint, and the backup store has a new backup in the
  guest's group. Every check of the hub passes, the install goes ahead, and the backup it relies on is the state before
  the move.
* **The old host has no copy any more.** Its agent refuses, and the guest cannot install. If the guest is a canary, the
  automatic installs of every other host wait for it.

## Decision Drivers

* A backup that counts as the way back is one of the guest that installs.
* A wrong or outdated entry in the configuration stops the install visibly instead of passing.
* An existing `hub.yaml` keeps working without edits.
* The hub gets no new right on a hypervisor (ADR-0096).

## Considered Options

1. An optional `hypervisor` in the guest's entry; `before_install.hypervisor` stays the default. The agent backs up only
   a running guest.
2. The same entry, without the check in the agent.
3. The hub finds the hypervisor itself: every agent with `guest_backup` reports which guests run on its host.
4. Several `before_install` blocks, each with its hypervisor and a list of guests.

## Decision Outcome

Chosen: option 1.

* **hub.yaml:** `backup.guests[].hypervisor: <node>` names the node whose agent backs this guest up. Without it
  `before_install.hypervisor` applies. `check-config` refuses the key without `before_install`, on an entry without a
  `vm/` or `ct/` group, and with a node that is itself such a guest. It lists the guests that name their own.
* **Hub:** The check before the run (ADR-0199), the wait for a busy hypervisor (ADR-0147) and the backup job use the
  guest's hypervisor. The view `before_install` names it, so Home Assistant and `vordr-hub backup <node>` show it
  without a change. There is still one backup at a time over all hypervisors.
* **Agent:** Before `vzdump` it asks Proxmox for the guest's state (`pvesh get
  /nodes/localhost/<lxc|qemu>/<id>/status/current`, JSON). Any state but `running`, or none, ends the job with
  `failed_backup` and the reason in the detail. The guest that installs is up - its agent is connected - so one that
  does not run on this host is another copy. Such a refusal does not count for the minimum gap between two backups.

Rejected:

* **Option 2,** because a forgotten entry after a move would go on giving a backup of the wrong copy, unnoticed until
  somebody needs it.
* **Option 3,** because it adds a list of guests to every report and the hub would have to decide when two hosts name
  the same number, which separate hypervisors may do. It can come later and fill in what the entry says now.
* **Option 4,** because each guest would stand in two lists that have to agree.

### Consequences

* Good, because guests can move one at a time, and hypervisors that are no cluster work side by side.
* Good, because a forgotten entry stops the install with a detail that names the cause.
* Bad, because the entry has to be changed with each move.
* Bad, because the agent asks `pvesh` before each backup, about a second.
* Bad, because two hypervisors that back up to the same group are not told apart by the backup store: a scheduled backup
  of the stopped copy on the old host still lands in the guest's group, counts for the age shown, and less than 15 min
  before an install it would even be reused. The operator takes a moved guest out of the old host's schedule.
* Neutral: rollout order hub, then the agents of the hypervisors, then the entry in `hub.yaml`. An older hub refuses a
  `hub.yaml` with the new key; an older agent does not check the state.

### Confirmation

* Hub: `TestBackupHypervisorPerGuest` (default, own entry, every refusal of `check-config`).
* End to end, two hypervisors over the tunnel: `TestInstallIsBackedUpByTheGuestsOwnHypervisor`; the default one is not
  asked.
* Agent: `TestGuestBackupOnlyOfARunningGuest` (stopped, unknown state, running again within the gap) and
  `TestGuestStatus` (paths and every kind of answer).
