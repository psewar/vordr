---
status: accepted
date: 2026-12-30
decision-makers: maintainer (accepted with the merge); proposed by Claude
---

# Hosts report their hardware, without anything that identifies the device

Extends the facts of the hello. Follows the bounds of
[ADR-0191](0191-the-hub-bounds-every-field-of-an-agents-hello-before-it-keeps-it.md) and the features of
[ADR-0067](0067-hub-announces-features.md).

## Context and Problem Statement

An agent reports the operating system, the architecture and the virtualization of its host, but not the machine itself.
Whoever keeps an overview of a site reads the rest from the hub, and has to enter the model, the processor and the
memory of each machine by hand. Such entries go out of date without a word when a machine is replaced or gets more
memory.

Should the agent report them, and what about descriptions such as a host's role or its place?

## Decision Drivers

* What a machine knows about itself is read, not maintained.
* Nothing that is not needed: a serial number identifies one device and often its buyer.
* No new right, no new program on the host, no further message.
* A new agent has to connect to an older hub.

## Considered Options

1. Four facts in the hello: manufacturer, model, processor, memory.
2. The same, with a switch in `agent.yaml`, closed by default.
3. A full inventory of the hardware: serial numbers, disks, memory modules, network cards.
4. Descriptions in `agent.yaml` as well: role, place, notes.

## Decision Outcome

Chosen: **option 1**.

* **What:** `facts.hardware` with `vendor`, `model`, `cpu` and `memory` (bytes the system can use, a little less than
  is installed). A field the agent could not find out is absent.
* **Where from:** Linux: the DMI table, `/proc/cpuinfo` and `/proc/meminfo`, and the device tree on boards without a DMI
  table. Windows: the registry's copy of the firmware's table and the call the live view uses. All of it is open to
  every user; no program is started.
* **A machine its maker left unnamed,** such as a self-built PC, is named by its mainboard. The usual fillers of
  firmware ("To Be Filled By O.E.M.") count as no name.
* **A container reports none:** it sees the machine of its host, which reports itself. A virtual machine reports what
  its hypervisor shows it.
* **Never read:** serial numbers, UUIDs and asset tags.
* **When:** once, at the start of the agent, like the other facts. New hardware needs a restart anyway.
* **Older hubs:** the hub announces `hardware` in its challenge. To one that does not, the agent leaves the field out,
  because a hub refuses a hello with a field it does not know.
* **Bounds:** each text as any fact, the memory from 0 to 1 PiB. Out of bounds, the hub drops the field, and the host
  connects without it.
* **Where it shows:** in the versioned document of `vordr-hub list --json` and `show --json`
  ([ADR-0171](0171-the-hub-command-line-gives-programs-a-versioned-host-view.md)), in `show` for people, and in
  `vordr-agent check` on the host. Home Assistant gets no entity: nothing there acts on it, and the value hardly ever
  changes. One can follow without a change to the agent.

Not chosen:

* **Option 2,** because the facts say less than the operating system and its version, which every agent reports. A
  switch would leave the gap this decision closes.
* **Option 3,** because it is asset management. Serial numbers would give whoever takes over the hub a list of
  identifiable devices.
* **Option 4,** because only hosts with an agent have an `agent.yaml`, so such texts would be split between two places.
  Each change would mean editing a protected file on the host, and nobody could correct it while the host is down.
  Descriptions belong where the overview is kept.

### Consequences

* Good, because an overview gets the model, processor and memory of every machine from the source that already gives it
  the system and the updates.
* Good, because replaced hardware shows after the next start.
* Bad, because the hub learns a little more about each host.
* Bad, because the names are as good as the firmware: some makers enter a type number instead of the name on the case.
* Neutral: on many ARM boards the processor stays absent, because the kernel does not name it.
* Neutral: a device behind a proxy agent reports none; its driver can add it later.

### Confirmation

* Tests for a server, a self-built PC, unnamed firmware, a board with a device tree and missing files; one that no path
  with a serial number, UUID or asset tag is read.
* A test over a real tunnel that an older hub gets a hello without the field, and one that a hub with the feature stores
  what the agent read.
* The test that finds every field of the hello by itself covers the new ones (ADR-0191).
