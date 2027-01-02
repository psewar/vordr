---
status: proposed
date: 2026-12-31
decision-makers: maintainer (asked for it on 2026-12-31); details proposed by Claude
---

# The hardware of a host is one sensor in Home Assistant

Follows [ADR-0289](0289-hosts-report-their-hardware-without-anything-that-identifies-the-device.md), which gave Home
Assistant no entity because nothing there used the values, and left room for one.

## Context and Problem Statement

The hub knows the manufacturer, model, processor and memory of a host. Home Assistant does not. What draws or lists the
devices of a home there, such as a map or a dashboard, shows a server without the machine it runs on. How does Home
Assistant get to know it?

## Decision Drivers

* Read from the source that has it, without a further access to the hub.
* Few entities: a host has many already.
* A form that other integrations can read without taking a text apart.

## Considered Options

1. One diagnostic sensor per host: the machine's name as its state, the four facts as attributes.
2. The model and version fields of the device in Home Assistant.
3. A sensor for each of the four facts.
4. Attributes on a sensor that exists already.

## Decision Outcome

Chosen: **option 1**.

* **Hub:** the device in the host view carries `hardware` as the agent reported it: `vendor`, `model`, `cpu`, `memory`
  in bytes. It is absent when the agent found out nothing, as in a container.
* **Integration:** `sensor.vordr_<id>_hardware` "Hardware" with the manufacturer and model as its state, the processor
  when neither is known, and `vendor`, `model`, `cpu` and `memory` as attributes, each only if known.
* **Only where there is something:** a host that reports no hardware gets no sensor, and it goes when the host stops
  reporting any. A view without a report leaves it as it is.
* **A view that was cut** ([ADR-0278](0278-one-hosts-reports-cost-no-other-host-its-view.md)) keeps it, because it says
  who the host is and is bounded ([ADR-0191](0191-the-hub-bounds-every-field-of-an-agents-hello-before-it-keeps-it.md)).
* **Old and new together:** an integration ignores a field it does not know, and without the field there is no sensor.
  The order of the updates does not matter.

Not chosen:

* **Option 2,** because the device's model already names the operating system, which people look for there, and its
  version fields are not meant for a processor or an amount of memory.
* **Option 3,** because it is four entities per host for values that hardly ever change.
* **Option 4,** because no existing sensor is about the machine; readers would look for it in the wrong place.

### Consequences

* Good, because dashboards and other integrations can show the machine, its processor and its memory.
* Good, because replaced hardware shows by itself after the next start of the agent.
* Bad, because every host with hardware gets one more entity.
* Neutral: nothing new leaves the host. Whoever reads Home Assistant's states now sees the machine as well.

### Confirmation

* Hub: tests that the view carries the hardware, leaves it out when there is none, and keeps it in a cut view.
* Integration: tests of the state and the attributes, of a host without hardware, and that the sensor goes with it. The
  test that names the category of every entity covers the new one.
