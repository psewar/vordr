---
status: accepted
date: 2026-12-30
decision-makers: maintainer (2026-12-30, accepted with the merge of the proposal); proposed by Claude
---

# Hosts report which containers and named services run

Refines [ADR-0013](0013-scope-limits.md), which leaves metrics monitoring out: that stays. Builds on
[ADR-0113](0113-report-outdated-container-images.md), which reads the running containers for their images, and on
[ADR-0256](0256-a-host-shows-its-load-and-its-services-while-someone-watches.md), which shows services while someone
looks.

## Context and Problem Statement

Vördr knows the systems, their updates and, where `packages.containers` is on, the images of their running containers.
It does not say which software a host runs and whether it runs now:

* The images come with the check, every few hours, and stopped containers are left out. A container that ended after an
  update, or an hour later, is missing from the list without a word.
* The `health` checks of `agent.yaml` look for a few minutes after an install run and then no more.
* The services of ADR-0256 are shown on Windows only, and only while someone watches.

Whoever wants an overview of a site, such as a map from the host down to the program, has to read each host a second way,
with a second set of credentials, although an agent is there already.

How can a host say which of its containers and services run, soon after it changes, without Vördr turning into a
monitoring system?

## Decision Drivers

* The host's owner decides what is reported; closed by default.
* Facts and codes, no judgement the agent cannot make: it does not know whether a stopped container was meant to stop.
* Nothing secret and nothing that is not needed: a container's environment often holds passwords.
* No series, thresholds or alerts.
* A host where nothing changes sends nothing.
* No new right: the agent reads the engine today.

## Considered Options

1. The agent looks once a minute on the host and sends the list only when it changed.
2. The list goes with each check, as the images do.
3. The live snapshots of ADR-0256, also on Linux and with containers, watched all the time.
4. The agent listens to the engine's event stream.
5. Leave it to other tools, such as an integration that talks to each engine.

## Decision Outcome

Chosen: **option 1**.

* **`agent.yaml` `software:`** has `containers` (default false, Linux only) and `services`, a list of systemd service
  units or, on Windows, of services by name or display name (default empty). `*` stands for any characters; an entry of
  `*` alone is refused, as in ADR-0256: the list names one's own services, not those of the system. The Windows services
  come from the reader of ADR-0256.
* **What is sent per container:** its name, the Compose project and service, the image reference, the state (`running`,
  `restarting`, `stopping`, `paused`, `exited`, `completed`, `created`, `dead`, or `unknown`), the health (`healthy`, `unhealthy`, `starting`, or
  absent without a health check), since when, and whether its restart policy brings it back by itself. Stopped containers
  are included; those of a single `docker compose run` are not.
* **What is sent per service:** the name and description, its state and since when (Windows does not record that), and
  whether it starts by itself. One that systemd did not start because a condition of its unit is not met is `skipped`,
  which is no failure. A service named without `*` that the host does not have is reported as `missing`: a typing
  error or a removed service shows instead of leaving a gap.
* **What is never sent:** environment, command line, mounts, ports, networks, and labels other than those two of Compose.
  The agent's types do not have these fields, so an answer of the engine that contains them loses them when it is read.
* **When.** The agent looks every 60 s: one list request to the engine and one call for all named units. It inspects only
  containers whose list entry changed, and those with a health check. A change is sent once two looks in a row agree, so a
  restart that is over within a minute sends nothing. Each entry settles for itself, and one that never does within five
  looks, such as a container that crashes and starts again all the time, is reported as it is. The whole list goes along
  with each check too, so a lost message heals.
* **Unread is said, not guessed.** An engine that does not answer gives `engine_unreachable` in place of the list, never
  an empty list. Behind the allowlist proxy of
  [ADR-0272](0272-container-images-through-an-allowlist-proxy-read-from-the-list-alone.md) only the list of
  running containers can be read: it refuses the list of all and the inspection, and that boundary stays. The health is
  `unread`, and the report says that it knows running containers only, since one that ended is just missing.
* **Bounds** as in [ADR-0195](0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md): at most 500
  entries, the rest dropped and marked, and the hub checks each field. The list is part of the host view and falls under
  its limit ([ADR-0278](0278-one-hosts-reports-cost-no-other-host-its-view.md)).
* **The hub** keeps the last list per host, as it keeps the inventory, and passes it on. It announces the feature
  `software` ([ADR-0067](0067-hub-announces-features.md)); without it the agent sends nothing.
* **Home Assistant** gets one sensor per host, "Software not running": the count of entries that start by themselves and
  do not run, are missing, or are unhealthy, whoever started them. It is unknown, not zero, when something could not be read. Its
  attribute lists all entries and stays out of the recorder. There is no entity per container, because these come and go.
* **It is a problem of the host only where `agent.yaml` says so** (`problem: true`, default false): then with the code
  `software_not_running`, a repair and the event, while the host is connected. Without it the problem sensor, the repairs
  and the notifications stay as they are, and whoever wants a message builds an automation on the sensor. A problem of a
  host in the first ring holds back the automatic installs and agent releases of the later rings. That is wanted here: an
  update that stops a service should not go on to the next hosts.

Not chosen:

* **Option 2,** because a container that ended would show hours later.
* **Option 3,** because it holds only while someone watches, and ADR-0256 rejected sending all day.
* **Option 4,** because the stream needs a connection held open and a second way to notice what was missed while it was
  down; systemd would need its own. A look a minute does for both.
* **Option 5,** because each engine would need an address on the network or another program with access to it, and access
  to the engine means root on the host.

### Not part of this decision

* **Kubernetes.** A pod's state is the cluster's to tell, through its API and with credentials of its own. That needs a
  decision about where the reader runs and which rights it has.
* **Which hosts talk to each other.** The agent could read the established connections. That tells whoever holds the hub
  how a site is wired, and on a personal computer what its user does. It needs its own threat model and its own decision.
* **Starting or stopping anything.** The list is only read.

### Consequences

* Good, because an overview shows software that ended within about two minutes, without another credential.
* Good, because a host where nothing changes sends no more than today.
* Good, because a program that reads the hub's versioned host view
  ([ADR-0171](0171-the-hub-command-line-gives-programs-a-versioned-host-view.md)) gets the list as well.
* Bad, because the hub then knows which software each host runs, also where no package was read. Whoever takes over the
  hub learns that. Hence closed by default and per host.
* Bad, because it is a step towards monitoring. The line is: the present state only, no values, no history, and no
  alert unless `agent.yaml` asks for it.
* Bad, because a container stopped on purpose, whose restart policy would bring it back, counts as not running until it is
  removed or its policy is changed.

### Confirmation

* Tests that an answer of the engine with environment, mounts and ports leaves none of them in the message.
* Tests for the two looks, for an engine that does not answer, for the bounds and for a hub without the feature.
* `vordr-agent software` prints on the host what would be sent.
* The processor time of the looks of an hour, measured on a host with many containers before the release.

### Questions the maintainer decided

1. An unhealthy container counts as a problem of the host where `agent.yaml` asks for it.
2. Windows services come in the same step.
