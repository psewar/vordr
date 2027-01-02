---
status: accepted
date: 2026-12-30
decision-makers: maintainer (accepted with the merge); proposed by Claude
---

# A firewall lists its own services through the proxy agent

Extends [ADR-0288](0288-hosts-report-which-containers-and-named-services-run.md) to an appliance, and the calls of
[ADR-0093](0093-firewall-command-unprivileged-root-job-works-a-checked-queue.md) by one that only reads.

## Context and Problem Statement

Hosts report which of their named services run. An instance that speaks for an appliance
([ADR-0089](0089-proxy-agent-for-appliances.md)) may not name any: they would be those of the host it runs on. So a
firewall shows its version and its updates, but not that it resolves names, gives out addresses or forwards connections,
nor that one of these stopped. An overview of a site has to have them entered by hand.

How can the proxy agent report a firewall's services without more rights on it?

## Decision Drivers

* The proxy agent's key stays worth little: a fixed command, an unprivileged user, nothing evaluated.
* The device says itself what its services are; no list of process names that ages with its releases.
* What could not be read is said, never shown as an empty list.
* Little load, and few logins: each look is one.

## Considered Options

1. The root job on the firewall writes down the firewall's own list; a new call of the fixed command returns it.
2. The fixed command asks the firewall for the list itself, as the unprivileged user.
3. The proxy agent looks for listening ports from outside.
4. The programming interface of the firewall, or SNMP.

## Decision Outcome

Chosen: **option 1**, for pfSense as the first such driver.

* **On the firewall** the root job reads pfSense's own list with pfSense's own functions, the ones behind its page
  Status > Services: the services of the base system that are switched on and those of installed packages. It writes
  name, state, whether the service is switched on, and the description, and when it looked. It does so every 4 minutes.
* **The call `services`** takes no argument and returns that file, with the time of the answer. It changes nothing.
* **The driver** refuses a list that is missing, incomplete, or more than 15 minutes older than the answer, and one whose
  reading failed on the firewall. The report then has `services_unreadable`, and the log says why. Both times are the
  firewall's, so the clocks need not agree.
* **`software.services`** in the instance's `agent.yaml` names the services, as on any host, by name or description. An
  entry of `*` alone stays refused. Drivers whose device lists no services refuse the key as before.
* **The agent looks every 5 minutes** for an appliance instead of every minute. A change counts once two looks agree, so
  it shows within about 15 minutes.
* **State and start.** `running` or `stopped`; pfSense tells no more, and not since when. A service pfSense calls switched
  on starts by itself, so it is down when it does not run. For some packages pfSense does not know; their start is
  `unknown`, and stopped they are shown, but not as down. A service named in full that is no longer in the list, because
  someone switched it off or removed its package, is `missing`.
* Nothing changes at the hub or in Home Assistant: the report is the one of ADR-0288.

Not chosen:

* **Option 2,** because pfSense's functions expect to run as root; as another user they could fail in part and show a
  service as stopped that runs.
* **Option 3,** because an open port does not say which service it is, several have none, and a firewall takes such looks
  for a scan.
* **Option 4,** because either is one more way in, with credentials that can do more than this.

### Consequences

* Good, because the overview gets the firewall's services from the source that already gives its version.
* Good, because the key can do nothing new but read names and states.
* Bad, because the root job runs a little more code as root: functions of the firewall itself, without input from outside.
* Bad, because the scripts on the firewall have to be installed again. Until then the list is `services_unreadable`, and
  only where `agent.yaml` asks for it.
* Bad, because a login every 5 minutes adds lines to the firewall's log.
* Neutral: while the root job installs an update, the list ages and is `services_unreadable` after 15 minutes.

### Confirmation

* Tests of both scripts: the list, its age, a reading that failed, output of PHP that is no list, and the call with an
  argument.
* Tests of the driver for each answer it refuses.
* A test that an instance for an appliance never reports the services of its own host.
* `vordr-agent software` prints what an instance would report.
