---
status: proposed
date: 2027-01-01
decision-makers: maintainer (asked for it on 2027-01-01); details proposed by Claude
---

# An update's vulnerabilities are weighed against the installed ones

Changes, for the locations `agent.yaml` names, what
[ADR-0070](0070-hub-vets-and-signs-the-update-plan.md) does with a flagged entry. Uses the KEV catalog
([ADR-0168](0168-known-exploitation-comes-from-the-kev-catalog-fetched-whole-at-the-hub.md)) and the EPSS scores
([ADR-0241](0241-exploit-prediction-comes-from-the-epss-scores-fetched-whole-at-the-hub.md)), which until now ordered
findings and decided nothing.

## Context and Problem Statement

A pip or npm update stops when OSV knows one version of its plan, a dependency included. For malware that is right. For
a vulnerability it compares the update with a perfect state instead of with the one installed: a package with a large
tree has known vulnerabilities in nearly every release, so the update stops although the host already runs the same ones,
or worse. The host then stays on the older release, and the person who wants the update installs it past Vördr, without
its checks of origin, age and malware.

How does Vördr let through an update that makes nothing worse, without letting through one that does?

## Decision Drivers

* The measure is what the host runs now, not the absence of findings.
* Malware and what is known to be exploited never come in this way.
* EPSS is a prediction about the whole world. It says nothing about whether a vulnerability can be reached on this host,
  so it may rule an update out but not wave one through by itself.
* What cannot be compared is not assumed to be harmless.
* A person who accepts something accepts exactly what they saw.
* A host that changes nothing in its configuration behaves as before.

## Considered Options

1. Leave it: any flagged version stops the update.
2. Install when a total of the scores is lower after the update than before.
3. Compare each new finding with the worst installed one; install by itself only when nothing is new, otherwise ask a
   person.
4. As 3, but install by itself also when the new ones are no worse.
5. A switch per location that ignores vulnerabilities.

## Decision Outcome

Chosen: **option 3**.

* **Where:** `packages.weigh_findings` in `agent.yaml` names the locations, as `allow_scripts` does. None by default.
* **Who:** the hub weighs, since it has the OSV data, the catalog, the scores and the host's inventory, and puts the
  verdict into the statement it signs. The agent asks for it, and installs on `no_worse` and `accepted` alone. Malware
  stops the update at the agent too, whatever the verdict says.
* **Against what:** the findings of the same location in the host's last inventory. A finding is new when that
  location has no finding of the same package with the same advisory or an alias of it.

| Verdict | When | The run |
|---|---|---|
| (none) | nothing in the plan is flagged | installs |
| `no_worse` | every finding of the plan is at the location already | installs |
| `decide` | there are new ones, and each of them is rated no worse and scored no higher than the worst rating and the highest score installed | ends with `precheck_decision_needed`, nothing changed |
| `accepted` | as `decide`, and a person accepted exactly these | installs |
| `worse` | malware; a new one that is in the KEV catalog, rated worse or scored higher; one without a rating or a score; a version OSV cannot place; no current catalog or scores | ends with `precheck_version_flagged`, with the reason |

* **The decision:** the hub shows it in the host view (`packages.decisions`): what is installed, how many findings the
  update closes, and the new ones with rating and score. Home Assistant makes it a repair whose fix says "Install
  anyway" and sends `accept_findings:<id>`, for a client that may install. The id is a hash of the host, the scope and
  the new findings. The hub binds it to the one job it starts for it and weighs the plan anew in that job: with another
  new finding the id no longer matches, and the person is asked again.
* **How long:** a decision goes when the same update is weighed again, and when the packages of the location change. It
  is kept in memory only; after a restart of the hub the next run of the update asks again.
* **Refreshing dependencies** ([ADR-0104](0104-refresh-indirect-dependencies-within-their-ranges.md)) is not weighed: it
  leaves out a dependency whose new version is flagged and raises the others.
* **Old and new together:** the hub announces `weigh`; an agent asks only such a hub, and a hub answers with a verdict
  only when asked, as an older agent refuses a statement with a field it does not know. Without either, a flagged
  version stops the update as before.

Not chosen:

* **Option 1,** because it keeps hosts on releases that are no better and pushes updates past Vördr's other checks.
* **Option 2,** because one total hides a single grave finding behind many closed mild ones, and because the scores of
  two nearly equal trees differ by less than they mean.
* **Option 4,** because then a prediction would decide that new vulnerabilities come in unseen. It can be added when
  decisions turn out to be always the same.
* **Option 5,** because it would also take what is worse than anything installed.

### Consequences

* Good, because an update that brings nothing new no longer waits for a release without findings.
* Good, because the update a person wants anyway keeps the checks of origin, age, malware, backup and window.
* Good, because the signed statement and the event log say why a flagged plan went in, and the log names the client that
  accepted it.
* Bad, because one grave finding at a location makes every milder new one a question instead of a refusal, also in a
  package that has nothing to do with it.
* Bad, because a new finding without a CVE has no score and stops the update until it has one.
* Bad, because a location whose tree changes with each release may ask at each release.
* Neutral: how many findings an update closes rests on what the agent says the update takes away. It informs the person
  and decides nothing.
* Neutral: a direct package whose own candidate is flagged is still not offered by itself; an update of the whole
  location weighs it.

### Confirmation

* Hub: a test per row of the table and per reason of `worse`, for missing and outdated catalog and scores, for the
  limits of a decision, and for the whole way from the question to the accepted job, with another new finding refused.
* Agent: a test per verdict, an unknown one and malware with `accepted` included; that it asks only where the policy
  names the location and the hub announces `weigh`; what an update takes away.
* Integration: the repair, what its dialog names, the command it sends, and that it goes when the hub asks about
  something else.
