---
status: accepted
date: 2026-12-24
decision-makers: maintainer (2026-12-24, asked for an identifier of the pending set in the version); proposed by Claude
---

# The version of an update entity names what its button would take

Refines [ADR-0106](0106-update-entity-on-only-when-vordr-would-install.md) and
[ADR-0150](0150-the-image-entity-is-on-only-when-its-install-button-would-take-something.md).

## Context and Problem Statement

The update entities for system packages, for a pip/npm location and for container images stand for a set, and a set has
no version. Their `latest_version` words counts: "3 pending (1 security)", "1 outdated, 1 ready".

Home Assistant remembers "Skip" as the text of `latest_version` and shows the update again once that text differs. The
design relies on it: a skip applies only until the set changes (`design/architecture.md` 8.3). Counts do not keep that
promise. Another set of the same size has the same text and stays hidden:

* A release of a package is skipped because it brings a flagged dependency. The next release, which no longer does,
  is again "1 outdated, 1 ready" and never shows up.
* A host's one pending security update is skipped. A week later another one is pending instead of it; the entity stays
  `off`.
* A rebuilt image is skipped. The next rebuild has the same image, the same tag and the same count.

The operator skipped one thing and gets silence about others. How does the version say which set it stands for?

## Decision Drivers

* A skip hides what the operator saw, and nothing else.
* A skip lasts while nothing changes: a new check with the same result must not end it.
* What the install button would take is the hub's knowledge, reported as a fact
  ([ADR-0106](0106-update-entity-on-only-when-vordr-would-install.md)).
* The view is bounded: it lists at most 30 system packages and 100 pip/npm packages or images, and it does not carry
  the digest of a rebuild.
* Hub and integration are updated one after the other, in either order.

## Considered Options

1. The hub names the set with a short hash, the integration appends it to the counts.
2. The integration computes the hash from the lists in the view.
3. The version lists the names and versions themselves.
4. Leave it, and end a skip with an automation that watches the summary.

## Decision Outcome

Chosen: option 1, since integration 0.68.0 and the hub release that comes with it.

* The hub sends `installable_id` with the host (system packages), with each pip/npm location and with the containers.
  It is the first 8 hex digits of a SHA-256 over the sorted pairs of name and target version, computed from the whole
  report or inventory.
* The set is what the install button would take now, by the rules of `installable`:
  * system packages: those of the host's scope, without what is kept back or held;
  * pip/npm: the fix or the candidate, if it is not flagged;
  * images: the digest of a rebuild that is old enough, of a service the host allows.
* It is empty when the button takes nothing. The entity is `off` then.
* The integration appends it to the counts: "1 outdated, 1 ready · 3f9a2c1b". The counts stay in front; they are what
  a person reads.
* The installed versions are not part of it. A skipped target stays skipped after a step back to an older version.
* It is a name, not a protection: nothing is decided on it, and an install still plans and checks anew.

Rejected:

* **Option 2,** because the lists in the view are cut and leave out the digest: a change behind the cut, or the next
  rebuild, would go unnoticed. The integration would also repeat the hub's rules for scopes.
* **Option 3,** because a version is one line in Home Assistant, a set may have hundreds of members, and the summary
  names the first of them already.
* **Option 4,** because every operator would have to know the gap and build the automation per entity.

### Consequences

* Good, because a skipped update no longer hides a later one, security updates included.
* Good, because the order of hub and integration does not matter: a hub without the field leaves the counts alone as
  before, an integration without support ignores it.
* Bad, because a skip of a large set is short-lived: on a host where something new is pending every few days, the
  entity is back every few days. That is what the design always said; the counts only hid it at times.
* Bad, because a skip also ends when only the counts change, such as when another release appears that is still too new.
  It ends early in that case, never late.
* Bad, because skips made before the update end with it once: the text of the version is a new one.
* Neutral: the version shows 8 characters that mean nothing to a reader. The summary beside it says what is in the set.

### Confirmation

* `TestInstallableIDNamesTheSet` (hub): the same id in any order; another one for a member more or less, another
  version, another package.
* `TestSystemInstallableID`: per scope, what the button does not take leaves the id alone; a change behind the listed
  packages changes it.
* `TestLocationInstallableID`, `TestImagesInstallableID`: a release that waits, a flagged candidate, a newer tag and a
  service that is not allowed leave the id alone; another candidate and the next rebuild change it.
* `test_a_skip_ends_when_the_button_would_take_something_else` and
  `test_a_skipped_rebuild_does_not_hide_the_next_one` (integration): `update.skip` in Home Assistant, then the same set
  (still skipped) and another one with the same counts (shown again).
