---
status: accepted
date: 2026-12-02
decision-makers: kay (2026-12-02, "Reparatur behebbar machen", on the finding that a repair named packages whose fix Vördr offers only as a service; accepted with the merge); proposed by Claude
---

# The repair of vulnerable packages refreshes dependencies

Extends [ADR-0129](0129-findings-say-where-their-fix-is.md) (a finding says where its fix is) and uses the refresh of
[ADR-0104](0104-refresh-indirect-dependencies-within-their-ranges.md). Follows the fixes of
[ADR-0203](0203-the-stale-repair-installs-what-a-button-takes.md) and
[ADR-0208](0208-a-release-in-another-branch-can-be-held-from-home-assistant.md).

## Context and Problem Statement

A host with a vulnerable pip or npm package that something on the host can fix has the problem `vulnerable_package`,
shown as the repair `problem_<node>` (ADR-0129). For a finding with reach `refresh`, the fix is the refresh of the
location's dependencies (ADR-0104). Home Assistant offers it only as the service `vordr.refresh_dependencies` on the
location's update entity. The repair says "update the package to a fixed version" and cannot act; the update entity
is off, because a refresh is no update of a package the location has for its own sake. The operator has to know the
service and call it by hand.

A second gap shows with every repair that has a fix: Home Assistant removes a repair once its fix dialog is confirmed.
The integration makes it again only when the problem, its packages or its text change. A run that ends and leaves the
problem as it was changes none of them, so the repair stays away while the problem goes on.

## Decision Drivers

* A repair asks for something the operator can do now, and offers it where Vördr can do it (ADR-0129, ADR-0203).
* No new way around the host's policy: the fix sends nothing the service could not send.
* The dialog names what the run will touch; nothing is refreshed that it did not name.
* A problem that is still there has its repair.
* No change to the hub or the protocol: the hub already sends `reach` and `capabilities.dependency_refresh`.

## Considered Options

* a fix for the `vulnerable_package` repair that sends the refresh for one location
* a fix that sends the refresh for every location with such a finding
* a button "refresh dependencies" per location, and a text that names it
* turning the location's update entity on for a finding a refresh reaches
* no fix: the text names the service

## Decision Outcome

Chosen: the fix sends the refresh for one location.

* `problem_<node>` is fixable, with the text `refresh_dependencies`, while the problem is `vulnerable_package` alone
  and at least one finding has reach `refresh` in a location the hub offers the refresh for
  (`capabilities.dependency_refresh`). Malicious findings never count.
* The fix takes one location: the first with such a finding, in the hub's order. Its dialog names the location and the
  findings there a refresh reaches. "Fix" sends `refresh_deps:<location>` without a reason, as the service does; the
  hub gives it the reason outside the window where the agent takes it
  ([ADR-0109](0109-the-install-button-installs-at-once.md)). Window, minimum interval and backup check hold it as they
  hold every install, and their refusals have the texts of the stale repair.
* At confirmation the flow checks again: the connection, the host, a problem that is still `vulnerable_package`, and
  that a refresh of the location the dialog named still reaches a finding. Each has its own reason, and nothing is
  sent. A repair that meanwhile names another location is not refreshed unseen.
* A run that raises them ends their part of the problem. Findings in another location make the repair again with that
  location; findings with another reach (`update`, `update_via`, `by_hand`) leave the repair of ADR-0129, without a
  fix, naming them.
* **A repair is made again when a run ends.** When a host's run reaches a final state, the integration makes the
  host's problem repair again from the host's state. A problem the run did not end has its repair back, with its fix
  where one applies. This holds for every problem repair, also those of ADR-0203.
* Unchanged: the problem sensor's `next_step` and `vordr_problem` keep the `vulnerable_package` text and name every
  finding with something to do; without `reach` (an older hub), without the capability, or with another reason besides
  `vulnerable_package`, the repair keeps its text without a fix.

Rejected:

* **Every location in one fix,** because one run takes one location, and the minimum interval may hold the second
  command back: the fix would then be half done, with a dialog that promised more than it sent.
* **A button per location,** because it adds an entity to every location for something needed only while a finding is
  there; the repair is where the finding is shown.
* **Turning the update entity on,** because its install updates the packages a location has for their own sake
  ([ADR-0106](0106-update-entity-on-only-when-vordr-would-install.md)); a refresh is another run with another effect,
  and one button would hide which of the two it starts.
* **No fix,** because it sends the operator to a service call for a step the repair can take.

### Consequences

* Good, because a finding a refresh reaches can be fixed where it is shown.
* Good, because the fix cannot do more than the service: policy, window, minimum interval, backup check and the hub's
  vetting of the plan stay in force.
* Good, because a repair no longer stays away after a run that did not end its problem.
* Bad, because a host with such findings in several locations needs one fix per location.
* Bad, because a repair with findings of other reaches next to those a refresh reaches offers only the refresh first;
  the others show once it is done.
* Bad, because another fixable text in every language.

### Confirmation

`ha/tests/test_repairs.py`: the fixable repair, its dialog and its command
(`test_vulnerable_repair_refreshes_the_dependencies`), one location after the other and the repair without a fix that
is left (`test_vulnerable_repair_refreshes_one_location_after_the_other`), no fix without the capability, without a
finding a refresh reaches, without `reach`, for a malicious finding or with another reason
(`test_vulnerable_repair_without_a_fix`), the check at confirmation (`test_refresh_checks_again_at_confirmation`), the
refusals (`test_refresh_refused_says_why`), and the repair that is back after a run that did not end the problem
(`test_repair_is_back_when_the_run_did_not_end_the_problem`). `ha/tests/test_texts.py`: the texts in every language
(`test_refresh_dependencies_texts`, `test_repair_refusals_have_their_texts`).
