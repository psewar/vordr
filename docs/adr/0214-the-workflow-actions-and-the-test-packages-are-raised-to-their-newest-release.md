---
status: accepted
date: 2026-12-03
decision-makers: kay (2026-12-03, "always try to raise everything to the newest versions", and yes to the workflow actions and the test packages; accepted with the merge); proposed by Claude
---

# The workflow actions and the test packages are raised to their newest release

Extends [ADR-0213](0213-the-go-toolchain-and-the-modules-are-raised-to-their-newest-release.md) (toolchain and
modules at their newest release) to the other versions the repository names:
the actions of the workflows ([ADR-0137](0137-checks-run-in-github-actions.md)) and the packages the integration's
tests install.

## Context and Problem Statement

Besides `go.mod`, two places name versions. The workflows in `tools/github-actions/` use actions by their major tag.
`ha/requirements_test.txt` pins the packages of the integration's tests: the test framework, which brings one release
of Home Assistant with it, the linter, and `asyncssh`, the integration's one requirement.

They were set when they were written and not raised since; the actions were three majors behind.

Does the rule of ADR-0213 hold for them, and where not?

## Decision Drivers

* One rule for every version the repository names.
* The tests run against what an installation has.
* A raise that cannot be tried before the merge is named as such.

## Considered Options

1. Raise actions and test packages to their newest release, with the test pin of `asyncssh` as the one exception.
2. Raise all of them, `asyncssh` too.
3. Leave them until something breaks.

## Decision Outcome

Chosen option: **1**.

* An action is named by its newest major tag. Actions that are used by a branch name stay so; they already follow
  their newest state.
* The test framework and the linter are pinned at their newest release. The test framework decides which Home
  Assistant the tests run against; it is raised when it has a release for a newer one.
* The test pin of `asyncssh` stays at the version Home Assistant pins for its own integration that uses it. The
  integration asks for a range, and an installation resolves that range to Home Assistant's pin; the tests run
  against that version, not against the newest of the range. The pin follows Home Assistant's.
* The Python version of the workflows is the one the pinned Home Assistant runs on.

With this change: `actions/checkout`, `actions/setup-go` and `actions/setup-python` at `v7`; `ruff` 0.17.6. The test
framework already is at its newest release.

Option 2 would test a version of `asyncssh` that no installation runs. Option 3 is how the actions fell three majors
behind.

### Consequences

* Good, because the workflows run on actions that are still maintained.
* Good, because the linter of the gate and of the checks is the same newest release.
* Bad, because a workflow only runs in the public repository: a raised action shows whether it works with the first
  snapshot after the merge, not before.
* Bad, because a contributor's test environment has to be installed again from `ha/requirements_test.txt` after a
  raise; an older linter may judge differently.
* Bad, because nothing checks the rule by itself, as with ADR-0213.

### Confirmation

The versions are in `tools/github-actions/` and `ha/requirements_test.txt`. The integration's tests and the linter
pass in an environment installed from the file; the public checks and the HACS run pass on the snapshot.
