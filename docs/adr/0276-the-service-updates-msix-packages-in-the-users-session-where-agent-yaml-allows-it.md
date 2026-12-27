---
status: accepted
date: 2026-12-26
decision-makers: maintainer (2026-12-26, asked whether MSIX packages can be updated as the user they belong to; accepted with the merge); proposed by Claude
---

# The service updates MSIX packages in the user's session where agent.yaml allows it

Refines [ADR-0275](0275-the-windows-service-leaves-msix-packages-to-the-user.md): its option 4, rejected there as a
general behaviour, becomes a choice of the operator. Without that choice ADR-0275 holds unchanged.

## Context and Problem Statement

Windows registers an MSIX package for a user and refuses to do so for LocalSystem, the account of the service. Since
ADR-0275 the service leaves such updates out and names them. On a PC whose user does not look after updates they may
then wait for long.

A service under LocalSystem can get the token of a signed-in user from Windows and start a process with it in that
user's session. winget then runs as that user, sees that user's packages, and Windows registers them.

The process belongs to the user. Whoever is signed in can change what it does and what it answers. Can the service use
it without giving that user a way into LocalSystem?

## Decision Drivers

* Nothing a user can influence decides what LocalSystem runs.
* The local policy stays closed by default ([ADR-0109](0109-the-install-button-installs-at-once.md)).
* A user's process can neither block the agent nor make its report unusable.
* Whether somebody was signed in and answered is reported as a fact.

## Considered Options

1. Start winget with the token of the signed-in user, where `agent.yaml` allows it.
2. The same for everyone, without a switch.
3. A second agent in each user's session, started at sign-in.
4. A scheduled task that runs as the user.
5. Stay with ADR-0275 alone.

## Decision Outcome

Chosen option: 1.

* **The switch** is `install.msix_in_user_session` in `agent.yaml`, off by default, only on Windows. The scopes, the
  window, the interval and `install.hold` apply as to every other install.
* **Which sessions:** those in which a user is active, at the screen or over Remote Desktop. The process gets the
  user's ordinary token and environment, without a window. No password is needed or kept.
* **The check** runs the same list script in each session. Only updates that come as MSIX packages count. They are
  pending like any other.
* **An install** first does everything the service installs itself. Then the MSIX packages found in a session are
  updated in that same session, and the list there is read again.
* **Two plans that never mix:** a package name from a session goes back only into that session. A package the service
  updates itself is not taken from a session, so a user cannot change its version or its mark either.
* **The answer is not trusted:** ids and versions must have their form, a session gives at most 64 packages, and its
  process at most 1 MiB of output. It is ended after 3 minutes for a list, for an install at `install.timeout_min`. A
  process it leaves behind keeps nobody waiting. What it says about a reboot does not count.
* **The fact `winget_user_session`** says `none` (nobody signed in), `answered` or `no_answer` (at least one session
  gave no usable answer). A session without an answer does not fail the check.
* **A failure in a session** fails the run like any other, and the detail says that it was in the user's session.

Rejected:

* **Option 2,** because a service that starts programs in a user's session is something the operator should decide.
* **Option 3,** because it would be a second program with its own update, connection to the service and policy.
* **Option 4,** because it needs the same token or a stored password, and its result would have to come back through a
  file the user can write to.
* **Option 5** stays the default.

### Consequences

* Good, because MSIX packages can be kept up to date from Home Assistant as well.
* Bad, because it works only while somebody is signed in. Otherwise the packages are neither pending nor updated, so
  the number of pending updates can change with a sign-in.
* Bad, because an app that is open may be closed by its update, or the update may fail while the app is in use.
* Bad, because a signed-in user can make updates appear that do not exist, hide some, or make a run fail or take up to
  its time limit. This reaches no further than the host's update state.
* Bad, because signing out during an install breaks it off; the run ends as `failed_package_manager`, and the next one
  tries again.
* Neutral: the security inventory still asks only as the service, so the remedy `msix_user_only` stays.
* Neutral: agents only; hub and integration need no change.

### Confirmation

* `internal/source/winget/session_test.go`: what is pending and what is not trusted
  (`TestCheckAsksTheUsersSessions`, `TestASessionsAnswerIsNotTrusted`), the fact
  (`TestTheStateOfTheSessionsIsAFact`), the permission (`TestTheSessionsAreAskedOnlyByAServiceThatMay`), the separate
  plans (`TestInstallRunsMSIXUpdatesInTheirSession`), the scopes and failures, and a real process that floods, hangs or
  leaves another one behind (`TestAProcessInASessionIsBounded`).
* `session_windows_test.go`: a command runs with the token and the environment it is given.
* `hub_bounds_test.go`: the hub takes the report whatever a session says.
* `internal/policy`: `TestMSIXInUserSession`.
