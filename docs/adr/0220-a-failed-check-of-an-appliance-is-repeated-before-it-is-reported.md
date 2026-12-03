---
status: accepted
date: 2026-12-03
decision-makers: kay (2026-12-03, asked for "a few retries" after a check that failed once at an instance's start and passed on the next one; accepted with the merge); proposed by Claude
---

# A failed check of an appliance is repeated before it is reported

Extends [ADR-0089](0089-appliances-through-a-proxy-agent.md) (a proxy instance speaks for an appliance) and keeps
[ADR-0007](0007-fixed-codes-instead-of-error-texts.md) (fixed codes, never texts).

Written as number 0215 and renumbered before it was published: a pull request accepted in the public repository
had taken 0215 to 0219 at the same time
([ADR-0140](0140-work-stays-private-the-public-repository-gets-snapshots.md)).

## Context and Problem Statement

A proxy instance checks its appliance when its session with the hub starts and then every six hours. One check is one
attempt: when the device does not answer, or refuses the login, the report says `check_failed` with
`precheck_repo_unreachable` or `failed_target_auth`, the host gets a problem, and Home Assistant shows a repair. That
stays so until the next check.

A device can miss or refuse a single request without anything being wrong with it or with the account: while the
device itself starts, while the host of the instance or the network between them starts, while the device's login
service is not ready yet. The instance checks at exactly such a moment, right after its own start. The operator then
gets a repair that names the service account, although a second attempt half a minute later would have passed.

How does one such moment stay out of the report, without hiding a device that really is away or an account that
really is refused?

## Decision Drivers

* A problem in Home Assistant should mean something the operator has to look at.
* A device counts refused logins and blocks the address after a few; an agent must not cause that.
* A real failure is still reported, with its code, within minutes.
* The cause of a failed attempt can be read afterwards.

## Considered Options

1. The agent repeats a check the device did not answer or whose login it refused, a few times with pauses, before it
   reports.
2. Each driver repeats its own requests.
3. The hub waits for a second failed report before it sets the problem.
4. The instance waits at its start before the first check.
5. Leave it: the next check clears the problem.

## Decision Outcome

Chosen option: **1**.

* The check of an appliance is repeated when the driver's result is `precheck_repo_unreachable` or
  `failed_target_auth` - the two codes an install already reads as "the device is not there for now". Any other
  result, and an answer, is reported at once.
* At most three attempts, with pauses of 30 s and 90 s. A refused login is tried again once only, wherever it occurs
  in the three attempts: with the minimum of five minutes between two checks that is at most two refused logins in
  five minutes, below the block thresholds devices use.
* Only the last attempt's result is reported. When there was more than one attempt, its detail says how many.
* Each failed attempt that is followed by another is written to the instance's log with the code and the driver's
  detail, so the cause of a moment that passed can be read there.
* The pause ends when the agent stops; the check then reports what the device said last.
* Not repeated: opening the driver (credentials file, certificate settings) - that is configuration and fails the
  instance's start as before; the checks inside an install, which have their own waiting; the export of the
  configuration backup, which has its own rule of freshness ([ADR-0090](0090-appliance-installs-need-a-fresh-config-backup.md)).

Option 2 would put the same loop into every driver and leave the limit on refused logins to each of them. Option 3
delays every real problem by a whole check interval and needs state at the hub for what is the agent's own attempt.
Option 4 guesses one delay for every site and still fails a device that restarts later. Option 5 is what there was:
a repair for up to six hours for nothing.

### Consequences

* Good, because a device that answers on the second or third attempt is reported as it is, without a problem.
* Good, because a refused login that passes later leaves its DSM or SSH detail in the log.
* Bad, because a check of a device that really is away takes two minutes longer, and for that time the instance
  refuses another check or an install as busy.
* Bad, because a wrong password now costs two logins per check instead of one. The limit keeps that below the usual
  block thresholds, but a device with a stricter one may block sooner.
* Bad, because the pauses are fixed in the code, not in `agent.yaml`.

### Confirmation

`TestTargetCheckIsRepeatedBeforeItIsReported` in `internal/agent/target_test.go` plays a device that answers at the
second and at the third attempt, one that never answers, a login refused for good (two attempts, not three), another
failure and an answer (one attempt each), and checks the pauses, the log lines and the detail.
`TestTargetCheckStopsRepeatingWhenTheAgentStops` checks that a stopping agent does not wait out the pauses.
