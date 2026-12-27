---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for an analysis of the attack vectors and for targeted hardening; accepted with the merge); proposed by Claude
---

# The agent reads only regular files, and waits for none

Written as number 0270 and renumbered before it was published: a pull request accepted in the public repository
had taken that number.

Builds on [ADR-0066](0066-inventory-from-metadata.md): the inventory comes from the files the package managers leave
behind, and no code of a location is run to read it.

## Context and Problem Statement

For its inventory the agent, as root or LocalSystem, reads metadata in folders other accounts write to: the package
folders in every user's profile are found by default. ADR-0066 keeps code out of that: the agent parses files. It
still opened whatever stood where a file was expected.

A named pipe is enough to turn that against the host. Opening a pipe for reading waits until someone opens it for
writing. A pipe named like a package's metadata, left in a profile by any account, held the agent's open for ever, and
with it the check that holds the agent's run lock: every later check, install and reboot was refused as busy until
someone restarted the agent - and then again at the next check. A device file answers whatever it likes, without end.
One lock file was read whole into memory whatever its size, where the files beside it are read up to a bound: a file
of many gigabytes in a profile ended the agent at every check.

What may stand where the agent expects a file to read?

## Decision Drivers

* An account without root rights cannot stop the checks, installs and reboots of the host with a file in its own
  folder.
* The rule sits in the open itself, so that a reader added later has it.
* No race between looking at a file and opening it.
* What other accounts' packages report stays readable: links are used by package managers.
* The same behaviour on every platform the agent runs on.

## Considered Options

* Look at the file's type first (`lstat`), then open it.
* Read every file with a time limit.
* Open without waiting, then ask the open file what it is, and read only a regular file, up to a bound.

## Decision Outcome

Chosen option: "Open without waiting, then ask the open file", because the answer is about the very file that is
read: nothing can be swapped in between. Looking first leaves that gap. A time limit would end the wait but not free
the thread that waits, and says nothing about a device.

* **One open for the inventory's readers:** `openRegular` (`internal/inventory/regular.go`). It opens for reading
  without waiting for a writer and without taking a terminal as its own, asks the open file for its type, and returns
  it only if it is a regular file. Anything else - a pipe, a device, a socket, a folder - is `not a regular file`, and
  the reader treats it as it treats a file it cannot read: the entry counts as skipped, the rest of the location is
  read.
* **A link is followed**, as before: what counts is the file that was opened, not the name that led to it.
* **Archives and programs** go through it as well: a Java archive and a Go program's build information are read from
  the open regular file, not by name.
* **Read whole only up to a bound:** `readRegular` refuses a file above its bound instead of reading it into memory or
  cutting it. The lock file that had none has the bound of the files beside it (16 MiB); above it, it counts as not
  there.
* **On Windows** a folder entry is no pipe, so the open cannot wait there; the type and the bound are checked the same
  way.

### Consequences

* Good, because a pipe, a device or a huge file where metadata belongs costs that one entry and nothing else.
* Good, because a reader added to the inventory later gets the rule by using the same open.
* Bad, because the readers of the package updates by button (`internal/inventory/update.go`) still open files by
  name: they run only for a location `packages.update` in `agent.yaml` names, and whose rights they run with is a
  question of its own, to be decided with those rights.
* Bad, because a slow network file system can still make a read slow; it cannot make it wait for ever for a writer.
* Neutral, because a regular file with nonsense in it is, as before, a matter for each parser and its bounds.

### Confirmation

`internal/inventory/regular_other_test.go`: a pipe named like a package's metadata, in a Python environment and among
npm's packages, costs its entry and nothing else, and the read returns
(`TestAPipeWhereMetadataBelongsHoldsNoRead`); a regular file is opened, also through a link, and a pipe, a link to
one, a folder and a device are refused without waiting (`TestOnlyARegularFileIsOpened`). Without the change both wait
until the test's time limit. `internal/inventory/regular_test.go`: a lock file at its bound is read, one byte above it
is not (`TestALockFileAboveItsBoundIsNotRead`).
