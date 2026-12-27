---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked to close a finding of the analysis of the attack vectors; accepted with the merge); proposed by Claude
---

# A package update starts nothing that another account can change

Written as number 0272 and renumbered before it was published: a pull request accepted in the public repository
had taken that number.

Builds on [ADR-0069](0069-package-updates-by-button-only.md) (pip and npm updates by button),
[ADR-0071](0071-no-code-during-install.md) (no code during install) and
[ADR-0280](0280-the-agent-reads-only-regular-files-and-waits-for-none.md), which left the update's own reads open.

## Context and Problem Statement

An update by button starts a program for the location. For a Python environment it is the environment's own
interpreter, with `-m pip`. For npm it is the npm of the host, with the location as its folder, where npm reads the
location's `.npmrc`. The first of these calls makes the plan, so it runs before the minimum age, before the hub's
vetting and before every other safeguard of the update.

Whose rights that program has, the location does not choose. On Linux the agent starts it as the owner of the
location's folder. On Windows, and on Linux for a location whose folder is root's, it starts it as itself: as
LocalSystem or root. Which locations may be updated, `packages.update` in `agent.yaml` says by their identifiers,
not by who may write there.

So whoever can write to such a location decides what runs with those rights the next time someone presses the
button: by putting another file in the place of the interpreter, by adding a module the interpreter loads when it
starts, by adding a line to `.npmrc`. On Windows that is every account for a location in its own profile or in a
folder ordinary users may write. On Linux it is every account that may write a location whose folder is root's, and
every member of a group, or everyone, where the owner of a location lets them write.

Under which conditions does an update start anything?

## Decision Drivers

* An account that does not administer the host gets no code run as root, as LocalSystem or as another account
  through an update.
* The check sits in the agent and before the first command: the hub can only ask, and the plan already starts the
  interpreter.
* A refusal says the state and the next step: which entry, who can change it, as whom the update would run.
* A host whose operator knows better stays operable: through an explicit exception per location with a reason that
  is logged, not through a silent switch.
* A location that only its account and the administrators can write is updated as before, without a new key.
* The decision fits Linux and Windows, whose ways to say who may write differ.

## Considered Options

* Look before the start at who can change what the update starts, and refuse when others can
* On Windows too, start the package manager as the owner of the location
* Leave it, and document that `packages.update` may only name locations of administrators

## Decision Outcome

Chosen option: "Look before the start at who can change what the update starts", because it is the only one that
answers the question for every account the update can run as. Running as the owner narrows whose rights are lent, and
still lends them to everyone who can write there. A rule in the documentation is the weakest protection there is.

* **When:** before the first command of an update, of a refresh of dependencies and of their dry runs
  (`vordr-agent packages --plan`), so before the plan (`Updater.soleWriter`, `internal/inventory/writers.go`).
* **What is looked at:**
  * the location: every entry below it. A link is judged itself and not followed.
  * every program the update starts: its file as it is named and as it resolves through links, and the folder that
    holds it. For a Python environment that is the environment's interpreter, and on Windows also the interpreter
    the environment was made from (`home` in `pyvenv.cfg`), which the environment's own only hands over to. For npm
    it is what the agent starts as npm; on Windows `node.exe` and npm's script. A program named without a full path
    is refused: it would be looked up when it is started.
  * npm's configuration beside a global location: the prefix, `etc` below it and `etc/npmrc`.
  * the folders above all of these, as the path is written and as it resolves. There other accounts may add
    entries, as in a drive's root or in `/tmp`. They may not be able to put something else in the place of an entry
    that is not theirs.
* **Who may change them:** the account the update runs as, and the host's administrators. Everyone else is "another
  account".
  * **Linux:** an entry belongs to that account or to root. Not every account may write it. Its group may write it
    only if that group is the account's own - its primary group, named like the account, which is the test by which
    a system lets a group write by default - and if the entry's access control list names no other account or group
    that may write. A folder of the location has no default list that lets others write what is created in it. A
    folder above may be open to all if it is sticky.
  * **Windows:** the owner is SYSTEM, the Administrators group, TrustedInstaller or the account the agent runs as.
    No rule of the access list allows anyone else a right that changes the entry: to write, to add, to delete, to
    change attributes, the access list or the owner. A rule that only new entries take over counts as well, since
    the update creates entries. For a folder above only the rights count that replace an entry: to delete entries or
    the folder, to change its access list or its owner. A rule for whoever creates an entry, and a rule for an app
    package or one of its capabilities, give no account a right of its own and are passed over. A denial counts in
    nobody's favour. An entry without an access list, and a rule of a kind the agent does not read, are refused.
  * What cannot be judged is refused: the agent starts nothing on a guess.
* **The result** is the new code `precheck_writable_by_others`, a problem in Home Assistant
  ([ADR-0007](0007-fixed-codes-instead-of-error-texts.md)). The detail names the first entry found, why, and the
  account the update would run as. Nothing was started and no run was journaled.
* **The exception** is `packages.update_writable_by_others` in `agent.yaml`: a list of entries with `location` and
  `reason`. An entry names one location of `packages.update` by its identifier - no pattern, so that none covers a
  location nobody looked at - and a reason in plain text of at most 200 bytes. `check-config` checks both. Such a
  location is updated all the same, and the agent's log says for which job, what it found, as whom the update runs
  and which reason the file gives.
* **The update's own reads** go through `readRegular` of ADR-0280: lock files and `package.json` up to 16 MiB,
  pip's report up to 64 MiB. A pipe, a device or a larger file there ends the update with `failed_package_manager`
  instead of holding the agent's run lock.

### Consequences

* Good, because an account that can write a location, the program started for it or a folder above them no longer
  gets code run with the rights of the update.
* Good, because the dry run refuses the same way: `vordr-agent packages --plan <location>` shows, before anyone
  presses a button, whether a location is affected and by which entry.
* Good, because the files a location's owner writes can no longer hold or end the agent through the update's reads.
* Bad, because locations that were updated until now are refused. On Windows that is every location in a user's
  profile, which belongs to that user while the update runs as LocalSystem, and every location below a folder that
  ordinary users may write. On every platform it is a location that a group other than its account's own, or an
  account that is no administrator, may write. The operator takes that right away, moves the location, or names it
  with the reason.
* Bad, because the agent knows only the administrators every host has. An access list that names another group of
  administrators, or a group without members, is refused; the exception is the way out.
* Bad, because the look reads owner and permissions of every entry of the location at each update. A large
  `node_modules` costs seconds, within the time limit of the job.
* Neutral, because the look is no lock: between the look and the start an entry can change. An account that could
  not write before cannot open that gap, and one that could is the case the look refuses.
* Neutral, because some things stay outside the look, and belong to whoever may write the location, the program or
  the account's home:
  * where a link in the location leads;
  * what a program loads from its own installation beyond its folder, and on Linux the interpreter that npm's first
    line finds through the search path of the agent's service;
  * the configuration a package manager reads elsewhere on the host: in the home folder of the account the update
    runs as, and in the host's own configuration folders.
* Neutral, because an integration that does not know the code shows the result as unknown. The integration that
  comes with this decision has its texts; hub and agent need no order.

### Confirmation

* `internal/inventory/writers_test.go`: with the interpreter, its folder, a folder of packages, one file of a
  package, the location itself or the folder above it open to others, the update and the dry run end with the code
  and name the entry, start nothing and journal nothing, and run again once the right is taken away
  (`TestALocationOthersCanChangeIsNotUpdated`). The same for npm's program, its folder, a file of an npm folder and
  the configuration under a global prefix, and a program without a full path
  (`TestNpmStartsNothingOthersCanChange`). With a reason the update runs and logs it, without a finding it logs
  nothing (`TestALocationWithAReasonIsUpdatedAndLogged`). A cancelled run starts nothing, whatever the reason
  (`TestACancelledLookStartsNothing`).
* `internal/inventory/writers_unix_test.go` and `acl_linux_test.go`: owner, permission bits, the sticky folder
  above, the account's own group against another, entries of an access control list and of a default list with
  their mask, a path that resolves into an open folder, a program behind a link, and an update of an environment
  whose interpreter leads out of the location (`TestTheInterpreterBehindAnEnvironmentIsJudged`). One test needs root
  and is skipped without it: the look judges for the owner the update is handed to, takes root's entries and refuses
  those of a third account (`TestAsRootTheLookJudgesForTheOwnerOfTheLocation`).
* `internal/inventory/writers_windows_test.go`: each kind of rule of an access list for an entry of the location and
  for a folder above, the owner, a path beyond the classic length limit, a junction, the interpreter an environment
  was made from, and a program of the Windows folder as the accepted case. They run on Windows only
  (`AGENTS.md`, "Running the checks").
* `internal/inventory/update_reads_test.go` and `update_reads_unix_test.go`: a lock file at its bound is read and
  one byte above it is not, a location with such a lock is refused before npm starts, and a pipe as the lock file or
  as pip's report ends the update instead of holding it.
* `internal/policy/writers_test.go`: the accepted entries, and a pattern, an unknown or repeated location, one that
  is not updated, and a missing, blank, long or two-line reason as refusals.
* `internal/agent/pkgupdate_writers_unix_test.go`: through the hub, a job for a location every account may write
  ends with the code and starts nothing, and one for a location named with a reason installs and logs the job, the
  entry and the reason.
* `ha/tests/test_texts.py` keeps the texts of the code in every language; the test of the explained codes keeps it
  among those no AI explains.

## Pros and Cons of the Options

### On Windows too, start the package manager as the owner of the location

* Good, because a location in a user's profile would be updated with that user's rights, as on Linux.
* Bad, because the service would need a token of an account that is not logged on, with the privilege and the
  failures that brings, and a different way to start programs.
* Bad, because it leaves the question open for a location of an administrator that others may write, and for every
  location on Linux, where the update already runs as the owner. The look is needed either way.

It is not rejected for good: it can follow in a decision of its own, on top of this one.

### Leave it, and document that `packages.update` may only name locations of administrators

* Good, because nothing changes and no location is refused.
* Bad, because the rule would live only in the documentation, and the first location in a profile breaks it without
  anyone noticing.

## More Information

Design: [architecture.md](../../design/architecture.md), sections 5 (threat model), 7.3 (codes) and 11.4.
