---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for an analysis of the attack vectors and for targeted hardening; accepted with the merge); proposed by Claude
---

# The Windows service install takes over no folder another account controls

Written as number 0273 and renumbered before it was published: a pull request accepted in the public repository
had taken that number.

Builds on [ADR-0015](0015-windows-service-localsystem.md): the agent runs as a service under LocalSystem, set up by
`vordr-agent install-service`. The Linux `install` has the same rule for the files it takes from the host
([ADR-0169](0169-the-linux-agent-installs-itself-from-one-binary-and-one-command.md)).

## Context and Problem Statement

The service reads three folders as LocalSystem. `%ProgramData%\vordr` holds `agent.yaml`, which names the hub whose
jobs the agent runs. `state_dir`, by default the same folder, holds the identity key, what the agent remembers of the
hub's and the operator's keys, and its journal. `%ProgramFiles%\Vordr` holds the binary and `rollback.cmd`.

`install-service` created the first two if they were missing and then granted SYSTEM and the administrators full
control with `icacls`, inheritance cut. Granting asks nothing:

* It did not ask whom a folder that was already there belongs to. `%ProgramData%` lets every user create folders.
  Whoever creates `vordr` there before the install is its owner, and an owner can change the rights of a folder
  whatever its access list says: open it again later, put another `agent.yaml` in it, read or replace the identity key.
* It replaced the two accounts' entries and left every other one, and it left what already lay in the folder with the
  owner and rights it had.
* Between creating a folder and granting, the folder had what `%ProgramData%` hands down: users may create files in it.
* `icacls` was started by its bare name, found through the search path of the session.
* The folder of the binary was created on the way, without a look.
* `hub-check` read `state_dir` before any of this.

Which folders does `install-service` take over, and what does it do with one that is already there?

## Decision Drivers

* An account without administrator rights gets nothing of LocalSystem through the agent's folders, neither by being
  there first nor afterwards.
* A refusal comes before any change, with a fixed code, the state and the next step.
* A folder never has other rights than its own, not for a moment.
* No program's text is read to decide, and no program is found through a search path.
* An installation an earlier `install-service` made keeps installing without anyone's doing.
* The rule is tested where the checks run, not only on Windows.

## Considered Options

* Repair in place: take ownership, remove the other entries, reset what lies in the folder.
* Take a folder over only if it is the machine's alone, and create a missing one with its rights in one call.
* Always start with a new folder and move one that is there away.
* Look at the folder alone, not at what lies in it and above it.

For reading and setting the rights: the Windows API, or `icacls` by its full path in the system folder.

## Decision Outcome

Chosen option: "Take a folder over only if it is the machine's alone", because rights can be repaired and content
cannot. A folder another account could write to may hold an `agent.yaml`, a key or a remembered operator key nobody
chose; making it the administrators' would vouch for them. A new folder every time would throw the host's identity
away at each install. The folder alone is not enough: a file keeps its owner when the folder's rights change, and
whoever may rename a folder above puts another one in its place.

* **The folders:** the folder of `agent.yaml` (`%ProgramData%\vordr`), `state_dir` and the folder of the binary
  (`%ProgramFiles%\Vordr`). `state_dir` must be an absolute path: the service would look for a relative one from its
  own folder.
* **The machine's accounts** are SYSTEM, the administrators and TrustedInstaller, to whom Windows gives its own
  folders; by SID. The account that runs `install-service` is not one of them: what it owns, its programs without
  administrator rights can change.
* **A folder that is missing** is created with its owner and its access list in the same call, level by level. It
  belongs to the administrators and takes nothing from the folder above. In the folder of `agent.yaml` and in
  `state_dir` SYSTEM and the administrators have full control and nobody else has anything. In the folder of the
  binary users may also read and run, as `%ProgramFiles%` gives it.
* **A folder that is there** is taken over only if all of this holds:
  * It is a folder and no reparse point (junction, symbolic link, mounted volume).
  * It belongs to one of the machine's accounts.
  * Its access list gives no other account a right to change it: to add a file or a folder, to delete, to delete what
    lies in it, to write attributes, to change the rights or to take ownership. An entry that only holds for what is
    created in it counts as well. A folder without an access list is open to everyone.
  * The same holds for every file and folder in it, up to 50 000 entries; above that it is no folder of the agent.
  * Every folder above it, up to the root of the volume, is no reparse point, belongs to one of the machine's accounts
    and gives no other account a right to replace what lies in it: to delete it, to delete what lies in it, to change
    its rights or to take ownership. A right to create beside it is not one, so `%ProgramData%` passes. The root of a
    volume cannot be renamed, so a right to delete it does not count there.
* **What lies in it:** the folder of `agent.yaml` and `state_dir` then get their access list again, and every entry in
  them is left with what the folder hands down and nothing of its own. A right someone once gave on one file, to read
  the identity key for example, is gone. The owners stay, they are the machine's. The folder of the binary is looked
  at and not changed.
* **The refusal:** exit 2 with the code `folder_not_safe`, before anything changes. Each finding has its own code
  (`not_absolute`, `not_a_folder`, `link`, `foreign_owner`, `open_to_others`, `no_access_list`, `unknown_entry`,
  `unreadable`, `too_many_entries`), the path, and the account by SID and name; the next step follows. No option
  takes a refused folder over. The operator moves it away, and `install-service` creates its own; an identity that
  was in it is then new and waits for approval at the hub. A file the operator moved in keeps its old owner and
  rights: a copy in its place takes the folder's.
* **The order:** the folders are looked at before `hub-check` and before the installed `agent.yaml` is compared,
  which both read from them. Each folder is looked at again right before it is created or gets its rights, because
  installing PowerShell 7 in between takes minutes. A folder someone created in that time is judged as one that is
  there.
* **The Windows API, not `icacls`:** owner and access list are read from the opened entry and set with the calls
  Windows has for it. The open takes the entry itself, not what a link points at, and asks for no access to its
  content, so a file the running agent holds open is read as well. `icacls` by its full path would have closed the
  search path and nothing else: it cannot create a folder with its rights in one call, and the owner and the entries
  would have to be read out of text it writes in the language of the system
  ([ADR-0007](0007-fixed-codes-instead-of-error-texts.md)).

### Consequences

* Good, because a folder created before the install is refused, with the account it belongs to.
* Good, because a new folder is closed from its first moment.
* Good, because a file moved into the folder with its old owner and rights is found, which a look at the folder alone
  misses.
* Good, because single rights on files in `state_dir` do not outlast an install.
* Bad, because folders that belong to one administrator's own account instead of the group are refused, also where an
  earlier `install-service` created them that way. The operator hands them to the administrators or moves them away.
  A self-update is not affected: it does not run `install-service`.
* Bad, because a `state_dir` behind a junction or in a mounted volume is refused, and so is a `%ProgramData%` that
  was moved by a link.
* Bad, because a right the operator added by hand in the two closed folders, to read the log for example, is removed
  at every `install-service`.
* Bad, because an entry the administrator cannot read is refused as `unreadable` instead of judged.
* Bad, because the look holds when it is made. An administrator who opens a folder later is not noticed; the service
  does not look when it starts.
* Neutral, because `install-service` still starts `winget` by its name, and `rollback.cmd` starts `sc` that way:
  whose search path that is, is a question of its own.

### Confirmation

`cmd/vordr-agent/folder_check_test.go` holds the rule on a described file system, on every platform, with the
accounts and rights Windows gives `%ProgramData%`, `%ProgramFiles%` and a volume's root:

* a missing folder below them passes, and a folder as `install-service` leaves it passes with all in it
  (`TestAMissingFolderUnderWindowsOwnFoldersIsTaken`, `TestAFolderOfTheAgentIsTakenWithAllInIt`);
* a folder another account created is refused, also when only SYSTEM and the administrators are in its access list
  (`TestAFolderAnotherAccountCreatedIsNotTaken`), and so is each right to change it
  (`TestAFolderOthersMayChangeIsNotTaken`), a file in it (`TestWhatLiesInAFolderIsJudgedToo`), a link or a file in its
  place (`TestALinkOrAFileWhereAFolderBelongsIsNotTaken`) and a folder above that others can replace
  (`TestAFolderAboveThatOthersCanReplaceIsRefused`);
* the refusal names code, state and next step (`TestTheRefusalNamesCodeStateAndNextStep`), and the folders are
  looked at before the hub is asked (`TestInstallServiceLooksAtTheFoldersBeforeItAsksTheHub`).

`cmd/vordr-agent/folder_windows_test.go` runs on Windows against real folders: a missing folder is created with its
rights below a folder that hands down a right to write (`TestAMissingFolderIsCreatedWithItsRightsAndNoOthers`); a
folder that is there gets its rights again with all in it
(`TestAFolderThatIsThereGetsItsRightsAgainWithAllInIt`); a folder others can change, a folder of another owner, a
junction and a folder below one that others can replace are refused and stay as they are
(`TestAFolderOthersCanChangeIsRefusedAndStaysAsItIs`, `TestAFolderOfAnotherOwnerIsRefused`, `TestALinkIsNotFollowed`,
`TestBelowAFolderOthersCanReplaceNothingIsCreated`); `%ProgramData%` and `%ProgramFiles%` of the machine pass as
folders above (`TestWindowsOwnFoldersPassAsFoldersAbove`). One test needs administrator rights and says so when it
has none (`TestAsAdministratorAFolderIsCreatedForSystemAndTheAdministrators`).
