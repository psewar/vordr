---
status: accepted
date: 2026-12-27
decision-makers: maintainer (2026-12-27, asked for full paths; accepted with the merge); proposed by Claude
---

# The Windows service install starts programs by their full path

Closes what [ADR-0283](0283-the-windows-service-install-takes-over-no-folder-another-account-controls.md) left open:
`install-service` started `winget` by its name, and the service's recovery named `cmd.exe` and `sc` that way.

## Context and Problem Statement

`install-service` runs elevated. Windows finds a program named without a folder through the search path, and part of
that path belongs to the user: the alias of `winget` lies in the user's profile. A program that runs as this user
without elevation can put another file in its place, or another folder on the user's part of the path, and
`install-service` would start it elevated. The folders of Windows PowerShell came from environment variables, and an
account sets some of those for itself as well.

The recovery runs as LocalSystem. Its search path is the machine's, which only administrators change, but installers
add folders to it, and not each of those is closed. How do these programs get named so that no other account chooses
them?

## Decision Drivers

* Nothing another account can change is started elevated or as LocalSystem.
* Ask Windows for a fact instead of deriving it from the environment.
* `winget` still installs PowerShell 7 without a step by hand.

## Considered Options

1. Full paths that Windows itself names, `winget.exe` from the folder of its installed package
2. Keep the search path, and check rights and signature of the program it finds
3. Full paths built from `%SystemRoot%` and `%ProgramFiles%`
4. Install PowerShell 7 without `winget`, from a download

## Decision Outcome

Chosen: **option 1**.

* **Programs of Windows** (`cmd.exe`, `sc.exe`, Windows PowerShell) are named below the folder `GetSystemDirectory`
  returns. The module folder for Windows PowerShell lies below the known folder for programs.
* **`winget.exe`** is part of the package App Installer. Windows names the folders of the packages of its family that
  are registered for this account (`FindPackagesByPackageFamily`, `GetPackagePathByFullName`). Taken is only a package
  directly in `WindowsApps` below the known folder for programs, where only Windows itself installs. A package can also
  be registered from any other folder, for development, under the same family name.
* **No such package:** the step ends as before with the state and the next step, to install PowerShell 7 by hand.
  Nothing has changed by then. There is no way back to the search path.
* **The recovery** names `cmd.exe`, and `rollback.cmd` names `sc.exe`, by the full path found at the install.

Option 2 checks a file that can be replaced between the check and the start, and the alias is a link whose rights say
nothing about the program behind it. Option 3 relies on variables the account may set. Option 4 needs an address, a
version and a signature check of its own for what `winget` already does.

### Consequences

* Good, because a file on the search path or in the user's profile no longer runs elevated through `install-service`.
* Good, because the recovery does not depend on what installers add to the machine's search path.
* Bad, because App Installer on another volume is refused, although `winget` works there. PowerShell 7 is then
  installed by hand.
* Bad, because an installed host keeps its `rollback.cmd` and its recovery until `install-service` runs there again:
  a self-update replaces only the binary.
* Neutral, because the programs started inherit the environment of `install-service`. What they read from it is not
  decided here.
* Neutral, because a package update still finds `node` through the service's search path
  ([ADR-0282](0282-a-package-update-starts-nothing-that-another-account-can-change.md)).

### Confirmation

On Windows, in `cmd/vordr-agent`:

* `TestProgramsComeFromWindowsNotFromTheEnvironment` and `TestWingetIsNotTakenFromTheSearchPath` put files with the
  names of the programs first on the search path and point the variables for Windows' folders at them; none is taken.
* `TestWingetOnlyFromTheFolderOfInstalledPackages` refuses a package registered from another folder, below or beside
  `WindowsApps`, and one without `winget.exe`; `TestPackageFoldersOfAnUnknownFamily` covers a missing package.
* `TestRollbackScriptPutsBackOnlyWhilePending` runs the command line of the recovery with such a search path, and
  `sc.exe` answers.
