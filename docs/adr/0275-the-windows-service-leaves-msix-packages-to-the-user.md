---
status: accepted
date: 2026-12-26
decision-makers: maintainer (2026-12-26, asked for the correction; accepted with the merge); proposed by Claude
---

# The Windows service leaves MSIX packages to the user

Refines [ADR-0050](0050-winget-via-powershell-module.md) and follows
[ADR-0063](0063-winget-skip-unknown-versions.md) in how a package is left out.

## Context and Problem Statement

On Windows the agent runs as LocalSystem ([ADR-0015](0015-windows-service-localsystem.md)) and has winget upgrade what
it lists. Some of these updates are MSIX packages, the format of the store: frameworks such as Microsoft.UI.Xaml, and
programs. Windows registers an MSIX package for a user, and it refuses to do so for LocalSystem ("Register" is
rejected for the local system account). winget then reports `InvalidOptions` with `0x80070057`, and the whole run ends
as `failed_package_manager`, although every other package went through. The next run fails the same way.

What LocalSystem sees is not what the users have either: winget asks Windows for the MSIX packages of the account it runs
under. A package installed by a user is not in the service's list, and one that is in the list says nothing about the
version a user runs.

What does the service do with an update that comes as an MSIX package?

## Decision Drivers

* No update is offered that the service can never install, and no lasting problem comes from one.
* What is left out is named.
* Decided on what winget states, not on an error ([ADR-0007](0007-fixed-codes-instead-of-error-texts.md)).
* What the service can install today stays installable.

## Considered Options

1. Upgrade them for the whole machine (`-Scope System`), which provisions the package for all users.
2. Leave out every package that is installed as an MSIX package.
3. Leave out every package whose update would come as an MSIX package.
4. Run the upgrade in the session of the signed-in user.
5. Take the refusal as a result of its own that does not fail the run.

## Decision Outcome

Chosen option: 3.

* **How it is told:** for every package with an update, the scripts ask winget which installer the upgrade would take
  (`GetApplicableInstaller` of the newest version). Its type, or the type inside the archive it is packed in, is `Msix`.
  The module keeps that object to itself, so the script reaches it by reflection, as the inventory already does for the
  uninstall entry ([ADR-0236](0236-an-older-copy-is-uninstalled-where-windows-installer-says-what-goes.md)). Without an
  answer the update counts as before.
* **As the service** such an update is not pending, no scope takes it, and the fact `winget_msix_not_by_service` names
  the package. It raises no problem.
* **In a user's session** (the agent in the foreground) nothing changes: there Windows registers the package.
* **The inventory** names no available version for it. The remedy of a finding about it is `manual` with the reason
  `msix_user_only` and the version, instead of a `winget-upgrade` the service cannot carry out.

Rejected:

* **Option 1,** because the service does not find what a user installed, so the upgrade has nothing to start from, and
  because it would give a program to every user of the PC that one of them has.
* **Option 2,** because some programs are MSIX packages and are updated by an ordinary installer, for example the
  Windows App Runtime. The service installs those.
* **Option 4,** because the service would run programs in a user's session, a new boundary to cross for packages the
  store keeps up to date by itself.
* **Option 5,** because only a run would know. The host would offer an update every day that never installs.

### Consequences

* Good, because "update all" ends as `ok` when everything the service can do is done.
* Bad, because Vördr updates no MSIX package on a host where it runs as the service. The store or winget in the user's
  session does.
* Bad, because the fact raises no attention in Home Assistant; `vordr-agent check` and the report have it.
* Bad, because the question goes through an object the module does not publish. If a later module names it differently,
  the update counts as pending again and fails as before; nothing is hidden by it.
* Neutral: agent and hub work in any order. A hub before this change ignores the new field and calls the remedy
  `vendor-update-missing`.

### Confirmation

* `internal/source/winget`: `TestTheListScriptFindsMSIXPackages` runs the script in a real PowerShell with a stand-in
  for winget's module, with an MSIX package, one inside an archive and one winget gives no answer for;
  `TestTheServiceLeavesOutMSIXPackages`, `TestTheServiceInstallsNoMSIXPackage`, both also for a user's session.
* `internal/secinv`: `TestTheServiceHasNoUpdateForMSIXPackages`, `TestAnMSIXUpdateIsLeftToTheUser`.
