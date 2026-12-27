---
status: accepted
date: 2026-12-27
decision-makers: maintainer (2026-12-27, asked for the full path; accepted with the merge); proposed by Claude
---

# npm on Windows is the one its installer registered

Closes what [ADR-0284](0284-the-windows-service-install-starts-programs-by-their-full-path.md) left open: a package
update on Windows found `node` through the service's search path.

## Context and Problem Statement

For npm the agent starts `node.exe` with npm's script beside it. The service runs as LocalSystem and took the first
`node.exe` on the machine's search path.
[ADR-0282](0282-a-package-update-starts-nothing-that-another-account-can-change.md)
looks at that file, its folder and the folders above before it is started, so a `node.exe` another account can change
does not run. Which one is found, the search path still decides:

* An installer adds a folder that ordinary users may write. Whoever puts a `node.exe` there stops every npm update of
  the host.
* An administrator's tool brings its own, older `node.exe`, and the updates run with that one.
* `vordr-agent packages --plan` runs with the search path of whoever calls it, so the dry run can judge and start
  another npm than the service.

Which npm does an update on Windows take?

## Decision Drivers

* No other account chooses the program, nor whether an update runs.
* The dry run and the service take the same one.
* Nothing to configure where Node.js is installed the usual way.

## Considered Options

1. The folder the installer of Node.js registered for all users
2. The search path, with the look of ADR-0282, as before
3. The registered folder, and the search path where there is none
4. A key in `agent.yaml` that names the folder

## Decision Outcome

Chosen: **option 1**.

* The agent reads `InstallPath` of `HKEY_LOCAL_MACHINE\SOFTWARE\Node.js`, which only administrators write, and takes
  `node.exe` and `node_modules\npm\bin\npm-cli.js` from that folder. Both must be there, and the path must be a full
  one.
* The look of ADR-0282 stays as it is and comes before the first start.
* Without such a folder an npm update ends with `rejected_unsupported`, as before without npm. The detail names the
  registry value and the next step. There is no way back to the search path: with option 3 it would decide again on
  the hosts where nobody expects it.

Option 4 can follow in a decision of its own when a host needs it. Linux stays as it is: systemd gives the service a
fixed search path of system folders, and there is no registered folder to ask for.

### Consequences

* Good, because a folder on the search path neither chooses the npm of an update nor stops it.
* Good, because the dry run judges what the service would start.
* Bad, because **breaking**: a Node.js that was only unpacked, or set up by a version manager without the installer's
  entry, is no longer found. Node.js has to be installed for all users.
* Neutral, because what npm starts itself, such as `git` for a dependency from a repository, is still found through
  the search path it inherits.

### Confirmation

`internal/inventory/npm_windows_test.go`, on Windows: a `node.exe` with npm first on the search path is not taken
(`TestNpmIsNotTakenFromTheSearchPath`); the folder is the registered one, and a missing key or value gives none
(`TestNodeFolderIsTheRegisteredOne`); a folder without npm, an empty one and a relative one are refused
(`TestNpmInItsFolder`).
