---
status: proposed
date: 2026-12-01
decision-makers: open for the maintainer; proposed by Claude, with the first stage built; status becomes accepted with the merge that builds it
---

# The agent reads a security inventory of Windows hosts itself, in Go, first as a local command

Builds on [ADR-0066](0066-inventory-from-metadata.md) (an inventory from the files package managers leave, no package
manager started) and [ADR-0007](0007-fixed-codes-instead-of-error-texts.md) (states as fixed codes). It is the base of
[ADR-0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md) and
[ADR-0217](0217-remedies-go-through-the-verbs-that-exist.md).

## Context and Problem Statement

A vulnerability scanner outside Vördr reports, per host, software with vendor, version, CVE ids and the paths it saw
it at. On Windows servers most findings fall into a few groups: shared .NET runtimes under
`Program Files\dotnet\shared`, OpenSSL libraries that a tool or an installer brought along (in its own folder, as a copy
in `System32`, or left behind), browsers and other programs.

To check a finding and to tell what fixes it, one has to know more than Vördr's sources say. winget lists programs,
Windows Update lists updates. Neither says which shared runtimes are installed, which application would run on which
of them by .NET's roll-forward rules, what starts those applications (IIS sites, services, scheduled tasks), which
process has a library loaded, which OpenSSL copies exist and to which product they belong.

A read-only PowerShell script outside the repository answers these questions today, from an administrator's session.
How does the agent learn the same, and where does it show it?

## Decision Drivers

* One set of rules: the agent and the script give the same answer, in the same format.
* Only reading. Nothing found on the disk runs: no `dotnet --list-runtimes`, no program of an application, no installer
  (ADR-0066).
* The service runs as LocalSystem; what it needs must work there without modules that refuse that account
  ([ADR-0053](0053-powershell-7-for-the-service.md)).
* The rules are tested with a made-up host on any system; the build runs on Linux.
* No new dependency.

## Considered Options

1. Embed the PowerShell script, as the winget and Windows Update sources embed theirs
   ([ADR-0050](0050-winget-via-powershell-module.md), [ADR-0086](0086-windows-update-source.md)).
2. The same rules in Go, with the Win32 functions the script uses underneath: registry, version resources, process and
   module snapshots, and PowerShell only for winget's own list.
3. Leave it to the script; Vördr only takes its result.

## Decision Outcome

Chosen option: **2**.

* The script reads files and the registry; none of it needs a COM object. The functions it uses are in
  `golang.org/x/sys/windows`, already a dependency: `GetFileVersionInfo` and `VerQueryValue` for version resources,
  `CreateToolhelp32Snapshot` with `Module32First`/`Module32Next` for loaded modules (64- and 32-bit), the registry for
  the uninstall list, the services and the machine environment, the task scheduler's own files below
  `System32\Tasks` for scheduled tasks, `applicationHost.config` for IIS.
* winget's list of installed packages stays in PowerShell, through the module and the PowerShell the winget source
  uses, with the same check for PowerShell 7 under LocalSystem.
* **What it reads** (`internal/secinv`):
  * shared frameworks below `<ProgramFiles>\dotnet\shared` (x64) and `<ProgramFiles(x86)>\dotnet\shared` (x86);
  * every `*.runtimeconfig.json` outside the .NET installation, with the release .NET would give it under each
    roll-forward policy (`Disable`, `LatestPatch`, `Minor`, `LatestMinor`, `Major`, `LatestMajor`,
    `rollForwardOnNoCandidateFx`), including the base framework an ASP.NET Core release names in its own
    runtimeconfig;
  * IIS sites with their pools, services and scheduled tasks (Windows' own under `\Microsoft` left out), and for each
    application whether one of them starts it;
  * OpenSSL libraries and `openssl.exe` by their names, with version resource, the version OpenSSL compiles in for
    builds without one, SHA-256, size, owner (the installed product whose folder holds it), the folders of starters and
    applications they lie in, the processes that loaded them, and identical copies elsewhere;
  * the uninstall list (64- and 32-bit) and the products that brought a runtime.
* **Where it searches:** the program folders, ProgramData and `inetpub` with their subfolders, the folders of the
  starters, folders the command names (`--root`), and without subfolders `System32`, `SysWOW64` and the folders of a
  finding's paths. Junctions and links are not followed; the user profiles are left out unless a starter lies there.
* **Assessments** as the script's: a runtime is `in-use`, `only-unhosted-applications` or `no-use-found`; a library
  `loaded`, `in-application-folder`, `part-of-product` or `no-owner-no-user`. A runtime also says whether its major
  version still gets fixes, from a table of end dates in the code.
* **First a local command,** `vordr-agent inventory [--findings <file>] [--root <folder>]...` (design 6.3), on Windows
  only. It prints the report in the shared format 1 of the operator's scripts, so that what reads one reads the other:
  the scripts' field names (camelCase) and assessment codes, plus fields of its own (`support`, `winget`,
  `findingsList`); warnings are fixed codes instead of the script's texts. It asks no hub.
* Sending the inventory to the hub is a later stage, behind a hub feature (ADR-0216).

Rejected:

* **Option 1,** because every call would start PowerShell as LocalSystem with its module paths and profile rules, the
  answer would come back as text to parse, and the rules could only be tested on Windows with the script itself.
* **Option 3,** because Vördr could then neither check a finding after a fix nor say which of its buttons fixes it,
  and the script would need someone at the host.

### Consequences

* Good, because the agent answers the same questions as the script, without starting anything it finds and without a
  new dependency.
* Good, because the rules are tested on every system with a made-up host, including the script's own test server.
* Bad, because the rules exist twice as long as the script is in use; the tests mirror the script's cases, and a
  change of a rule changes both.
* Bad, because the table of .NET support dates must be extended with every major release; a major version it does not
  list is `unknown`, never `supported`.
* Bad, because "no use found" is a candidate, not proof: an application that runs rarely, starts another way or loads
  a library itself is not seen. A runtimeconfig does not say 32 or 64 bit; each architecture resolves it among its
  own releases, and it counts for what it would take in either. A machine-wide
  `DOTNET_ROLL_FORWARD` is named as a warning, not applied.
* Neutral: the report's field names follow the shared format, not Vördr's snake_case; they are its interface.

### Confirmation

`internal/secinv`: `TestRuntimesAndTheirUse`, `TestRollForward` (every policy, the legacy setting, self-contained, the
SDK is no application), `TestEachArchitectureResolvesOnItsOwn`, `TestPreviewRequests`, `TestScanCutOffSaysSo`,
`TestOnlyFixedDisksAreSearched`, `TestOpenSSLLibraries`, `TestStartersFromServicesAndTasks`, `TestWarnings`,
`TestReportIsTheSharedFormat`, `TestSupportTable`; mutation probes on the roll-forward rule and the support date are
caught. `cmd/vordr-agent`: `TestInventoryScopes`, `TestInventoryRefusesBeforeReading`.
