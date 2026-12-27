# Vördr – security findings on Windows servers

English · [Deutsch](security-findings.de.md)

> **Status:** Built are stages 1 and 3: the agent's security inventory and the check of a findings list as a command
> on the host (`vordr-agent inventory`, section 3.2), and the same check at the hub, from the inventory the agent sends
> and the list a client hands the hub (section 6); and of stage 4 the removal of .NET packages nothing needs (section
> 7.1). Everything else here is the plan, marked "not built yet".
> Decisions: [ADR-0215](../docs/adr/0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md) to
> [ADR-0219](../docs/adr/0219-windows-update-names-the-cves-of-each-pending-update.md) and
> [ADR-0228](../docs/adr/0228-unused-dotnet-packages-are-removed-by-their-own-installer.md). The rest of the design:
> [architecture.md](architecture.md).

A vulnerability scanner outside Vördr reports per host what it found: software, vendor, version, CVE ids and the paths
it saw it at. Vördr checks each finding on the host - is it still there, where does it come from, who uses it - and
names what fixes it. Where its principles allow, a button fixes it; the rest it hands to people with a reason.

## 1. Answer

| Kind of finding | What fixes it | Vördr |
|---|---|---|
| `winget-upgrade` | a newer version of the winget package that owns it | built: `install` with `app:<id>`, `programs` or `all`, by button (5.1) |
| `dotnet-update` | a newer patch of a supported .NET in use | built where winget or Windows Update offers it; which update has it: not built yet (5.2) |
| `microsoft-update` | an update of Windows or another Microsoft product | built: `install` with `security` or `all`, by button; which update has it: not built yet (5.7) |
| `application-update` | the update of the tool or application that brings it | built when the owner is a winget package; otherwise its own way, Vördr names it (5.5) |
| `dotnet-remove` | uninstalling a .NET package nothing needs | built: `remove` with `dotnet:<package>`, by button (5.3, 7.1) |
| `remove-candidate` | taking away a version a runner's update left, or a file without owner and user | built for a runner's version: `remove` with `runner:<key>`, by button (5.6, 7.3); a single file: not built yet (7.4) |
| `dotnet-migrate` | a build of the application on a supported .NET | deliberately not: Vördr names the applications (5.4) |
| `vendor-update-missing` | nothing yet: the vendor has no newer release | deliberately not: Vördr says so (5.8) |
| `manual` | a person | the reason as a code (5.8) |

So a button fixes findings of the first five kinds today, as far as a package source offers the fix and the host's
`agent.yaml` allows the scope. With the verb `remove`, the two kinds of leftovers follow. Migrations and findings
without a newer release stay with people; Vördr makes them visible.

"Automatic" on Windows means: a command through the hub, from a button in Home Assistant or from an approved client
with role `operate` that sends the same command. Windows has no `install.auto`
([ADR-0086](../docs/adr/0086-windows-update-source.md)) and no reboot verb (architecture.md 11.1); that stays.

## 2. Principles that bound it

- **Closed verbs, no shell, no names from outside** ([ADR-0005](../docs/adr/0005-closed-verbs-without-shell.md)): a
  finding chooses nothing that happens on a host. Remedies go through the verbs that exist
  ([ADR-0217](../docs/adr/0217-remedies-go-through-the-verbs-that-exist.md)).
- **The local policy decides** ([ADR-0109](../docs/adr/0109-the-install-button-installs-at-once.md)): a remedy says
  whether the host's `agent.yaml` allows its scope; it never widens it.
- **Findings are data** ([ADR-0216](../docs/adr/0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md)):
  compared with the inventory, never a path the agent acts on or connects to.
- **State as a fact** ([ADR-0007](../docs/adr/0007-fixed-codes-instead-of-error-texts.md)): statuses, assessments,
  reasons and warnings are fixed codes.
- **Not Vördr's:** the scanner, the list of findings and its tickets, the update configuration of the host
  (Microsoft Update, WSUS), deferrals.

## 3. The security inventory

### 3.1 What it reads

Read in Go, without starting anything it finds
([ADR-0215](../docs/adr/0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md)); the code is
`internal/secinv`.

- **.NET:** the shared frameworks below `<ProgramFiles>\dotnet\shared` (x64) and `<ProgramFiles(x86)>\dotnet\shared`
  (x86). For every `*.runtimeconfig.json` outside them, the release .NET would give the application by its roll-forward
  rules, with the base framework an ASP.NET Core release names. Per runtime: who uses it, who has it loaded, which
  product brought it, and whether its major version still gets fixes.
- **Starters:** IIS sites with their pools (`applicationHost.config`), services (registry) and scheduled tasks (the
  task scheduler's files; Windows' own left out). An application in a starter's folder runs; one without is often an
  old deployment.
- **OpenSSL:** libraries and `openssl.exe` by name, with version resource, the version compiled in for builds without
  one, SHA-256, owner from the uninstall list, starter and application folders, loading processes, identical copies. A
  starter in a folder `bin` stands for the folder above it. A library nobody else owns belongs to the programs in its
  own folder ([ADR-0234](../docs/adr/0234-a-library-beside-the-programs-that-may-load-it-is-no-leftover.md)).
- **Products:** the uninstall list (64- and 32-bit), and winget's list of installed packages with the versions it
  offers. Of a product whose install folder lies on a local fixed disk, the names in that folder that are versions
  (`versionFolders`, such as `159.0.8154.113`): programs that update themselves keep each version in such a folder.
  None when the folder holds none, cannot be read or holds more than 32 ([ADR-0253](../docs/adr/0253-the-inventory-lists-a-products-version-folders-so-the-hub-knows-an-old-one-is-gone.md)).
- **Runners** of continuous integration that update themselves, found by their service (`AgentService.exe` or
  `RunnerService.exe` in a folder `bin`): the version the junctions `bin` and `externals` lead to, and every version
  beside it with whether it can go (7.3, [ADR-0238](../docs/adr/0238-a-runners-older-version-is-removed-once-its-links-lead-to-a-newer-one.md)).
  A library in a version beside the current one does not belong to the runner's service.
- **Where:** program folders, ProgramData and `inetpub` with subfolders, the starters' folders, the runners' version
  folders, the folders of `security_inventory.roots` in `agent.yaml` and of `--root` (each on a local fixed disk), and
  without subfolders `System32`, `SysWOW64` and the folders of a finding's paths. No junctions, no user profiles unless
  a starter lies there.
- **Everywhere:** `security_inventory.all_drives` in `agent.yaml`, or `--all-drives`, searches every local fixed disk
  with the user profiles instead. Windows' own folder stays out, except the profiles of the accounts services run as
  ([ADR-0232](../docs/adr/0232-the-agent-searches-all-drives-where-agent-yaml-says-so.md)). `scan.method` says which it was:
  `known-locations` or `all-drives`.
- **What it searched:** `scan.searched` names every folder the search started in, with or without subfolders;
  `scan.excluded` what it leaves out below them; `scan.unsearched` what it did not enter - junctions, links, folders
  and libraries it could not read - at most 2,000, beyond that `scan.unsearchedCut`. The hub needs it to tell a library
  that is gone from one the search never saw (6,
  [ADR-0239](../docs/adr/0239-the-inventory-says-where-it-searched-so-the-hub-knows-a-library-is-gone.md)).
- **Copies of .NET,** such as a backup of the `dotnet` folder, are no applications: their `runtimeconfig.json` files
  belong to the frameworks and the SDK beside them.

### 3.2 The command on the host

```
vordr-agent inventory [--findings <file>] [--root <folder>]... [--all-drives]
```

Windows only, as administrator; without administrator rights it reads less and says so (`not_elevated`,
`tasks_unreadable`, `modules_unreadable`). It prints one JSON document in the shared format 1 of the operator's scripts:
`host`, `scan`, `dotnet` (`runtimes`, `applications`), `openssl`, `winget`, `findings`, `warnings`, and with a list
`findingsList`. Exit 0 printed, 2 refused before reading anything (`agent.yaml`, the list, a `--root` that is not a
folder on a local fixed disk, not Windows). It asks no hub and changes nothing. The search stops after 15 minutes; a
report whose search was cut off says so (`scan_incomplete`).

## 4. Checking findings

### 4.1 The list

A neutral list, kind `security-findings`, format 1. Whatever produces it (a scanner's export, a tool that manages the
findings) leaves out everything about people.

```json
{ "format": 1, "kind": "security-findings", "exportedAt": "2026-12-02T07:30:00Z",
  "servers": [ { "server": "host-a.example.org",
    "findings": [ { "software": ".net", "vendor": "microsoft", "version": "9.0.12.0", "cveCount": 2,
      "cves": [ { "id": "CVE-2026-11149", "riskScore": 97.2 } ],
      "paths": [ "c:\\program files\\dotnet\\shared\\microsoft.netcore.app\\9.0.12\\.version" ],
      "taskIds": [ "task-1" ] } ] } ] }
```

The entries for a host are those named like its node or host name (without domain, any case). The list is taken
whole or refused whole with the field and a code; the bounds are in ADR-0216.

### 4.2 Evidence, product and status

- **Evidence** per path: whether it exists, its version, its owner, the starters and applications whose folder holds
  it, the processes that loaded it - or a code why it was not checked (`not_checked`, `not_local`, `no_version`).
- **Product:** the runtime the path lies in (`dotnet-shared`), the installed product whose folder holds it or that
  carries the software's name (`uninstall`), winget's package (`winget`), or the file itself (`file`). A product
  that brings the component under another name (a tool with its own OpenSSL) stands as owner.
- **Status:** `present` while a path or the product still has the reported version or an older one; `fixed` when
  everything there is newer; `not-found` when neither a path nor the product is there; `unknown` when the host cannot
  tell, also for a finding without paths whose product is not found. A released runtime that is gone counts as fixed
  when a newer one of the same major version is there.
- **Remedy** for `present` and `unknown`: kind, install scope, `automatable`, a reason code, a text for people
  (section 5). `taskIds` and `cveCount` pass through unchanged, so a tool can close what is fixed.

### 4.3 Paths from a list

Compared with the inventory first. A path it does not cover is read only when it is absolute on a local fixed disk,
without `..`, a stream, a wildcard, a control character, a device name (`CON`, `NUL`, `COM1`, ... also with an
extension) or a name ending in a dot or a space, and only for metadata; registry paths only against the uninstall
list. Shares, device and pipe names are never opened: a share would make the agent connect as the machine account.
Reasons: ADR-0216.

Below a runner's `bin` or `externals`, a path stands for the same file in the version they lead to. A path in a version
folder of a runner that the inventory does not list is gone, at the hub too (ADR-0238). So is an OpenSSL library in a
folder the search went through in full (3.1, ADR-0239), and a path in a version folder of a product's install folder
that the inventory does not list, unless a product of the uninstall list lies in that folder (ADR-0253).

## 5. The remedy kinds one by one

### 5.1 `winget-upgrade`

The product (or the product that brings the component) is a winget package with a newer version. The scope is
`app:<id>` when `agent.yaml` lists that package as an app and allows it, else `programs`, else `all`; none allowed is
`scope_not_allowed`, and a package `agent.yaml` holds (`install.hold`) is `held`
([ADR-0229](../docs/adr/0229-a-winget-package-is-held-in-agent-yaml-and-shown-as-held.md)).
Prerequisites as for every winget run (architecture.md 11.1): the module, PowerShell 7 under
LocalSystem. Built.

### 5.2 `dotnet-update`

A supported .NET runtime in use. winget's `Microsoft.DotNet.Runtime.<major>`, `AspNetCore`, `DesktopRuntime`
packages patch it when their installed version is the runtime's: then it is a `winget-upgrade`. Otherwise the patch
comes through Microsoft Update - only when the host gets updates for other Microsoft products, or from a WSUS server
that offers them. Which pending update has it is not known yet: [ADR-0219](../docs/adr/0219-windows-update-names-the-cves-of-each-pending-update.md)
(not built yet) maps the finding's CVE ids onto pending updates and names the host's update service. Whether the old
patch folder goes away after a patch depends on the installer; the next inventory says it.

### 5.3 `dotnet-remove`

A runtime nothing uses: no started application would take it, no process has it loaded. What can be taken away is the
package that brought it (the ASP.NET Core, .NET or Desktop Runtime, the Hosting Bundle), so the inventory judges each
package with everything it brings (`dotnet.packages`):

- **`supersededBy`:** a newer patch of the same version line is installed beside every release it brings. .NET gives
  every application the newer one, so nothing needs this package. An application that insists on the exact old patch
  (`rollForward: Disable`) counts as its user.
- **`doubts`,** without a newer patch beside it: what the search did not see, as codes (`user_profiles`,
  `other_folders`, `directories_unreadable`, `processes_unreadable`). The first two are gone when all drives are
  searched (3.1). Processes that Windows protects, its own and those of an antivirus, are no doubt: they load no
  installed .NET. The report only counts them (`scan.protectedProcesses`,
  [ADR-0233](../docs/adr/0233-processes-windows-protects-are-no-doubt-about-dotnet.md)).
- **`blocked`:** why it stays. `in_use` (with the applications, SDKs and processes), `only_unhosted` (an application
  nothing starts would take it), `iis_module` (it brings the IIS module all ASP.NET Core sites use), `dotnet_host` (it
  brings the `dotnet.exe` the other releases start with), `no_uninstaller`, or what left the check incomplete.
- **`removable`:** nothing blocks it.

A removable package is fixed by the button (7.1) when `agent.yaml` allows it (`remove_not_allowed` otherwise); for one
that is not removable the report names the reason (`still_needed`), and a runtime no package brought (`no_package`),
such as a copied folder, is left to people. Where winget has a newer version of the package itself, the finding stays a
`winget-upgrade`.

### 5.4 `dotnet-migrate`

A runtime in use whose major version gets no more fixes. Only a build of the applications on a supported version
helps; Vördr does not build applications. The report names the applications, what starts them and what they resolve
to (`support_ended`), or that only applications nothing starts would take it (`only_unhosted`, often old
deployments that can go).

### 5.5 `application-update`

The component lies in the folder of a product, a site, a service, a task or an application, or beside programs that
load their libraries from there, and comes only with its update (Python and OpenSSL of a command line tool, OpenSSL
in the git of a build agent). When the owner is a winget package with a newer version, it is a `winget-upgrade` of
the owner. Otherwise the owner's own updater or its delivery pipeline; the report names it (`owner_updates`).
Whether the owner's newest release still brings the reported version, the next inventory after its update shows.

### 5.6 `remove-candidate`

A file without owner, outside every starter and application folder, not loaded, and for a library without other
programs in its folder: typically OpenSSL copies an installer left in its folder or in `System32`. In `System32` any
program may load them, so a person has to check that none does. Identical copies elsewhere are named. Files of
Windows itself are no candidates; only libraries the inventory knows that were copied there. Removing: the verb
`remove`, by moving into a quarantine (7.4, not built yet).

A library of another major version than the installed product whose folder holds it is a candidate too, with the
reason `no_remove_verb`, unless a process has it loaded: OpenSSL 4 renamed its libraries, and its installer leaves
those of OpenSSL 3 beside them. The product's update does not replace them, so it is no `winget-upgrade` (ADR-0239).

A file in a version a runner's update left beside the one it runs is a candidate as well, with the scope
`runner:<key>`: the whole version goes (7.3). Where it cannot, the reason is `still_needed` with the reasons of 7.3;
where the host's policy does not allow it, `remove_not_allowed`.

### 5.7 `microsoft-update`

A file of Windows or a product Microsoft delivers through Windows Update. The existing source installs it with scope
`security` or `all`, by button (architecture.md 11.1). Vördr does not register Microsoft Update or change WSUS
settings; it reports the service in use when ADR-0219 is built. A file Windows replaces at the next start stays
`present` until then; the reboot itself stays outside Vördr on Windows.

### 5.8 `vendor-update-missing` and `manual`

`vendor-update-missing`: winget knows the package and has nothing newer (`no_newer_package`). Nothing to install; a
deferral is the organisation's process. `manual` with its reason: the product is installed, but no package source of
Vördr knows it (`no_package_source`, its own updater fixes it); nothing says where the file comes from
(`no_owner_found`); the host cannot tell (`undecided`); the host cannot tell, but the product is installed at a newer
version than the scan reported (`installed_newer`, ahead of every other remedy of an `unknown` finding: no update
fixes what is updated already, ADR-0253); the newest version is installed beside this older copy, which
only its own uninstall removes (`newest_beside`,
[ADR-0235](../docs/adr/0235-an-older-copy-beside-the-newest-version-is-no-pending-update.md)); 7.2 says when the agent
can do that; the update is an MSIX package, which the service cannot install and a signed-in user can (`msix_user_only`,
[ADR-0275](../docs/adr/0275-the-windows-service-leaves-msix-packages-to-the-user.md)). Without winget's answer (`winget.state`), a `winget-upgrade` cannot be named and becomes `manual`.

## 6. Findings through the hub

Built. Decided in [ADR-0216](../docs/adr/0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md):
the list does not go to the agent; the hub matches.

- **Agent → hub:** the message `system_inventory`: the inventory of 3.1 without a list, with the uninstall list,
  winget's packages, where Windows and .NET lie, and what `agent.yaml` lets an install do (`internal/secinv`,
  `Inventory`). The agent reads it in the background after every check that reached the hub, one search at a time,
  and sends it only to a hub whose `status` names the feature `system_inventory`
  ([ADR-0067](../docs/adr/0067-hub-announces-features.md)). Larger than 1 MiB, it leaves out the applications; larger
  still, it sends nothing and logs it.
- **At the hub:** taken whole or refused whole (architecture.md 6.2,
  [ADR-0195](../docs/adr/0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md)); refused, the host
  keeps its last inventory, and the event `system_inventory_refused` names the field.
- **Client → hub:** a client hands the hub the list for a host: `/v1/ha` message `findings` (`request_id`, `node`, the
  findings as in 4.1), answered with `findings_result` and a code ([ha-integration.md](ha-integration.md) 5). The hub
  names `findings` in every client's `status`; the role is decided per list - below `operate` the answer is
  `role_forbids`. At most 500 findings, each with at most 32 paths, 200 CVEs and 32 task ids, texts and paths of at most
  1,024 characters; otherwise `bad_request`, never half taken. The hub decodes the list only after the client and the
  host are checked, and stops after the 501st finding: a client that may not hand in a list makes it hold none. An
  empty list drops the host's list.
- **Matching:** the hub keeps the last inventory and the last list per host in `<state_dir>/security/<node>.json` and
  checks them with the function of the command (`secinv.Match`) after every new list and every new inventory. It reads
  nothing on the host: a path the inventory does not cover is `not_checked`, and its finding `unknown` rather than
  guessed; a path in a release folder below a .NET installation's `shared` folder that the inventory does not list is
  gone, as on the host. So is an OpenSSL library the inventory does not list in a folder the search went through in
  full: below a folder in `scan.searched`, not below one it excluded or left out, from a search that did not run out of
  time (ADR-0239). An inventory without `scan.searched`, from an agent before it, gives `not_checked`. So is a path
  in a version folder of a product's install folder that the product's `versionFolders` do not name (3.1, ADR-0253);
  a product without them, from an agent before it, tells nothing.
- **Hub → clients:** the host view gets `security_findings` (the field `security` stays the count of pending security
  updates): when the hub took list and inventory, the counts per status, the findings with status, product and remedy
  (at most 500, without the evidence, which stays at the hub), the runtimes with their assessment (at most 200,
  without paths and installers, at most 10 users and processes each), and the .NET packages (5.3, at most 100) with
  the time since when no inventory found a use (`unusedSince`), all within 32 KiB: every host view goes to
  every client, Home Assistant included, and a snapshot of all hosts must fit one message. A larger view shortens the
  remedy texts, then the users of runtimes and packages, then leaves out the last findings, then the last runtimes,
  then the last packages, and says so (`cut`); the counts stay complete. A remedy's scope `app:<id>` names the app of
  `agent.yaml`, so a client sends `install_app:<id>` for it, and `remove_dotnet:<package>` for `dotnet:<package>`.
  Home Assistant does not show it yet (not built yet).
- **Known exploitation and exploit prediction:** with `kev:` or `epss:` in `hub.yaml` (neither needs `osv:`), each
  finding of the view is marked from the CVEs of its own list entry, as a package finding is (architecture.md 11.2):
  `knownExploited`, `kevCves`, `kevAdded`, `kevRansomware`, and the highest EPSS score as `epss` with `epssPercentile`
  and `epssCve`; absent when none is listed or scored. A new catalog or new scores mark every host's view anew
  ([ADR-0242](../docs/adr/0242-security-findings-carry-kev-and-epss-and-neither-needs-osv.md)).

## 7. Removing: the verb `remove`

By button only, inside `install.window` or with a reason, within `install.min_interval_h` and `install.burst`, one run at
a time.

### 7.1 .NET packages

Built; decided in [ADR-0228](../docs/adr/0228-unused-dotnet-packages-are-removed-by-their-own-installer.md).

```yaml
remove:
  unused_dotnet: true   # off by default; Windows only
```

- **Offer:** the agent announces the verb with this switch and an administrator's rights. The host view names the
  packages the last inventory calls `removable` (`capabilities.remove_dotnet`); a client with role `operate` sends
  `remove_dotnet:<package>`, and the hub signs `remove` with scope `dotnet:<package>`, for example
  `dotnet:aspnetcore-8.0.31-x64`. Anything the inventory does not offer is `not_allowed` at the hub.
- **Right before:** the agent reads the inventory anew, without winget, and looks for open files in the folders of the
  package's releases; that also finds processes that do not show their modules. In use is `rejected_in_use` with the
  users, gone or no longer certain is `rejected_changed`. Nothing was changed then, and it is no problem of the host.
- **The removal:** the package's own installer from `<ProgramData>\Package Cache\{GUID}\`, a folder only administrators
  can write to, with `/uninstall /quiet /norestart /log <file>`. Vördr never restarts the host for it. The installer's
  log becomes the run log.
- **Afterwards** a new inventory decides: gone is `ok`, or `ok_reboot_required` when Windows needs a restart for files
  that were open; still there is `failed_verification`, or `failed_package_manager` with the installer's exit code.
- **The way back** is installing the same version again.

### 7.2 Older copies beside the newest version

Built; decided in [ADR-0236](../docs/adr/0236-an-older-copy-is-uninstalled-where-windows-installer-says-what-goes.md).

```yaml
remove:
  older_copies: true   # off by default; Windows only
```

- **Judged in the inventory:** `olderCopies` has every copy winget lists apart from its newest version, with `removable`,
  the reasons against it and what uses it. It can go when Windows Installer put it there for the whole machine, says
  every file that goes, and none of them belongs to anything else.

  | Reason | Meaning |
  |---|---|
  | `entry_unclear` | winget does not say which entry of the uninstall list it is, or two fit |
  | `not_windows_installer` | it has an uninstaller of its own |
  | `other_account` | installed for a single account; only that account can uninstall it |
  | `files_unknown` | Windows Installer does not say every file that would go |
  | `newest_unclear` | it is not known which files the newest version has |
  | `shared` | its uninstall would take files or a service the newest version, another program or Windows has |
  | `in_use` | a site, service, task or process starts from its folders or has its files loaded |
  | `not_elevated`, `iis_config_unreadable`, `tasks_unreadable` | the check is incomplete |

- **What both versions share** stays when Windows Installer counts it for both: a file under one component goes only
  with the last installation. The same file under two components is `shared`.
- **Offer:** as for .NET packages, with `capabilities.remove_older`, the command `remove_older:<package>/<version>` and
  the scope `older:<package>/<version>`, for example `older:Example.App/4.1.0`. The view's `older_beside` carries
  `removable`, `blocked` and `used_by`, also where the policy does not allow the removal.
- **Right before:** the agent asks winget again, judges the copy anew and looks for open programs and libraries among
  the files that go. In use is `rejected_in_use`, anything else against it `rejected_changed`.
- **The removal:** `msiexec /x {ProductCode} /qn /norestart` with a log. It closes no program and never restarts the host.
- **Afterwards** every file the newest version had must still be there; a lost one is `failed_verification` with the
  advice to repair the newest version. Then the uninstall list decides as in 7.1.
- **Not checked:** settings. An environment variable, a script or a configuration file may still name the folder of the
  old version; the client says so before the person confirms.

### 7.3 Older versions of a runner

Built; decided in [ADR-0238](../docs/adr/0238-a-runners-older-version-is-removed-once-its-links-lead-to-a-newer-one.md) and
[ADR-0255](../docs/adr/0255-a-runners-own-service-is-restarted-when-it-still-runs-from-the-version-to-remove.md).

```yaml
remove:
  older_runner_versions: true    # off by default; Windows only
  restart_runner_service: true   # off by default; only with older_runner_versions
```

- **Judged in the inventory:** `runners` has per runner its folder, its service, the version `bin` and `externals` lead
  to (`current`) and every version beside it (`beside`) with its folders, `removable`, the reasons against it and what
  uses it. One can go when it is older than the current one and nothing uses it.

  | Reason | Meaning |
  |---|---|
  | `current_unclear` | `bin` and `externals` are no junctions, or do not lead to the folders of one version beside them |
  | `not_older` | not older than the current version: the runner's update is under way |
  | `in_use` | a service, task or site starts from its folders, or a process has its files loaded |
  | `not_elevated`, `iis_config_unreadable`, `tasks_unreadable` | the check is incomplete |

- **Offer:** as for .NET packages, with `capabilities.remove_runner`, the command `remove_runner:<key>` and the scope
  `runner:<key>`. The key is twelve hexadecimal digits of a hash of the runner's folder and the version, for example
  `runner:0123456789ab/4.273.0`; a finding in that version names it as its remedy's scope.
- **Right before:** the agent reads the runners anew and judges the version again. A junction or a link inside is
  `rejected_changed`, an open program or library `rejected_in_use`.
- **The runner's service:** a runner's update replaces what its service starts, but the service's own process runs from
  the version before until it restarts. With `restart_runner_service` the agent restarts this one service first, when its
  process runs from a folder of the version and the runner works on no job; it asks for a job once more right before the
  stop. Then it looks for open programs and libraries again. What is still open is `rejected_in_use`, a service that
  does not run again is `failed_health`; in both cases nothing was removed. Without the key the refusal names it.
- **The removal:** every folder of the version is moved aside (`<folder>.vordr-removing`), then deleted. When one does not
  move, because Windows keeps a folder with an open file in place, the others go back and the result is
  `rejected_in_use`. It stops no service but the runner's own and never restarts the host. The run log names every step.
- **Afterwards** no folder of the version may be left, else `failed_verification`. The next inventory shows the findings
  on it as fixed.
- **No way back:** no runner goes back to a version it left, and its next update deletes that version anyway.

### 7.4 Orphaned files

Not built yet; proposed in [ADR-0218](../docs/adr/0218-a-remove-verb-for-unused-runtimes-and-orphaned-files-allowed-in-agent-yaml.md).

`remove` with `file:<id>`, role `admin`: moves a file the inventory reported as a candidate, when a pattern under
`remove.files` in `agent.yaml` covers it and its hash is unchanged, into `<state_dir>\quarantine\<job_id>\` with a
manifest. The way back is `vordr-agent quarantine restore <job_id>` on the host.

## 8. New fields and messages

| Where | What | Stage |
|---|---|---|
| command on the host | `vordr-agent inventory [--findings <file>] [--root <folder>]... [--all-drives]` | 1, built |
| `report` (agent → hub) | per Windows update `cves`; fact `windows_update_service` | 2 |
| new message `system_inventory` (agent → hub) | the inventory of 3.1, behind a hub feature | 3, built |
| `/v1/ha` `findings` / `findings_result` | a client hands the hub a host's list | 3, built |
| `HostView.security_findings` | counts per status, findings with remedy, runtimes, .NET packages | 3, built |
| `HostView.older_beside` | per older copy `removable`, `blocked`, `used_by` | 4, built |
| `system_inventory` `runners` | per runner its current version and the versions beside it with `removable`, `blocked`, `usedBy` | 4, built |
| `system_inventory` `scan.searched`, `excluded`, `unsearched`, `unsearchedCut` | where the search went and what it left out | 3, built |
| `system_inventory` `products[].versionFolders` | the version folders in a product's install folder | 3, built |
| `agent.yaml` | `security_inventory.roots` and `all_drives` (3, built); `remove.unused_dotnet`, `remove.older_copies`, `remove.older_runner_versions`, `remove.restart_runner_service` (4, built); `remove.files` | 3, 4 |
| verb `remove`, codes `rejected_in_use`, `rejected_changed` | removing with the checks of section 7 | 4, built for .NET packages, older copies and runners' versions |
| `HostView.capabilities` | `remove_dotnet`, `remove_older`, `remove_runner` (built); `remove_file` | 4 |

## 9. Threat model

Additions to architecture.md 5:

| Attacker has … | can | cannot |
|---|---|---|
| a findings list (stage 1, on the host) | make the inventory read metadata of local files on fixed disks and list their folders | open a share, a device or a pipe; make the agent change, start or connect to anything |
| taken over the hub (stage 3) | read which host has which finding, and mark findings fixed in the views | make an agent read a path, act on a list or install beyond the policies |
| an approved client with role `operate` (stage 3) | hand the hub a list, which only changes the views | more than with role `operate` today |
| an approved client with role `operate` (stage 4, `remove`) | have a .NET package, an older copy or a runner's older version removed that the host's inventory offers and the agent finds unused right before | name a path, a command or a package the host did not report; take the version a runner runs; restart the host |
| taken over the hub (stage 4, `remove`) | remove what `agent.yaml` allows and the agent's own check finds unused - which may break an application nobody knew of | remove anything else, delete a file outside a runner's older version, empty the quarantine |

## 10. Stages

| Stage | Content | Status |
|---|---|---|
| 1 | inventory and check of a list as a command on the host (ADR-0215, ADR-0216, ADR-0217) | built |
| 2 | Windows Update names the CVEs of pending updates and the update service (ADR-0219) | not built yet |
| 3 | inventory to the hub, list from a client, matching at the hub, host view (ADR-0216) | built; showing it in Home Assistant: not built yet |
| 4 | the verb `remove`: .NET packages nothing needs (ADR-0228), older copies (ADR-0236), runners' older versions (ADR-0238); orphaned files with quarantine and the way back (ADR-0218) | built, except files |

Stage 2 comes first: it is small and makes the most common findings (.NET patches) precise. Stage 3 needs the hub
before the agents, as every new message.

## 11. Limits

- "No use found" is a candidate: an application that runs rarely, starts another way or loads a library itself is not
  seen. Two inventories some days apart catch more loaded modules. With a newer patch installed beside it, an unused
  .NET package is no candidate but certain (5.3).
- An application shipped as a single file has no `runtimeconfig.json` and is only seen while it runs. A volume mounted
  only in a folder is not searched.
- The newest Hosting Bundle is never offered for removal while the IIS module is installed, even where no site uses it.
- A runtimeconfig does not say 32 or 64 bit; each architecture resolves it among its own releases, and an application
  counts for what it would take in either.
- A machine-wide `DOTNET_ROLL_FORWARD` is a warning; the resolution does not apply it.
- The end dates of .NET support are a table in the code, extended with every major release; a version it does not
  know is `unknown`.
- A product's name is matched by the words of the finding's software and vendor; when no path tells, the match can
  miss a product with another name.
- At the hub, a path the inventory does not cover (a program such as `chrome.exe`) is not read: its finding is
  `present` when the product still has the reported version, and `unknown` once it is newer - `fixed` only on the host.
  Findings on .NET runtimes, OpenSSL libraries, uninstall entries, a runner's versions and findings without paths get the
  host's answer. An OpenSSL library behind a junction, in a folder the search left out, or on a host where the list of
  what it left out reached its bound stays `unknown` there once it is gone.
