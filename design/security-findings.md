# Vördr – security findings on Windows servers

English · [Deutsch](security-findings.de.md)

> **Status:** Built are stages 1 and 3: the agent's security inventory and the check of a findings list as a command
> on the host (`vordr-agent inventory`, section 3.2), and the same check at the hub, from the inventory the agent sends
> and the list a client hands the hub (section 6). Everything else here is the plan, marked "not built yet".
> Decisions: [ADR-0215](../docs/adr/0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md) to
> [ADR-0219](../docs/adr/0219-windows-update-names-the-cves-of-each-pending-update.md). The rest of the design:
> [architecture.md](architecture.md).

A vulnerability scanner outside Vördr reports per host what it found: software, vendor, version, CVE ids and the paths
it saw it at. Vördr checks each finding on the host - is it still there, where does it come from, who uses it - and
names what fixes it. Where its principles allow, a button fixes it; the rest it hands to people with a reason.

## 1. Answer

| Kind of finding | What fixes it | Vördr |
|---|---|---|
| `winget-upgrade` | a newer version of the winget package that owns it | built: `install` with `app:<id>` or `all`, by button (5.1) |
| `dotnet-update` | a newer patch of a supported .NET in use | built where winget or Windows Update offers it; which update has it: not built yet (5.2) |
| `microsoft-update` | an update of Windows or another Microsoft product | built: `install` with `security` or `all`, by button; which update has it: not built yet (5.7) |
| `application-update` | the update of the tool or application that brings it | built when the owner is a winget package; otherwise its own way, Vördr names it (5.5) |
| `dotnet-remove` | uninstalling a runtime nothing uses | a new verb `remove`, not built yet (5.3, 7) |
| `remove-candidate` | moving away a file without owner and user | a new verb `remove`, not built yet (5.6, 7) |
| `dotnet-migrate` | a build of the application on a supported .NET | deliberately not: Vördr names the applications (5.4) |
| `vendor-update-missing` | nothing yet: the vendor has no newer release | deliberately not: Vördr says so (5.8) |
| `manual` | a person | the reason as a code (5.8) |

So a button fixes findings of the first four kinds today, as far as a package source offers the fix and the host's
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
  one, SHA-256, owner from the uninstall list, starter and application folders, loading processes, identical copies.
- **Products:** the uninstall list (64- and 32-bit), and winget's list of installed packages with the versions it
  offers.
- **Where:** program folders, ProgramData and `inetpub` with subfolders, the starters' folders, the folders of
  `security_inventory.roots` in `agent.yaml` and of `--root` (each on a local fixed disk), and without subfolders `System32`, `SysWOW64` and the folders of a finding's paths. No junctions, no user profiles
  unless a starter lies there.

### 3.2 The command on the host

```
vordr-agent inventory [--findings <file>] [--root <folder>]...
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

## 5. The remedy kinds one by one

### 5.1 `winget-upgrade`

The product (or the product that brings the component) is a winget package with a newer version. The scope is
`app:<id>` when `agent.yaml` lists that package as an app and allows it, else `all`; neither allowed is
`scope_not_allowed`. Prerequisites as for every winget run (architecture.md 11.1): the module, PowerShell 7 under
LocalSystem. Built.

### 5.2 `dotnet-update`

A supported .NET runtime in use. winget's `Microsoft.DotNet.Runtime.<major>`, `AspNetCore`, `DesktopRuntime`
packages patch it when their installed version is the runtime's: then it is a `winget-upgrade`. Otherwise the patch
comes through Microsoft Update - only when the host gets updates for other Microsoft products, or from a WSUS server
that offers them. Which pending update has it is not known yet: [ADR-0219](../docs/adr/0219-windows-update-names-the-cves-of-each-pending-update.md)
(not built yet) maps the finding's CVE ids onto pending updates and names the host's update service. Whether the old
patch folder goes away after a patch depends on the installer; the next inventory says it.

### 5.3 `dotnet-remove`

A runtime nothing uses: no started application would take it, no process has it loaded. It is a candidate, not proof.
Removing it needs the verb `remove` (section 7, not built yet); until then the report names the product that brought
it (often a Hosting Bundle) and leaves the removal to people.

### 5.4 `dotnet-migrate`

A runtime in use whose major version gets no more fixes. Only a build of the applications on a supported version
helps; Vördr does not build applications. The report names the applications, what starts them and what they resolve
to (`support_ended`), or that only applications nothing starts would take it (`only_unhosted`, often old
deployments that can go).

### 5.5 `application-update`

The component lies in the folder of a product, a site, a service, a task or an application, and comes only with its
update (Python and OpenSSL of a command line tool, OpenSSL in the git of a build agent). When the owner is a winget
package with a newer version, it is a `winget-upgrade` of the owner. Otherwise the owner's own updater or its delivery
pipeline; the report names it (`owner_updates`). Whether the owner's newest release still brings the reported
version, the next inventory after its update shows.

### 5.6 `remove-candidate`

A file without owner, outside every starter and application folder, not loaded: typically OpenSSL copies an
installer left in its folder or in `System32`. Identical copies elsewhere are named. Files of Windows itself are no
candidates; only libraries the inventory knows that were copied there. Removing: the verb `remove`, by moving into a
quarantine (section 7, not built yet).

### 5.7 `microsoft-update`

A file of Windows or a product Microsoft delivers through Windows Update. The existing source installs it with scope
`security` or `all`, by button (architecture.md 11.1). Vördr does not register Microsoft Update or change WSUS
settings; it reports the service in use when ADR-0219 is built. A file Windows replaces at the next start stays
`present` until then; the reboot itself stays outside Vördr on Windows.

### 5.8 `vendor-update-missing` and `manual`

`vendor-update-missing`: winget knows the package and has nothing newer (`no_newer_package`). Nothing to install; a
deferral is the organisation's process. `manual` with its reason: the product is installed, but no package source of
Vördr knows it (`no_package_source`, its own updater fixes it); nothing says where the file comes from
(`no_owner_found`); the host cannot tell (`undecided`). Without winget's answer (`winget.state`), a
`winget-upgrade` cannot be named and becomes `manual`.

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
  gone, as on the host.
- **Hub → clients:** the host view gets `security_findings` (the field `security` stays the count of pending security
  updates): when the hub took list and inventory, the counts per status, the findings with status, product and remedy
  (at most 500, without the evidence, which stays at the hub), and the runtimes with their assessment (at most 200,
  without paths and installers, at most 10 users and processes each), all within 32 KiB: every host view goes to
  every client, Home Assistant included, and a snapshot of all hosts must fit one message. A larger view shortens the
  remedy texts, then the runtimes' users, then leaves out the last findings, then the last runtimes, and says so
  (`cut`); the counts stay complete. A remedy's scope `app:<id>` names the app of `agent.yaml`, so a client sends `install_app:<id>` for it.
  Home Assistant does not show it yet (not built yet).

## 7. Removing: the verb `remove`

Not built yet; proposed in [ADR-0218](../docs/adr/0218-a-remove-verb-for-unused-runtimes-and-orphaned-files-allowed-in-agent-yaml.md).

- `remove` with `app:<id>`: uninstalls the winget package of an app entry with `remove: true` (for example
  `Microsoft.DotNet.Runtime.8`), after the agent checked again that no release it brings is in use or loaded.
- `remove` with `file:<id>`: moves a file the inventory reported as a candidate, when a pattern under `remove.files`
  in `agent.yaml` covers it and its hash is unchanged, into `<state_dir>\quarantine\<job_id>\` with a manifest. The
  way back is `vordr-agent quarantine restore <job_id>` on the host.
- By button only, role `admin`, inside the install window or with a reason, minimum interval, one run at a time.

## 8. New fields and messages

| Where | What | Stage |
|---|---|---|
| command on the host | `vordr-agent inventory [--findings <file>] [--root <folder>]...` | 1, built |
| `report` (agent → hub) | per Windows update `cves`; fact `windows_update_service` | 2 |
| new message `system_inventory` (agent → hub) | the inventory of 3.1, behind a hub feature | 3, built |
| `/v1/ha` `findings` / `findings_result` | a client hands the hub a host's list | 3, built |
| `HostView.security_findings` | counts per status, findings with remedy, runtimes | 3, built |
| `agent.yaml` | `security_inventory.roots` (3, built); `remove.files`; `remove: true` on an app | 3, 4 |
| verb `remove`, codes `rejected_in_use`, `rejected_changed` | removing with the checks of section 7 | 4 |
| `HostView.capabilities` | `remove_app:<id>`, `remove_file` | 4 |

## 9. Threat model

Additions to architecture.md 5:

| Attacker has … | can | cannot |
|---|---|---|
| a findings list (stage 1, on the host) | make the inventory read metadata of local files on fixed disks and list their folders | open a share, a device or a pipe; make the agent change, start or connect to anything |
| taken over the hub (stage 3) | read which host has which finding, and mark findings fixed in the views | make an agent read a path, act on a list or install beyond the policies |
| an approved client with role `operate` (stage 3) | hand the hub a list, which only changes the views | more than with role `operate` today |
| taken over the hub (stage 4, `remove`) | remove what `agent.yaml` allows and the agent's own check finds unused - which may break an application nobody knew of | remove anything else, delete a file, empty the quarantine |

## 10. Stages

| Stage | Content | Status |
|---|---|---|
| 1 | inventory and check of a list as a command on the host (ADR-0215, ADR-0216, ADR-0217) | built |
| 2 | Windows Update names the CVEs of pending updates and the update service (ADR-0219) | not built yet |
| 3 | inventory to the hub, list from a client, matching at the hub, host view (ADR-0216) | built; showing it in Home Assistant: not built yet |
| 4 | the verb `remove` with quarantine and the way back (ADR-0218) | not built yet |

Stage 2 comes first: it is small and makes the most common findings (.NET patches) precise. Stage 3 needs the hub
before the agents, as every new message.

## 11. Limits

- "No use found" is a candidate: an application that runs rarely, starts another way or loads a library itself is not
  seen. Two inventories some days apart catch more loaded modules.
- A runtimeconfig does not say 32 or 64 bit; each architecture resolves it among its own releases, and an application
  counts for what it would take in either.
- A machine-wide `DOTNET_ROLL_FORWARD` is a warning; the resolution does not apply it.
- The end dates of .NET support are a table in the code, extended with every major release; a version it does not
  know is `unknown`.
- A product's name is matched by the words of the finding's software and vendor; when no path tells, the match can
  miss a product with another name.
- At the hub, a path the inventory does not cover (a program such as `chrome.exe`) is not read: its finding is
  `present` when the product still has the reported version, and `unknown` once it is newer - `fixed` only on the host.
  Findings on .NET runtimes, OpenSSL libraries, uninstall entries and findings without paths get the host's answer.
