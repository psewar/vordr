# Vördr – live detection and investigations

English · [Deutsch](security-monitoring.de.md)

> **Status:** Built. Decisions:
> [ADR-0251](../docs/adr/0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md) (live detection)
> and [ADR-0252](../docs/adr/0252-the-investigate-verb-runs-pinned-tools-on-request.md) (investigations). The rest of
> the design: [architecture.md](architecture.md).

## 1. Overview

Two additions tell an operator whether a host is under attack and what happened on it:

- **Live detection** (Windows): the agent forwards a fixed catalog of Windows events, the hub evaluates Sigma rules on
  them and keeps only the matches.
- **Investigations** on request: a button at the hub runs a tool `agent.yaml` pins - a webshell scan, a review of the
  saved event logs, a collection of traces - at low priority, and the hub shows the result.

Both are off until `agent.yaml` and `hub.yaml` turn them on. Neither embeds the tools or rule sets in Vördr: the
operator installs them and updates them.

## 2. Live detection

### 2.1 On the host

`agent.yaml`:

```yaml
detection:
  enabled: true                       # Windows only; check-config refuses it elsewhere
  max_events_per_minute: 600          # 1..10000, all channels together
```

The agent subscribes to each channel of `internal/detection.Catalog` with an XPath filter on the catalog's event ids,
so that Windows drops every other event. It reads only events that arrive after its start. Over the budget in a
minute, events are not rendered but counted as dropped; at most 1000 wait for the next batch. Every 30 seconds, while
connected to a hub that announced `detection`, it sends an `events` message: the events (at most 500, each with at
most 64 fields), the number dropped, and the state of each channel (`ok`, `missing`, `denied`, `failed`). A message is at
most 2 MiB; what does not fit waits for the next one.

PowerShell splits a long script into several events (4104), at another place each time. The agent puts them together
and sends one event with the whole text, so that the rules see all of it
([ADR-0261](../docs/adr/0261-the-rules-see-the-whole-text-of-a-powershell-script.md)):

- The text (`ScriptBlockText`) may be up to 256 KiB long. A longer one comes in pieces of that size, each repeating the
  last quarter of the one before.
- With it come the SHA-256 of the whole script and the SID it ran as
  ([ADR-0260](../docs/adr/0260-a-powershell-script-is-known-by-its-whole-text.md)). A script the agent did not read
  completely goes without; the parts it read one after the other stay together.
- When Microsoft signed the script in its own text, `signer` says so
  ([ADR-0268](../docs/adr/0268-a-powershell-script-microsoft-signed-is-known-by-its-signature.md)). Windows checks the text as
  logged; the agent opens no connection for it. A module signed by a catalog, as most that come with Windows, has no signer.
- With 8 MiB of script text waiting, further scripts count as dropped. Other events still come.
- To a hub that did not announce `script_text`, the text goes in overlapping pieces of at most 4096 bytes.

Any other value may be up to 96 KiB long, which holds the longest command line of Windows
([ADR-0262](../docs/adr/0262-the-rules-see-a-command-line-of-any-length.md)):

- With 4 MiB waiting in values longer than 4096 bytes, further events come with their values cut to 4096 bytes and count
  as dropped, because the rules do not see all of them.
- For a hub that did not announce `long_fields`, every value is cut to 4096 bytes.

The agent service reads Security only with the rights it has as a service; Sysmon is read where it is installed.

A channel can appear or vanish while the agent runs, because a program is installed, updated or removed. The agent
subscribes again every minute to a channel that is `missing` or `failed` and reads what is logged from then on; it needs no
restart ([ADR-0266](../docs/adr/0266-the-agent-subscribes-again-to-a-channel-it-cannot-read.md)). Events between the loss
of a channel and the next attempt are not read. A channel that is `denied` is tried again only at the agent's next start,
which is also when its service gets new rights.

Rules of the category `ps_module` look at the calls of cmdlets (4103). Windows logs them where the policy *Turn on Module
Logging* is on, otherwise only a few, such as `Add-Type`. It writes each call to the classic log as well (800), so a call
takes two events of the budget
([ADR-0264](../docs/adr/0264-rules-for-module-logging-read-the-event-that-has-their-fields.md)).

PowerShell 7 (`pwsh.exe`) writes its scripts and calls to a log of its own, `PowerShellCore/Operational`. The agent reads it
like that of Windows PowerShell, and the rules of the categories `ps_script` and `ps_module` look at both
([ADR-0265](../docs/adr/0265-the-rules-for-powershell-see-powershell-7.md)). For the rules to see something there:

- **Register the log.** The MSI package of PowerShell 7 does that unless told otherwise. With a ZIP or MSIX package, run
  `$PSHOME\RegisterManifest.ps1` as administrator. Without it the log is `missing` although PowerShell 7 runs. The agent
  reads the log within a minute after it is registered.
- **Turn the policies on.** PowerShell 7 has its own, *Turn on PowerShell Script Block Logging* and *Turn on Module Logging*
  under *PowerShell Core*. Those of Windows PowerShell count for it only where its own say so (*Use Windows PowerShell
  Policy setting*). `$PSHOME\InstallPSCorePolicyDefinitions.ps1` installs the templates. Without the policies PowerShell 7
  logs only scripts it finds suspicious and few calls.

PowerShell 7 writes nothing to the classic log. To a hub that did not announce `powershell_7` the agent sends nothing of its
log.

### 2.2 At the hub

`hub.yaml`:

```yaml
detection:
  rules: /etc/vordr-hub/sigma         # a folder of Sigma rules, read with its subfolders
  min_level: medium
  keep_days: 30
  reload_hours: 24
```

The hub loads the rules at start and every `reload_hours`. Rules it cannot evaluate exactly - aggregations,
correlations, unknown modifiers, a regular expression Go does not take, a log source outside the catalog - are left out
and counted by reason in the hub view (`detection.skipped`). An `events` message out of its bounds is refused whole
and logged as `events_refused`.

Classic event providers log values without names; in the catalog that is the log `Windows PowerShell`. The agent forwards
them as `Data1`, `Data2`, ... in their order, and a rule means any of them with `Data`: a condition holds when one of the
values matches, `not` when none does
([ADR-0263](../docs/adr/0263-data-in-a-rule-means-every-value-without-a-name.md)). A match shows all of them.

For every match the hub keeps, per host and rule: title, level, the `attack.*` tags, author and path of the rule, the
count, the first and last time, and of the last matching event only the fields the rule looks at, cut to 512 bytes. Of a
script that is its start, not the place that matched. The pieces of a long script in one message count once.
At most 100 rules per host, newest first; a rule whose last match is older than `keep_days` is gone. The event log gets
one `detection` line per batch with rule ids, levels and counts.

Of a process start (Security 4688, Sysmon 1) the hub also keeps the program, command line, parent process and user, of a
PowerShell script the file (`Path`) and the SID (`UserID`). It splits a rule's matches into `calls`
([ADR-0259](../docs/adr/0259-a-match-says-what-ran-and-one-exact-call-can-be-known.md)):

- with an `id`: one exact process start or one exact script. A client may mark it as known with a reason (`known_call`,
  roles operate and admin). Of a start the mark covers the program, command line, parent process and user, of a script the
  whole text, file and user; nothing else.
- without: the rest, such as other events, starts with a value beyond 4092 bytes, which may be cut (ADR-0262), or scripts
  from an agent before ADR-0260. A client may mark it too, for as many matches as the person saw: the next one opens it again
  ([ADR-0270](../docs/adr/0270-matches-nobody-can-tell-apart-are-known-until-another-one-comes.md)).

A mark on a call with an `id` holds on every host, for the rules the call had matched when it was set
([ADR-0267](../docs/adr/0267-a-known-call-is-known-on-every-host-and-for-every-rule-it-had-matched.md)):

- A rule that matches the call only later shows it as open again.
- Taking the mark back ends it on every host. It also ends when no host ran the call for `keep_days`.
- Random file names in `Temp` folders, GUIDs in the path of a script and the name of the computer account are left out of the
  `id`, so that the same thing is one call. The views show them as logged.
- The marks are in `<state_dir>/detection-known.json`, at most 500.

A script with `signer` is known without a mark, under every rule: `known` then has `by` `hub`.

At most 100 calls with an `id` per host, 50 of them known. Beyond that the oldest known ones are only counted, and the oldest
open ones count with the rest.

### 2.3 Views

The host view carries `detection`: `last_events`, `channels`, `dropped_at` and `dropped` (last 24 hours), and
`matches`, each with its `calls`. The hub view carries `detection` with the number of rules, when they were loaded, and
`skipped`. A channel that is `missing` is no fault where its program is not installed, such as Sysmon or PowerShell 7;
`denied` and `failed` always are. Detection is shown, not a problem of the host's updates: the hub cannot tell an attack from an administrator
at work. A client decides which levels it raises; a call that is not known asks for a person.

## 3. Investigations

### 3.1 On the host

`agent.yaml` names one section per kind and a tool with its SHA-256; see `agent.example.yaml`:

| Kind | Scope | Tool | What it does |
|---|---|---|---|
| `webshells` | `webshells` | YARA-X (`yr`) with webshell rules | scans the new and changed files of the folders, and those that matched before; after a change of the rules or of `yr` all of them |
| `eventlogs` | `eventlogs:<1..720>` | Chainsaw with Sigma rules (Windows) | hunts the saved event logs of the last hours |
| `traces` | `traces` | the Velociraptor offline collector, or UAC on Linux | packs the host's traces into one archive |

Before a run the agent checks, in this order: the kind is named, possible on this system, the job id is usable, the
free space on `output` is at least `min_free_mb`, and the tool's file has its pinned SHA-256. Each job gets
`<output>/investigate-<job id>` with the tool's output and `tool.log`; folders older than `keep_days` go. One
investigation runs at a time; a second gets `rejected_busy`.

Who can read and change what:

- **The job's folder** is open only to SYSTEM, the administrators and the agent's account (Linux: mode 0700), whatever
  the folder above allows. The agent creates `output` in the same way where it is missing and leaves an existing one as
  it is.
- **The tool** runs as a copy in the job's folder, checked there against its SHA-256. The copy goes after the run. A
  virus scanner may hold it back for some seconds, and `output` must not be on a volume mounted `noexec`.
- **UAC** runs from its own folder, which holds more than the pinned script. If anyone but root and the agent's account
  can change something in it, the job ends with `precheck_hash_mismatch`, and the agent's log names the file. After
  unpacking: `chown -R root:root` and `chmod -R go-w`.
- **Rules and the mapping** are not pinned: keep them in a folder only administrators can change. Below `C:\` every user
  may add files to a new folder unless its rights are set.
- **What a webshell scan has seen** is in `webshells-state.json` in the agent's `state_dir`. Delete it to have every file
  scanned again.

### 3.2 Low priority

- Windows: the tool starts suspended at below-normal priority, inside a job object with a hard CPU cap of
  `cpu_percent` that ends the whole tree when it closes; only then does it run.
- Linux: `nice -n 19 ionice -c 3`, in its own process group.
- After `max_minutes` the tool and its children are stopped: `timeout`. A tool that fails or writes nothing readable:
  `failed_tool`.

### 3.3 Result and view

The job's status carries `investigation`: kind, start and end, output folder, the tool's SHA-256, and per kind the
files with their rules (at most 100, up to 10 rules each), the detections (at most 200, with rule, level, authors,
count, first and last), or the archive's path, size and SHA-256. More is cut and marked `truncated`.

The hub keeps the last result of each kind per host in `<state_dir>/investigations`. The host view carries
`investigations` (with `running` while one runs) and `capabilities.investigate`, the kinds `agent.yaml` allows. A
client starts one with the command `investigate:<scope>` (role `operate` or `admin`); the hub refuses a kind the host
did not name.

## 4. Load on the hosts

| Feature | When | Ceiling |
|---|---|---|
| live detection | always, while enabled | the budget per minute, 1000 buffered events with 8 MiB of script text, signed scripts twice until they are checked, and 4 MiB of other long values, one message of 2 MiB and 50 signatures every 30 s |
| webshell scan | by button | CPU cap, `max_minutes`, only new and changed files after the first run |
| event log review | by button | CPU cap, `max_minutes`, only the hours asked for |
| traces | by button | CPU cap, `max_minutes`, `min_free_mb` before it starts |

Roll live detection out like an agent release: a canary host first, then the rest.

## 5. Tools and licences

Vördr runs the tools as separate programs and links none of them.

| Tool | Licence |
|---|---|
| YARA-X | BSD-3-Clause |
| Chainsaw | GPL-3.0 |
| Velociraptor | AGPL-3.0 |
| UAC | Apache-2.0 |
| Sigma rules (SigmaHQ) | Detection Rule License 1.1: the authors stay named, as the hub's views do |
