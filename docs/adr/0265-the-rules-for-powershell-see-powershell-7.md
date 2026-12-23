---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked that the rules see PowerShell 7; accepted with the merge); proposed by Claude
---

# The rules for PowerShell see PowerShell 7

Extends the catalog and the rule engine of
[ADR-0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md). What
[ADR-0260](0260-a-powershell-script-is-known-by-its-whole-text.md),
[ADR-0261](0261-the-rules-see-the-whole-text-of-a-powershell-script.md) and
[ADR-0264](0264-rules-for-module-logging-read-the-event-that-has-their-fields.md) decided about scripts and calls stays and
now holds for both PowerShells.

## Context and Problem Statement

PowerShell 7 (`pwsh.exe`) is installed beside Windows PowerShell and writes nothing to its logs. It has a log of its own:

| | Windows PowerShell | PowerShell 7 |
|---|---|---|
| Log | `Microsoft-Windows-PowerShell/Operational` | `PowerShellCore/Operational` |
| Provider | `Microsoft-Windows-PowerShell` | `PowerShellCore` |
| Script (4104), call (4103) | the same ids, fields and split of long scripts | |
| Classic log (400, 600, 800) | `Windows PowerShell` | none |

The Sigma categories `ps_script` and `ps_module` and the service `powershell` mean both logs. The catalog had only the first,
so whoever started `pwsh` instead of `powershell` was seen by none of these rules, and the hub counted them as covered.

How do the rules see PowerShell 7, and what do agents and hubs of different versions do?

## Decision Drivers

* A script is judged by what it does, not by which PowerShell ran it.
* A host without PowerShell 7 pays nothing and shows no fault.
* An older hub keeps getting everything it got before.

## Considered Options

1. The catalog gets the second log. Its scripts are treated like those of Windows PowerShell, and the agent sends its events
   only to a hub that announced the feature `powershell_7`.
2. As option 1, without a feature: the agent sends the events to every hub.
3. The agent reads the second log and names the first one as the channel.
4. The log stays out of the catalog, and the documents say so.

## Decision Outcome

Chosen: **option 1**.

* **Catalog and rules.** The agent reads 4103 and 4104 from both logs. `ps_script`, `ps_module` and `powershell` stand for
  both. Rules for the classic log (`powershell-classic`, `ps_classic_start`, `ps_classic_provider_start`) see Windows
  PowerShell alone, because PowerShell 7 writes no such events.
* **Scripts.** The agent joins the events of a long script, sends up to 256 KiB of it in one piece, and names it by its
  SHA-256 and user, from either log.
* **Known scripts.** The `id` of a script does not contain the log. The same text, file and user is one call in both
  PowerShells, and a mark covers it in both: the person judged the text, and it is the same.
* **Counting.** Windows numbers the events of each log apart. The hub takes two events for pieces of one script only if log
  and number are equal.
* **Older hubs.** To a hub without `powershell_7` the agent sends neither the events nor the state of the log. Such a hub has
  no rule for them, and it refuses a whole message for a script beyond 96 KiB from a log it does not know as one with scripts.
* **Hosts without PowerShell 7** report the log as `missing`, as they do for Sysmon.

Not chosen:

* **Option 2,** because one long script in PowerShell 7 would cost an older hub the events of every other log in the message.
* **Option 3,** because the match would name a log in which nobody finds the event.
* **Option 4,** because `pwsh` instead of `powershell` would stay a way around some two hundred public rules.

### Consequences

* Good, because the rules for scripts and calls work for both PowerShells.
* Bad, because PowerShell 7 does not follow the policies of Windows PowerShell unless a policy of its own says so. Without
  any it logs only scripts it finds suspicious and few calls, such as `Add-Type`; the rules see no more than that.
* Bad, because the log exists only where the event manifest of PowerShell 7 is registered. The MSI package does that unless
  told otherwise, a ZIP or MSIX package does not. There PowerShell 7 runs unseen, and `missing` looks the same as on a host
  without it.
* Bad, because the agent subscribes to a log at its start. Where PowerShell 7 is installed or its manifest registered anew
  while the agent runs, the log may stay unread until the agent's next start.
* Bad, because a public rule of level medium takes every PowerShell for foreign whose path is not that of Windows PowerShell:
  it matches the calls (4103) in PowerShell 7. Whoever logs them leaves that rule out of the rules folder.
* Neutral: both logs share the budget. PowerShell 7 with its policies on costs as much of it as Windows PowerShell.
* Neutral: hub and agent can be updated in any order. An older agent does not read the log; its host then has no state for
  it, and the hub still counts the rules as loaded.

### Confirmation

* `internal/winevents`: `TestAScriptRuleSeesALongScriptOfPowerShell7` and `TestAModuleRuleSeesACallInPowerShell7`, from the
  XML of the events to the rule, `TestTheCatalogHasTheEventsOfBothPowerShells`, and on Windows `TestARealScriptHasOneName`
  with both PowerShells.
* `internal/sigma`: `TestTargets`.
* `internal/hub`: `TestAScriptInBothPowerShellsIsOneCall`, `TestEventsAreRefusedWhole`, `TestDetectionThroughTheHub`.
* `internal/agent`: `TestAnOlderHubGetsNothingOfPowerShell7`.
