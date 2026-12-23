---
status: accepted
date: 2026-12-23
decision-makers: maintainer (2026-12-23, accepted with the merge); proposed by Claude
---

# Rules for module logging read the event that has their fields

Extends the catalog and the rule engine of
[ADR-0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md).

## Context and Problem Statement

PowerShell's module logging writes every call of a cmdlet twice, with its parameters:

| | 4103 | 800 |
|---|---|---|
| Log | `Microsoft-Windows-PowerShell/Operational` | `Windows PowerShell` |
| Values | `ContextInfo`, `UserData`, `Payload` | three without a name: command line, context, details |
| Context | `Host Application = powershell.exe` | `HostApplication=powershell.exe` |

The Sigma category `ps_module` means 4103, and its rules look for their texts in `Payload` and `ContextInfo`. The hub mapped
the category to 800, and 4103 was not in the catalog. So these rules were loaded but never matched, and the hub did not
count them as not covered.

On which event does the hub evaluate them?

## Decision Drivers

* A rule matches by the meaning its author wrote, or the hub counts it as not covered.
* An event costs the host a part of its budget.

## Considered Options

1. The agent also reads 4103, and `ps_module` means 4103.
2. `ps_module` stays on 800, where `Payload` stands for the details and `ContextInfo` for the context.
3. The agent reads 4103 instead of 800.
4. `ps_module` means 4103, which stays out of the catalog: the hub counts the rules as not covered.

## Decision Outcome

Chosen: **option 1**. The rules get the event they were written for. A rule of this category that asks for `EventID: 800` is
counted as not covered. Rules for the classic log (`service: powershell-classic`) still read 800.

Not chosen:

* **Option 2,** because the texts of the two contexts differ. A public rule finds programs that run PowerShell without
  `powershell.exe`: it takes every event and excludes those with `= powershell` or `= C:\Windows\System32\...`. In 800 no
  blank follows the equals sign, so the rule would match every ordinary call. Rewriting the text would not help: 800 has
  the command line in its context, which 4103 has not.
* **Option 3,** because public rules for the classic log look for the command line that only 800 has.
* **Option 4,** because the events are there, and reading them costs little where module logging is off.

### Consequences

* Good, because the rules for module logging work.
* Bad, because where module logging is on, each call takes two events of the budget instead of one. A busy host reaches
  `max_events_per_minute` sooner and then drops events of every channel. The view shows how many; the budget can be raised.
* Bad, because Windows limits such an event to 64 KiB: a call with longer values leaves no 4103.
* Neutral: without module logging Windows writes these events only for a few calls, such as `Add-Type`.
* Neutral: a rule still finds only what the event says. A text with a blank where the event has a line break does not match.
* Neutral: a match on 4103 has no `id` and cannot be marked as known
  ([ADR-0259](0259-a-match-says-what-ran-and-one-exact-call-can-be-known.md)).
* Neutral: hub and agent are independent. An older agent does not send 4103; the hub still counts the rules as loaded. An
  older hub ignores the event.

### Confirmation

* `internal/sigma`: `TestModuleRulesDecideOnTheCallsOfModuleLogging`, `TestTargets`, and in `TestSkipped` the category with
  the id 800.
* `internal/hub`: `TestAMatchShowsACallOfModuleLogging`.
* `internal/winevents`: `TestAModuleRuleSeesACallOfModuleLogging`, from the XML of an event to the rule, and that the
  catalog has the event.
