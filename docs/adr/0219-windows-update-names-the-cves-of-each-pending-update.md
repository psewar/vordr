---
status: proposed
date: 2026-12-01
decision-makers: open for the maintainer; proposed by Claude; not built
---

# Windows Update names the CVEs of each pending update, and the agent says which update service the host uses

Builds on [ADR-0086](0086-windows-update-source.md) (Windows Update as a source) and
[ADR-0217](0217-remedies-go-through-the-verbs-that-exist.md). It is the Windows part of the system updates' CVEs that
[ADR-0178](0178-updates-carry-a-fixed-urgency-code-from-deterministic-signals.md) leaves for later.

## Context and Problem Statement

For a finding of kind `microsoft-update` or `dotnet-update`, the inventory can only say "Windows Update, if it offers
the fix". The Windows Update Agent knows more:

* every update carries the CVE ids it fixes (`IUpdate.CveIDs`);
* the update services the host is registered with, and which is the default (`IUpdateServiceManager.Services`): the
  Microsoft Update service, which also brings updates for other Microsoft products such as .NET, plain Windows Update,
  or a WSUS server.

.NET runtime patches reach a server only through Microsoft Update or a WSUS server that offers them. A host that asks
plain Windows Update never gets them, and nothing in Vördr shows that.

## Decision Drivers

* A finding names the update that fixes it, so that the button pressed is the right one.
* State as facts and codes; the CVE ids are compared, never parsed from titles.
* Vördr does not change how a host gets its updates: group policy or whoever manages the host decides that.
* A new field reaches only a hub that announced it (design/architecture.md 6.2).

## Considered Options

1. Leave it at "if Windows Update offers it".
2. The search reports each update's CVE ids, and a fact names the default update service; the inventory maps a
   finding's CVEs onto pending updates.
3. Option 2, and the agent registers the Microsoft Update service where it is missing.

## Decision Outcome

Proposed: **option 2**.

* The search script returns, per counted update, its CVE ids (at most 64, each `CVE-<year>-<number>`). The package
  in the report carries them as `cves`, sent only to a hub that names the feature; the hub bounds the field as every
  other (ADR-0195).
* New fact `windows_update_service`: `microsoft_update`, `windows_update`, `wsus` or `other`, from the default service
  of the Windows Update Agent.
* The inventory maps: a finding whose CVE ids appear on a pending update becomes `microsoft-update` or `dotnet-update`
  with that update's KB number and the scope that installs it (`security` for a security update, otherwise `all`),
  `automatable` by the host's policy. A .NET finding on a host whose service is `windows_update` gets the reason
  `needs_microsoft_update`.
* The agent does not register Microsoft Update (option 3): that changes the host's update configuration, which is not
  Vördr's (design/architecture.md 6.1, "change configuration").

### Consequences

* Good, because the report names the KB that fixes a finding, and a host that cannot get .NET patches is visible.
* Good, because ADR-0178 gets CVE ids for Windows updates.
* Bad, because a report grows by the CVE lists of pending updates; cumulative updates name many.
* Bad, because a finding can map onto a cumulative update that brings much more than its fix; the button installs all
  of it.
* Bad, because a protocol change: hub before agent.

### Confirmation

When built: tests with a fake PowerShell for parsing, the bound of the list and the service fact; mapping tests in
`internal/secinv`; the hub's bounds test finds the new field by itself.
