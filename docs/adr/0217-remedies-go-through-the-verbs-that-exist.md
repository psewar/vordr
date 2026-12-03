---
status: proposed
date: 2026-12-01
decision-makers: open for the maintainer; proposed by Claude, with the naming of remedies built; status becomes accepted with the merge that builds it
---

# Remedies go through the verbs that exist; the report names the install scope, and some kinds stay with people

Builds on [ADR-0005](0005-closed-verbs-without-shell.md) (closed verbs),
[ADR-0109](0109-the-install-button-installs-at-once.md) (the local policy decides, a reason opens the window),
[ADR-0086](0086-windows-update-source.md) (on Windows no `install.auto`) and
[ADR-0215](0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md).

## Context and Problem Statement

A finding that is still on a host needs a way to be fixed. The shared format sorts the ways into kinds, tried in this
order: `winget-upgrade`, `dotnet-remove`, `dotnet-migrate`, `dotnet-update`, `application-update`, `remove-candidate`,
`microsoft-update`, `vendor-update-missing`, `manual`. Which of them can Vördr carry out, and how, without a verb that
lets a finding choose what happens on a host?

## Decision Drivers

* Closed verbs; the agent acts only on what it reported itself and its `agent.yaml` allows.
* The local policy has the last word; a remedy never widens it.
* On Windows no automatic installs and no reboot verb: a run starts from a command through the hub.
* What Vördr cannot do is said as a fixed code, not left out.

## Considered Options

1. Map every kind onto the verbs and scopes that exist; name the scope in the report; leave the rest to people, with a
   reason code.
2. A new verb `remediate` with a finding as parameter, which does whatever fixes it.
3. Option 1, and allow `install.auto` on Windows for findings.

## Decision Outcome

Chosen option: **1**. The report's `remedy` carries the kind, the install scope that fixes it (`scope`), whether this
host's policy lets an install job do it (`automatable`) and otherwise a `reason` code.

| Kind | What Vördr does |
|---|---|
| `winget-upgrade` | built: `install` with `app:<id>` when `agent.yaml` lists the winget package as an app and allows it, else `all`; `automatable` false with `scope_not_allowed` when neither is allowed |
| `dotnet-update` | built where a source offers the patch: winget's `Microsoft.DotNet.*` package of that major version (by its installed version) is a `winget-upgrade`; through Windows Update `security` or `all`, by button. Which pending update carries the patch: [ADR-0219](0219-windows-update-names-the-cves-of-each-pending-update.md) |
| `microsoft-update` | built: `security` or `all` of Windows Update, by button; the mapping onto an update: ADR-0219. Vördr does not turn on updates for other Microsoft products: that is the host's update configuration |
| `application-update` | the product that brings the component: a `winget-upgrade` of that product when winget offers one, otherwise its own updater or its delivery; the report names it (`owner_updates`) |
| `dotnet-remove`, `remove-candidate` | not built: removing needs a verb of its own, [ADR-0218](0218-a-remove-verb-for-unused-runtimes-and-orphaned-files-allowed-in-agent-yaml.md) (`no_remove_verb`) |
| `dotnet-migrate` | deliberately not: the applications need a build on a supported version; the report names them and what they resolve to (`support_ended`, `only_unhosted`) |
| `vendor-update-missing` | deliberately not: nothing newer exists; the report says so (`no_newer_package`), a deferral is the organisation's process |
| `manual` | the reason as a code: `no_package_source`, `no_owner_found`, `undecided` |

"Automatic" on Windows means a command through the hub: a button in Home Assistant, or an approved client with role
`operate` sending the same command. The agent never starts such a run on its own, and the hub signs only what the
host's announced policy allows. A remedy is a statement: nothing installs because of it.

Rejected:

* **Option 2,** because the finding - text from outside - would choose the action, and the hub would in effect name
  packages and paths.
* **Option 3,** because ADR-0086 keeps Windows to buttons; a finding is no reason to change that silently. If wanted,
  it is a decision of its own.

### Consequences

* Good, because half of the kinds need no new path: the buttons exist, and the report says which.
* Good, because a missing permission is visible (`scope_not_allowed`) instead of a button that is refused later.
* Bad, because `all` installs everything pending, not only the fix; a narrow fix needs the package as an app in
  `agent.yaml`.
* Bad, because a fix of `microsoft-update` or `dotnet-update` through Windows Update cannot be named exactly until
  ADR-0219 is built.
* Neutral: a client that shows findings has to offer the button the report names.

### Confirmation

`internal/secinv`: `TestWingetUpgradeFollowsThePolicy` (app scope, `all`, listed but not allowed, nothing allowed),
`TestRemedyKinds` (every kind and reason), `TestVendorUpdateMissingAndOwnerUpgrade`, `TestWingetThatDoesNotAnswer`.
