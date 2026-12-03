---
status: proposed
date: 2026-12-01
decision-makers: open for the maintainer; proposed by Claude; not built
---

# A verb `remove` for unused runtimes and orphaned files, allowed entry by entry in `agent.yaml`

Would refine [ADR-0005](0005-closed-verbs-without-shell.md), which leaves removing packages out of the verbs, and
design/architecture.md 6.1 ("Deliberately absent: ... reinstall or remove packages"). Builds on
[ADR-0215](0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md) and
[ADR-0217](0217-remedies-go-through-the-verbs-that-exist.md).

## Context and Problem Statement

Two kinds of findings go away only when something is taken away:

* a shared .NET runtime nothing uses, often left by a Hosting Bundle or an earlier deployment (`dotnet-remove`);
* a file without owner and user, typically OpenSSL libraries an installer left in its folder or copied into
  `System32` (`remove-candidate`).

No package manager updates them, and an update elsewhere does not touch them. Should Vördr remove them, and how,
without a verb that deletes what the hub names?

## Decision Drivers

* No names from outside: the hub names only what the agent reported, and only what `agent.yaml` allows.
* "No use found" is a candidate, not proof: a person decides, and the agent checks again right before.
* A way back: a runtime can be installed again; a file is moved, not deleted.
* No shell; removal through the means the agent uses anyway (winget's module) or a plain move of a file.
* Never automatic.

## Considered Options

1. No removal in Vördr: the operator removes by hand or with scripts.
2. A verb `remove` with two scopes: `app:<id>` uninstalls the winget package of an app entry that `agent.yaml` marks
   removable; `file:<id>` moves a file the agent itself reported as a candidate into quarantine, when it matches a
   pattern `agent.yaml` allows.
3. Removal as an install scope (`install` with `remove:...`), or a verb that deletes a path.

## Decision Outcome

Proposed: **option 2**, by button only, with role `admin` (as reboot), inside `install.window` or with a reason the
person gives ([ADR-0109](0109-the-install-button-installs-at-once.md); the reason the hub adds by itself there is for
installs only), within `install.min_interval_h`, one run at a time.

* **`remove` with `app:<id>`:** `agent.yaml` names the package, as for installs, and allows its removal:

  ```yaml
  apps:
    - id: dotnet8
      name: .NET Runtime 8
      source: winget-package
      package: Microsoft.DotNet.Runtime.8
      remove: true
  ```

  Before: the agent reads its inventory again; if a release of a framework that package brings is in use or loaded,
  it refuses with `rejected_in_use` and names the users. Then `Uninstall-WinGetPackage -Id <package> -Mode Silent`,
  through the module of the winget source; afterwards a new inventory: the release gone is `ok`, still there is
  `failed_verification`. The way back is installing the package again.
* **`remove` with `file:<id>`:** `<id>` is an id the inventory gives each removal candidate (a prefix of the SHA-256
  of its path; the inventory does not report it yet). `agent.yaml` names where candidates may be taken from:

  ```yaml
  remove:
    files:
      - 'C:\Program Files\OpenSSL\bin\lib*.dll'
      - 'C:\Windows\System32\libcrypto-*.dll'
  ```

  `check-config` takes only patterns whose last part is a file name pattern and whose folders are fixed, at least two
  below the drive, and none that would cover every file of a Windows folder (`*.dll` directly in `System32`). Before:
  the file is still a candidate (no owner, no starter or application folder, not loaded), its SHA-256 is the one
  reported, and a pattern covers it; otherwise `rejected_changed` or `rejected_scope_not_allowed`. Then it moves into
  `<state_dir>\quarantine\<job_id>\` with a `manifest.json` (original path, SHA-256, size, the file's ACL as SDDL),
  is checked there and only then removed from its place. The way back is a command on the host,
  `vordr-agent quarantine restore <job_id>`, as administrator; it is no verb. Vördr never deletes the quarantine.
* **Protocol:** the agent names `remove` among its verbs in the hello and the removable apps and file patterns in its
  policy summary; the hub sends the verb only to such agents and checks it against the policy before it signs; the
  host view's capabilities name `remove_app:<id>` and `remove_file`; the inventory lists the candidates with their
  ids. New codes: `rejected_in_use`, `rejected_changed`. Home Assistant gets the texts.

Rejected:

* **Option 1** leaves the leftovers to people with an administrator session on every host, without a record in
  Vördr and without the check right before.
* **Option 3:** an install that removes would confuse the run journal and the policy, and a verb that deletes a named
  path is file management, which Vördr does not do ([ADR-0013](0013-scope-limits.md)).

### Consequences

* Good, because leftovers go by a button, checked right before, with a way back.
* Good, because the hub can name only what the host reported and allowed.
* Bad, because a rarely used application can lose its runtime when nobody knew of it; the admin role, the check right
  before, the reason outside the window and the way back limit that, but do not rule it out.
* Bad, because a removal can change the IIS module of a Hosting Bundle; the check right before has to treat the
  bundle's module as a user while a site needs it.
* Bad, because one more verb in protocol, agent, hub and integration, and one more threat: a compromised hub can
  remove what the hosts allow, when they allow it.
* Bad, because the quarantine stays on disk until someone deletes it.

### Confirmation

When built: tests for every refusal (not in `agent.yaml`, in use, loaded, a changed hash, outside every pattern,
outside the window without a reason, role below `admin`, an agent that does not name the verb) and for the accepted
cases; a restore test; `check-config` tests for the patterns; the hub's check before signing.
