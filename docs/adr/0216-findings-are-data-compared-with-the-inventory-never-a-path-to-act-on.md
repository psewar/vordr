---
status: proposed
date: 2026-12-01
decision-makers: open for the maintainer; proposed by Claude, with the local part built; status becomes accepted with the merge that builds it
---

# Findings are data compared with the inventory, never a path to act on; through the hub they are matched there

Refines [ADR-0005](0005-closed-verbs-without-shell.md) (closed verbs, no package names from outside) for a new kind of
input: a list of findings from a vulnerability scanner. Builds on
[ADR-0215](0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md) and follows the pattern of
[ADR-0064](0064-osv-data-local-at-the-hub.md) (the hub matches an inventory with outside data) and
[ADR-0196](0196-the-hub-refuses-a-vet-request-out-of-bounds-whole.md) (bounded input is taken whole or refused whole).

## Context and Problem Statement

To check a finding, the scanner's list has to meet the inventory. The list carries software names, vendors, versions,
CVE ids and paths, written by a tool outside Vördr. ADR-0005 keeps names from outside away from anything that acts: the
hub names only what the agent reported itself, and a job is a fixed verb with checked parameters.

Is a list that only makes the agent read compatible with that? Where does the list go, and what may its values make a
process running as LocalSystem do?

## Decision Drivers

* Nothing from the list becomes an argument, a command, or a path that is written, removed or started.
* A root process opens as little as possible on someone else's word: no network share (an SMB connection as the
  machine account hands its credentials to whoever answers), no device or pipe name, no alternate data stream, no `..`.
* Bounded input, taken whole or refused whole: a trimmed list would report findings as gone that were only cut off.
* Tools that manage findings talk to the hub only, as an approved client of `/v1/ha`
  ([ADR-0023](0023-own-ha-integration.md)); they never sign.
* One function decides the status of a finding, wherever it runs.

## Considered Options

1. The hub hands the agent the list (a new message or a job parameter), and the agent reads the metadata of every
   path in it.
2. The agent sends its inventory to the hub; the hub matches the list it received from a client against it. Nothing
   of the list reaches the agent.
3. Option 2, plus a bounded list of evidence paths in a signed `check` job, which the agent reads for metadata only.

## Decision Outcome

**Locally** (built): `vordr-agent inventory --findings <file>` takes the list from a file the administrator names; the
administrator already holds the host. **Through the hub** (built): option 2. Option 3 stays open as a decision of
its own, if matching at the hub leaves too many findings `unknown`.

**Rules for a finding's paths,** in both places (`internal/secinv`):

* A path is compared, as Windows compares paths, with what the inventory found: a shared runtime folder, an OpenSSL
  file, an uninstall entry.
* A path the inventory does not cover is read only when it is absolute on a drive letter of a local fixed disk,
  without `..` or `.`, a stream (`:` after the drive), a wildcard, a control character, a device name in any folder
  (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9`, `CONIN$`, `CONOUT$`, also with an extension: Windows
  opens the device) or a name ending in a dot or a space (Windows drops them, and the path names another one). Then
  only its existence,
  its version resource (programs and libraries), the installed product whose folder holds it, the starters and
  applications whose folder holds it, and the processes that loaded it. Its folder is searched without subfolders for
  the inventory's own name patterns. Nothing else is opened; `\\server\share`, `\\?\`, `\\.\` and removable or network
  drives are `not_checked` or `not_local`, and the finding becomes `unknown` rather than guessed.
* A registry path is only compared with the uninstall entries the inventory read; no other key is opened.
* At the hub nothing is read: a path the inventory does not cover is `unknown`.

**The list** (shared format 1, kind `security-findings`): `servers[]` with `server` and `findings[]`; a finding has
`software`, `vendor`, `version`, `cveCount`, `cves[]` (`id`, `riskScore`), `paths[]` and `taskIds[]`, ids of the list
passed through unchanged. Unknown fields are ignored: the format only grows. The entries for a host are those whose
`server`, without domain and case, is its node or its host name; a finding two entries report counts once. Bounds,
each refusing the whole list with the field and a code (`too_large`, `not_json`, `format`, `kind`, `too_many`,
`too_long`, `characters`, `value`):

| Field | Bound |
|---|---|
| the list | 16 MiB, format 1, kind `security-findings` |
| servers | 10,000 |
| findings per server | 2,000 |
| paths per finding | 64, each at most 1,024 bytes, valid UTF-8, no control character |
| CVEs per finding | 2,000, each `CVE-<year>-<number>`; `cveCount` 0 to 2,000 |
| task ids per finding | 64 |
| server, software, vendor, version, task id | 256 bytes, no control character; software, version and server not empty |

A scanner's raw text is not taken: it is the scanner's format, and it may name people.

**Through the hub** (stage 3 of design/security-findings.md): the agent sends its inventory (`system_inventory`, with
the uninstall list, winget's packages, the folders of Windows and .NET and the scopes its policy allows) after each
check, only to a hub whose `status` names the feature (design/architecture.md 6.2). The hub takes it whole or refuses
it whole, as a list: at most 1 MiB, format 1, every text at most 4,096 bytes without control characters, every list
at most 10,000 entries, every map 1,024, every number from 0 - each field bounded by its kind, so that a field a newer
agent adds is bounded too; refused, the host keeps its last one (ADR-0195's event `system_inventory_refused`). An
approved client with role `operate` hands the hub the list for a host (`/v1/ha` message `findings`, only where the
hub's `status` names it, which it does for every client; below `operate` the answer is `role_forbids`). Its bounds,
for a message from a tool rather than a file: at most 500 findings, each with at most 32 paths, 200 CVEs and 32 task
ids, texts and paths of at most 1,024 characters, otherwise `bad_request`; an empty list drops the host's list. The
hub keeps inventory and list per host on disk and matches them with the same Go function (`secinv.Match`), after every
new list and every new inventory. At the hub a path the inventory does not cover is `not_checked`; a path in a release
folder below a .NET installation's `shared` folder that the inventory does not list is gone, as the host would find
it. The result goes into the host view (`security_findings`), without the evidence and within 32 KiB per host, as a
snapshot carries every host to every client; a larger view is cut and says so, its counts complete. A finding's status is the hub's
statement from the agent's data; it changes nothing on the host.

Why not option 1: reading the metadata of paths from outside breaks no word of ADR-0005 - no verb, no package name as a
scope, nothing acts - but it gives whoever controls the hub a new reading path into every host: whether a file exists
and what it is, and, without the path rules, a connection to any SMB server as the machine account. The rules close the
second, not the first. Option 2 needs no trust in the list on the host, and the hub already holds inventories.

### Consequences

* Good, because nothing on a host acts on, opens or connects to anything because of a list from the hub.
* Good, because the same function gives the status locally and at the hub.
* Good, because a list out of bounds is refused with its field, never half taken.
* Bad, because at the hub a finding in a place the inventory does not search stays `unknown`; roots in `agent.yaml`
  (stage 3) close part of that.
* Bad, because the hub then holds which host has which weakness. Much of it the inventory already says; the threat
  model (design/security-findings.md) names it.

### Confirmation

Through the hub: `internal/secinv` `TestTheHubMatchesAsTheHost` (every covered finding gets the host's evidence,
product, status and remedy), `TestTheHubReadsNothing`; `internal/hub` `TestSecurityFindingsThroughTheHub`,
`TestFindingsFromAClientAreBounded`, `TestFindingsOverTheHAProtocol`, `TestEveryFieldOfTheSystemInventoryIsBounded`,
`TestStoredSecurityFindingsAreBoundedOnLoad`; `internal/agent` `TestSystemInventoryToAHubThatTakesIt`,
`TestNoSystemInventoryToAnOlderHub`, `TestSystemInventoryOneAtATime`. Mutation probes that send to a hub without the
feature, take an inventory over 1 MiB, let the hub read the host or keep a gone release are caught.

Locally: `internal/secinv`: `TestListPathsAreNeverTouchedUnlessLocal` (a share, `\\?\`, a pipe, a stream, `..`, a wildcard, a
device name and a relative path are neither opened, listed nor asked about; a removable drive is not read),
`TestLocalPath`, `TestListRefusedWhole` (every bound and code), `TestListMergesWhatTwoEntriesReport`,
`TestFindingStatus` (registry paths only against the uninstall list; a finding without paths whose product is not
found is `unknown`, not `not-found`). `cmd/vordr-agent`: `TestInventoryRefusesBeforeReading`,
`TestInventoryTakesTheHostsEntries`. A mutation probe that lets `..` through is caught.
