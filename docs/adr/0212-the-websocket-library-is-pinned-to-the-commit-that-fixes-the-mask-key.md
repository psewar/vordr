---
status: accepted
date: 2026-12-03
decision-makers: kay (2026-12-03, "Ja, PR machen", on the finding of the public checks and the note that the fix has no tagged release; accepted with the merge); proposed by Claude
---

# The WebSocket library is pinned to the commit that fixes the mask key

Follows [ADR-0194](0194-the-public-checks-run-govulncheck-at-a-pinned-version.md): a finding the code reaches is
answered by raising the module before the next release.

## Context and Problem Statement

Hub and agent speak WebSocket through `github.com/gorilla/websocket`. The Go vulnerability database lists
GO-2026-6278 for its release v1.5.3: a client takes the mask key of its frames from `math/rand` instead of a
cryptographic source. `govulncheck` reaches it from every send and receive, so the public checks fail.

The risk for Vördr itself is small. The mask key exists to keep a client from shaping the bytes that an intermediary
sees in clear text; every WebSocket connection of Vördr runs inside TLS, where no intermediary sees them. The reason
to act is that the checks only say something while they are green.

The library has no tagged release with the fix. v1.5.3 is its newest tag; the database names the fix as a commit on
the main branch, as pseudo-version `v1.5.4-0.20240701034025-d67f41855da4`. From that commit on the library no longer
carries a copy of the SOCKS proxy code but requires `golang.org/x/net` for it.

How does Vördr get rid of the finding without a release to raise to?

## Decision Drivers

* The public checks are green again, with a fix and not with an exception.
* The step away from the release in use is as small as it can be.
* No module comes in at a version with known vulnerabilities.
* A module version is some weeks old before Vördr takes it, as for the tools of the checks (ADR-0194).

## Considered Options

1. Pin the library to the commit the database names as the fix.
2. Pin the library to the newest commit of its main branch.
3. Replace the library by another WebSocket implementation.
4. Keep v1.5.3 and take the finding out of the check.

## Decision Outcome

Chosen option: **1**. `go.mod` requires `github.com/gorilla/websocket` at
`v1.5.4-0.20240701034025-d67f41855da4`. The library asks for `golang.org/x/net` v0.26.0; `go.mod` raises that to
v0.62.0, the newest release that is some weeks old and leaves `golang.org/x/sys` where it is. Vördr's code does not
change: the interface it uses is the same.

When the library tags a release that holds the fix, `go.mod` goes back to a tagged version; that needs no new
decision.

Option 2 takes several times as many changed lines, none of them released, for nothing Vördr needs. Option 3 changes
the tunnel of every agent and of Home Assistant for a finding of small weight. Option 4 turns the check into a list
of exceptions, which ADR-0194 was made to avoid.

### Consequences

* Good, because `govulncheck` no longer reaches the finding and the checks say something again.
* Good, because the mask key now comes from `crypto/rand`.
* Bad, because hub and agent run a commit of the library that its maintainers did not tag as a release.
* Bad, because one more module is linked in: `golang.org/x/net/proxy`, for a SOCKS proxy from the environment, where
  the library had its own copy before. Its other packages are required, not linked.
* Bad, because the finding is only gone from a host once hub and agent are built and rolled out again.

### Confirmation

`go.mod` names both versions; `./build.sh` builds and tests offline from the module cache with them. The step
`govulncheck` of the public checks fails again when the code reaches a known vulnerability.
