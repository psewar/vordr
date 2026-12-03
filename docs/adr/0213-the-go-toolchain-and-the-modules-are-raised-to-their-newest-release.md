---
status: accepted
date: 2026-12-03
decision-makers: kay (2026-12-03, "always try to raise everything to the newest versions", on the finding that the toolchain `go.mod` names was one patch release behind; accepted with the merge); proposed by Claude
---

# The Go toolchain and the modules are raised to their newest release

Extends [ADR-0003](0003-go.md) (`go.mod` pins a patched toolchain) and
[ADR-0194](0194-the-public-checks-run-govulncheck-at-a-pinned-version.md) (a finding is answered by raising the
module or the toolchain). Changes the version of `golang.org/x/net` that
[ADR-0212](0212-the-websocket-library-is-pinned-to-the-commit-that-fixes-the-mask-key.md) chose.

## Context and Problem Statement

`go.mod` names the toolchain that builds hub and agent, and the versions of the modules they link. Both were raised
when a finding asked for it, and then by the smallest step that removed the finding.

That leaves a gap. The public checks take the newest patch release of the Go version `go.mod` names, while the
operator builds releases with the toolchain line of `go.mod`. A vulnerability in the standard library that the newer
patch release fixes is then in the released binaries and invisible in the checks: `govulncheck` looks at the
toolchain it runs with.

To which versions are the toolchain and the modules raised, and when?

## Decision Drivers

* What the operator builds with is what the checks looked at.
* Fixes arrive without a finding having to ask for each of them.
* A raise stays a small, reviewable step.

## Considered Options

1. Raise the toolchain and every module to the newest release whenever a change touches them, and at the latest
   before a release of hub or agent.
2. Raise only what a finding names, by the smallest step.
3. Raise to a release that is some weeks old.

## Decision Outcome

Chosen option: **1**.

* The line `toolchain` in `go.mod` names the newest patch release of the Go version in use. It is raised as soon as a
  newer one exists, so the operator's build and the public checks use the same toolchain.
* Modules in `go.mod`, direct and indirect, are at their newest release. "Release" is a tagged version; an untagged
  commit is taken only where a fix has no release (ADR-0212), and replaced by the next tag that holds it.
* The pinned `govulncheck` of the checks follows ADR-0194 and is raised along with them.
* A raise that the gate does not pass is not forced: the module stays, and the pull request says which and why.

With this change: toolchain `go1.27.4`, `golang.org/x/net` v0.63.0, `golang.org/x/sys` v0.50.0, `govulncheck`
v1.10.0. `gopkg.in/yaml.v3` already is at its newest release.

Option 2 is what left the toolchain behind. Option 3 keeps known fixes out for weeks to guard against a bad release;
the modules Vördr links come from the Go project and from two small libraries, are fetched through the checksum
database, and every raise passes the gate before it is merged.

### Consequences

* Good, because the released binaries carry the fixes of the newest patch release.
* Good, because a finding of `govulncheck` in the checks is the same one the operator's build has.
* Bad, because a faulty new release reaches Vördr sooner; the gate and the canaries of the agent rollout are what
  stands against it.
* Bad, because nothing checks the rule by itself: a raise happens when someone looks, at the latest before a release.
* Bad, because the toolchain is fetched once over the network before the offline build can use it.

### Confirmation

`go.mod` names toolchain and modules; `go list -m -u all` lists a module that has a newer release. `./build.sh`
builds offline with them. The checks' `govulncheck` step fails on a reachable finding.
