---
status: proposed
date: 2026-12-28
decision-makers: maintainer (2026-12-28, asked for the analysis and the change); proposed by Claude
---

# The package index is written package by package, without versions its ranges cover

Refines [ADR-0073](0073-soft-memory-limit-for-the-hub.md) (soft memory limit) and
[ADR-0120](0120-known-vulnerabilities-inside-container-images.md) (indexes of whole distributions).

## Context and Problem Statement

The design says a container with 512 MB is enough for the hub. With `Debian` in `osv.ecosystems` it is not: while the
hub builds the index of a Debian release, it needs more than that and the kernel kills it. After the restart the refresh
is still due, so the hub downloads the dump again and is killed again, in a loop. The soft limit of ADR-0073 does not
help, because it bounds garbage, and this memory is in use:

* **Writing the index:** The whole index was one gob message. gob holds a message in memory until it is complete, and
  the reader does the same, so the uncompressed index lies beside the index itself.
* **Listed versions:** An OSV entry may list every affected version beside the range that says the same. Debian does so
  for practically every entry: about 2.9 million versions for one release, none of them outside its range.

## Decision Drivers

* The hub works in a container with 512 MB, with every ecosystem it supports.
* Every lookup answers as before.
* The memory needed must not grow with the size of a whole index twice.

## Considered Options

1. Write the index one package per message, and leave out listed versions that a range covers.
2. Only write it one package per message.
3. Build the index in a separate process that ends afterwards.
4. Ask for a larger container.

## Decision Outcome

Chosen: option 1.

* **File:** The first message holds the index without its packages and their number, then follows one message per
  package. A file with fewer packages than announced does not load. The index version becomes 3.
* **Versions:** While building, the hub leaves out a listed version that lies inside one of the entry's ranges. A match
  needs only one of the two. Versions outside every range, and versions that do not parse, stay.
* **Alpine keeps its lists:** Its order leaves some valid versions uncompared (ADR-0120), so a version equal to a listed
  one could miss the range. Its indexes are small.

Rejected:

* **Option 2,** because the listed versions stay in memory while the index is built and each time it is loaded.
* **Option 3,** because the peak stays the same for the container; it would only end sooner.
* **Option 4,** because it treats the symptom. More room is still the quick way out for a hub that has not been updated.

### Consequences

* Good, because the peak of the build falls to about the soft limit (see "More Information").
* Good, because the PyPI and npm indexes the hub keeps loaded take about a third less memory.
* Bad, because building the PyPI index takes about 8 s longer: each listed version is compared with the ranges. It
  happens once per changed dump, in the background.
* Bad, because the npm index takes about a tenth more room on disk.
* Bad, because the hub rebuilds every index once after the update, as with every new index version. Until then it has no
  package findings, for a few minutes. An older hub rebuilds them again if it is put back.

### Confirmation

* `TestSaveWritesPackageByPackage`: no single message holds a large share of the index.
* `TestLoadRefusesWhatIsNoWholeIndex`: a missing package and an index of version 2.
* `TestListedVersionsTheRangesCover`, `TestBuildLeavesCoveredVersionsOut`: what is left out, what stays, and the same
  answers with and without the list.

## More Information

Measured on a development machine with one processor (`GOMAXPROCS=1`) and `GOMEMLIMIT=200MiB`, with the PyPI and npm
indexes loaded. The Debian dump was put together from two release indexes built from public data. It is smaller than
the original, so the original may need somewhat more while it is read.

| Highest resident memory | before | after |
|---|---|---|
| PyPI and npm loaded, at rest | 139 MB | 106 MB |
| build one Debian release | 364 MB | 204 MB |
| write its index | 520 MB | 203 MB |

Building, writing and reading two Debian releases took 19 s before and 10 s after. Lookups in the indexes of npm, PyPI
and two Debian releases, before and after, gave the same answers in all of about 290,000 comparisons.
