---
status: proposed
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for an agent in a container on the NAS that also reports the NAS itself); proposed by Claude
---

# An agent in a container on a NAS reads the device from its own files

Extends [ADR-0089](0089-appliances-through-a-proxy-agent.md): a proxy instance may also run on the appliance itself,
in a container, and read the device from files instead of asking its API. Synology DSM is the first implementation.

## Context and Problem Statement

The `synology-dsm` driver asks DSM's web API for the update check. That API answers it only to an account in the
administrators group, so the proxy instance holds the password of an administrator of the NAS. Some operators do not
accept that for a device that holds all their data, and leave the NAS out of Vördr.

A NAS that runs containers can run the agent itself. A container sees nothing of the host by default, but DSM's own
jobs write what they find to plain files:

* the result of DSM's update check, with whether an update is offered, its version, and whether it needs a reboot;
* the package updates its daily auto-update check found, by package and version. That check covers the vendor's
  packages only; packages from other sources (community feeds, a package's own server) are not in it;
* the package center's list of installed packages, written when it fetches the lists of its sources: per package the
  installed version, the upgrade it offers with the source it comes from (the vendor or another one), and whether the
  package updates itself;
* the installed version of DSM, and its update setting;
* per disk, the state the storage manager judged (status, prediction, remaining life, temperature);
* the state of the RAID arrays, in the kernel's `/proc/mdstat`.

Can an agent report the NAS from these files, without an account and without a privileged container?

## Decision Drivers

* No account of the NAS is stored anywhere, and nothing on the hub can reach the NAS
  ([ADR-0006](0006-local-policy-decides.md)).
* The container stays unprivileged: no capabilities, no devices, no host namespaces.
* It sees as little of the host as possible: no configuration, no package data, no user data.
* Home Assistant shows the NAS as it shows it through the API driver.
* The files are no documented interface: a change of their format must show, never be guessed.

## Considered Options

1. **An agent in a container on the NAS**, as a proxy instance with a driver that reads DSM's files, mounted read-only
   folder by folder.
2. **The `synology-dsm` driver**, with an account in the administrators group.
3. **A privileged container** or one in the host's namespaces, which runs DSM's own commands (`synoupgrade`,
   `synopkg`).
4. **A job on the host** that runs as root from DSM's task scheduler and writes a summary for the agent.
5. **Mounting whole trees**, such as `/var/packages` or `/etc.defaults`, to read more facts.

## Decision Outcome

Chosen: **option 1**, driver `synology-dsm-files`.

* **Instance.** An ordinary proxy instance (`target:`) with `driver: synology-dsm-files` and `root:`, the folder where
  the host's files are mounted. It has no address, no credentials and no certificate pin. It runs in a container on the
  NAS and connects to the hub like any agent. It is admitted at the hub like any host.
* **What it reads**, each from a fixed name below `root`, each folder mounted read-only:

  | Fact | DSM file (below the mount) | Fills |
  |---|---|---|
  | Installed DSM | `/etc.defaults/VERSION` (the file only) | `Status.Installed` |
  | DSM update offered | `/var/update/check_result/update` | an `Offer` "DSM", with `Security` when its type says so |
  | Packages and their updates, every source | `/run/synopkg/pkglist/installed.enu` | the installed versions; with the package center's full list one `Offer` "package <name>" per offered upgrade, with `From`, and per package whether it updates itself |
  | Versions the sources offer | `/run/synopkg/pkglist/synoserver.filtered.enu`, `otherserver.filtered.enu` | where the full list does not decide, an `Offer` per installed package with a newer stable version |
  | Vendor package updates, daily | `/var/cache/synopkg/notification/autoupgrade.syno` | an `Offer` for a vendor package the list above does not offer yet |
  | DSM's update setting | `/usr/syno/etc/update.conf` | `Facts`; `SelfUpdate` only where the file says it plainly |
  | Disks | `/run/synostorage/disks/<disk>/` | problem `disk_warning` when DSM judges a disk not normal |
  | RAID | `/proc/mdstat` | problem `raid_degraded` when a data array misses a member |

  * The system partitions DSM spreads over every slot miss a member for each empty slot. They do not count as
    degraded; only the others do. They are the arrays `md0` and `md1` on the first two partitions of the disks: the
    partition alone does not tell, since an SSD cache may lie on the first one too. DSM's kernel names a RAID level of
    its own, `raidF1`, and marks a member with a disk error `E`: such an array counts as degraded. A redundant array
    whose member status has another form is `device_format_unknown`.
  * Folders are mounted, not files, where DSM replaces a file by a new one: a mount of the file would keep showing the
    old one. The version file is the exception, because its folder holds DSM's whole configuration. The package
    center's lists live in a memory file system that DSM fills anew after each start: `/run/synopkg` is mounted, not
    the list folder below it.
  * Where DSM has decided, the instance takes that: the full list's upgrades and DSM's update check. From the daily
    file it takes only a version newer than the installed one, or one it cannot compare that differs from it, so a
    package updated since that check is not listed. DSM's own update is no offer once the installed version is the
    offered one or newer: the result stays until DSM's next check. Without the list, the installed version of a
    package stays empty.
  * The list of installed packages is a cache of the last query anyone made of the package center, with the fields
    that caller asked for (its top-level `additional` is their mask). The package center's own window asks for all of
    them, the upgrades among them: then every package has `available_operation`, empty where there is no upgrade.
    Other callers of DSM ask for status and version alone and write the list without it. Only a list with
    `available_operation` counts for upgrades; one without says nothing about them. It carries the time it was
    written, and its age is reported. When it carries no upgrades, is older than `stale_hours`, or is missing after a
    start of the NAS, the full list does not decide.
  * The package center fetches its source lists also without its window, before it writes the list of installed
    packages: the vendor's server and the other sources, filtered for this device and DSM, per package the stable
    and the beta versions. Where the full list does not decide, or is older than these lists, the instance offers per
    installed package the newest stable version that is newer than the installed one. The newer of the two source
    lists says whether the full list is behind, in whole seconds as the list's own time; the older one is the age
    reported. It compares as DSM's versions
    are built: the dotted number groups from the left, a missing one as 0, then the build after the dash. A version in
    any other form is not compared and counted in the fact `packages_uncompared`. An installed beta ahead of the
    stable version is no offer. A source list without a single version is `device_format_unknown`: reading on would
    report nothing as up to date.
  * When what decides is older than `stale_hours`, or nothing does (no list after a start of the NAS, no source
    lists), the instance reports the fact `sources_unchecked: true`: the vendor's updates still come daily.
* **Health.** Disks, arrays and the age of DSM's update check form a source of their own in the report,
  `device-health`, like the configuration backup of other instances: `check_failed` with the most urgent code
  (`raid_degraded`, then `disk_warning`, then `device_check_stale`), all findings in its detail. A file of it in an
  unknown form is a finding, `device_format_unknown`, after the disks and arrays. It is read and sent also when the
  check of the updates failed, and the hub then shows a degraded array or a disk before that failure. Every disk's
  state is read; the temperatures are facts of up to 56 disks, since the hub takes 64 facts of one source, and
  `disk_temperatures_left_out` counts the others. The agent logs the detail of each failed source. The hub counts the updates without it: a finding is the host's problem, and the updates the
  device offers stay known beside it.
* **Strict formats.** Each file is read by its known keys. A missing file, a missing key or an unknown shape gives the
  fixed code `device_format_unknown` with the file's name, never a guess
  ([ADR-0007](0007-fixed-codes-instead-of-error-texts.md)). The age of each result is reported. An update check older
  than `stale_hours` (default 72) is a problem, `device_check_stale`, since DSM stopped checking.
* **Volumes.** `storage.volumes` is allowed for this driver, each with the path of a folder on the volume mounted into
  the container. The defaults (`/`, `/boot`) are left out: in a container they would be the container's own. A
  volume below `root` is reported by the device's own path, not the container's.
* **Report only.** `check-config` refuses `install`, `config_backup`, `reboot`, `apps` and `health` checks other than
  `http` for this driver. Nothing in the container can change DSM.
* **Container.** Unprivileged, `cap_drop: ALL`, `no-new-privileges`, read-only root file system, only its state
  volume writable. It runs as uid 0, because DSM keeps the update results readable by root only. Root can read files it
  owns without capabilities. The image holds the static agent on Alpine, for its CA roots and a shell to look around;
  `deploy/nas` has the image, the Compose project and an example `agent.yaml`.

Not chosen:

* **Option 2,** because an administrator's password on another machine is the access this decision avoids.
* **Option 3,** because a privileged container is root on the NAS.
* **Option 4,** because it is a second program that runs as root on the host, outside Vördr's updates and checks.
* **Option 5,** because each package folder also holds its configuration and data, `/etc.defaults` the whole
  configuration of DSM, and `synoinfo.conf`, where the packages' auto-update setting stands, also secrets such as the
  password of a text message gateway. The package center's list of installed packages carries the same setting per
  package.

### Consequences

* Good, because no account of the NAS exists outside the NAS, and a compromised hub cannot reach it.
* Good, because the container can read only the files named above, and change none of them.
* Good, because the NAS shows its DSM and package updates, disks, arrays and volumes in Home Assistant, like a host.
* Bad, because the files are no interface. A DSM update can change them; the instance then reports
  `device_format_unknown` until a new release reads the new form.
* Bad, because where the source lists decide, the instance compares versions itself. A package of a third party with
  a version scheme of its own is not compared (counted, not offered); one whose scheme reads as numbers but is not
  ordered that way could be offered wrongly. The full list, where it decides, is DSM's own comparison.
* Bad, because the list of installed packages is a cache any caller of DSM rewrites with the fields it wants; the
  full one, with DSM's own decision, lasts only until the next such call.
* Bad, because a small DSM update without a reboot may leave the mounted version file at the old version until the
  container restarts. That is to be confirmed at such an update.
* Bad, because the container runs as uid 0. Without capabilities that gives it no more than the mounted files and its
  network, but an escape from the container would be root on the NAS.
* Neutral: DSM updates are still installed in DSM, by hand or by its own setting.

### Confirmation

* `internal/target`: tests per file with synthetic content: an update offered and none, package upgrades from the
  vendor and from another source, a vendor update only in the daily file, a package updated since that check, the
  update setting, the list missing and stale, a list without upgrades, the source lists deciding over a partial or
  older list and not over a newer full one, versions compared and not, a source list without versions, disks normal
  and not, more disks than facts, arrays degraded and complete, with DSM's own level and member state, a cache on
  the first partitions, with the system partitions of
  empty slots, an unknown key, a missing file and a stale check; the health beside a failed check of the updates, and
  the updates beside an unknown file of the health.
* `internal/policy`: `check-config` accepts the instance with `root` and volumes, and refuses install, config backup,
  reboot, apps, a `systemd` or `docker` health check, an address and credentials for this driver.
* By hand on a device, before a release that changes the parsers: the updates the package center shows are the ones
  the instance reports, from the vendor's server and from the other sources.
