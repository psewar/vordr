# Vördr – proxy agent for appliances

English · [Deutsch](proxy-agent.de.md)

> **Status:** Built are reporting and backing up through the drivers `synology-dsm` and `pfsense` (4.1), the instance
> units (4.7), the configuration backup with its check at the hub (4.4) and the fixed command on the firewall (4.6).
> Installing is built for the firewall, by button through pfSense's own updater
> ([ADR-0205](../docs/adr/0205-the-firewall-installs-through-its-own-updater-by-button.md)); for every other driver
> `check-config` rejects it. Rationale:
> [ADR-0089](../docs/adr/0089-appliances-through-a-proxy-agent.md) (proxy agent instead of hub),
> [ADR-0090](../docs/adr/0090-appliance-installs-need-a-fresh-config-backup.md) (configuration backup before every
> update), [ADR-0091](../docs/adr/0091-firmware-for-devices-without-internet.md) (offline devices),
> [ADR-0092](../docs/adr/0092-mesh-keeps-its-vendor-self-update.md) (mesh Wi-Fi keeps its self-update).
> Complements [architecture.md](architecture.md). Technical names and text are English. Like the other design documents,
> without host names and addresses. Devices appear with their class; a product only where its driver is built
> (ADR-0099).

## 1. Motivation

If every machine that can run an agent has one, appliances with vendor firmware remain: firewall, NAS, mesh Wi-Fi,
gateways, printers. The obvious idea would be to run them as "virtual agents" directly on the hub, with a different
way for each device (scripts, REST, SSH).

## 2. Decisions

1. **One proxy agent in its own, isolated container**, not the hub. It talks only to the registered devices and to the
   hub. This also solves a second problem: devices in another network or segment, which you otherwise reach only
   through a jump host, get their own proxy agent there; the hub needs no route to them.
2. **Device classes:** firewall, smart home gateway, NAS, mesh Wi-Fi (every unit); the drivers for pfSense and Synology
   DSM are built. More device classes in section 6.
3. **No HA integrations for firewall and mesh Wi-Fi:** They give Home Assistant too much access to these systems; the
   firewall in particular would be a risk in HA. Own drivers instead.
4. **Check configuration backups** instead of `without`: Before every update a fresh backup is required (section 4.4).
5. **Offline devices:** Devices that do not need internet themselves do not get it permanently for the update either:
   Either the proxy agent fetches the firmware, or a fixed command opens internet briefly and narrowly (section 4.6,
   ADR-0091). A printer that prints only on the local network belongs here.
6. **Mesh Wi-Fi:** The master's self-update stays; Vördr reports and backs up (ADR-0092).
7. **One proxy agent per network:** Anyone with devices in a separated segment (for example a management network for
   remote server management) sets up a separate proxy agent there (sections 3 and 4.7).
8. **A separate service account per device** (section 7).

The "in the hub" variant and its consequences: ADR-0089. In short: The hub would otherwise hold admin access to the
devices and would thus be the central server with remote execution that Vördr replaces
([ADR-0001](../docs/adr/0001-own-agent-instead-of-patchmon.md),
[ADR-0006](../docs/adr/0006-local-policy-decides.md)).

## 3. Overview

```
┌─────────────── Proxy container ───────────────┐
│ vordr-agent@firewall ── fixed commands ───────┼──▶ firewall (report, install by button)
│ vordr-agent@gateway  ── web API ──────────────┼──▶ smart home gateway
│ vordr-agent@nas      ── DSM web API ──────────┼──▶ NAS
│ vordr-agent@mesh-…   ── web login ────────────┼──▶ mesh Wi-Fi, each unit (report only)
│   per instance: identity, policy,             │
│   credentials (0600), own state,              │
│   configuration backups                       │
└──────────────┬────────────────────────────────┘
               │ outbound only, wss /v1/tunnel (like every agent)
               ▼
           vordr-hub ──▶ Home Assistant (one device per appliance)
```

- **One agent instance per device** (systemd template `vordr-agent@<name>`): own Ed25519 identity, own node name, own
  `agent.yaml`, own state directory. To the hub every instance is an ordinary host: approval by fingerprint, problem
  logic, buttons, events. Hub and protocol do not change; only the backup check learns a second kind (4.4).
- **Driver instead of package source:** With `target:` the instance does not read the container's packages but asks the
  device through its driver. A driver can do exactly four things: check, back up, install, verify. None runs arbitrary
  commands; where SSH or an admin interface is the way, the requests are fixed in the driver.
- **Several networks:** A proxy agent stands where it can reach its devices. For a separated segment (e.g. the
  management network for remote server management) a separate container in that segment; toward the outside it needs
  only the route to the hub.

## 4. Build

### 4.1 `agent.yaml` of an instance

```yaml
node: <name>                       # device name, as it should appear in HA
hub: {url: ..., public_key: ...}
target:
  driver: synology-dsm             # built: synology-dsm, pfsense, synology-dsm-files; more per device class
  address: https://<address>:5001  # the driver connects there; the HTTP host is this address
  # TLS exactly one of the two, never "do not verify":
  server_name: <name>              # certificate for this name (also as SNI), system roots or ca_file
  # fingerprint: "<sha256>"        # or: device with its own certificate, pinned (64 hex digits, ":" allowed)
  credentials: /etc/vordr/targets/<name>.cred   # USER=/PASS=, 0600
config_backup:                     # ADR-0090; these values if omitted
  keep: 30                         # this many versions stay in the state directory
  max_age_h: 26                    # older: HA shows a problem (failed_config_backup)
health:
  - http: https://<device>/         # after an update, from the proxy agent
# install:                         # only for driver pfsense (ADR-0205); closed without it
#   allowed_scopes: [all]          # what the device's own updater offers; never auto
#   default_scope: all
#   timeout_min: 60                # the whole run: backup, install, reboot, verification
```

- **Built:** reporting and backing up through every driver; installing by button through `pfsense` (4.6,
  [ADR-0205](../docs/adr/0205-the-firewall-installs-through-its-own-updater-by-button.md)).
- `check-config` checks the section like any other: known driver, `https` address without a path, exactly one TLS way,
  credentials file absolute and readable only by its owner. With `target:`, `install.auto`, `reboot.allowed`,
  `agent_update`, `apps`, `packages` (the inventory is off) and `health` other than `http` are not allowed: They meant
  the container, not the device. `install` is allowed only for `pfsense`, and only as `allowed_scopes: [all]`.
- **NAS (synology-dsm):** If DSM has its own rule for its host name (e.g. reverse proxy), it returns 404 everywhere on
  port 5001 under the name and the web API under the address. Hence `address` = address, `server_name` = name.
  A service account without the admin group may sign in only to a known application (session `webui`) and gets
  error 105 for update check and settings; the account needs the group `administrators`. Export:
  `SYNO.Backup.Config.Backup` `start` → `status` until done → `download`, an xz-compressed `.dss` file.
- **Firewall (pfsense, [ADR-0094](../docs/adr/0094-ssh-drivers-use-the-system-openssh-client.md)):** over SSH to the
  fixed command `vordr-gna` ([ADR-0093](../docs/adr/0093-firewall-command-unprivileged-root-job-works-a-checked-queue.md)),
  with the system's OpenSSH client. Instead of `server_name`/`fingerprint`:

  ```yaml
  target:
    driver: pfsense
    address: ssh://vordr-gna@192.0.2.1           # the user belongs to the address
    host_key: "ssh-ed25519 AAAA..."              # pinned, from ssh-keyscan
    credentials: /etc/vordr/targets/fw-a.cred    # KEY=<base64 of the private OpenSSH key>
  ```

  Each call is one `ssh` connection: `ssh` itself refuses any host key but the pinned one, before it offers the client
  key. Only when `ssh` ends with 255 does the driver establish why: address not reachable
  (`precheck_repo_unreachable`, also while a login protection such as sshguard blocks the agent), device does not
  offer exactly the pinned host key (`ssh-keyscan`, `failed_target_hostkey`), otherwise the login
  (`failed_target_auth`). Probes before every call would trip that login protection
  ([ADR-0206](../docs/adr/0206-the-ssh-driver-probes-the-device-only-after-ssh-fails.md)). Any other return value is
  the fixed command's refusal with its `reason`. `ssh` runs with
  `-F /dev/null`, `BatchMode`, `IdentitiesOnly`, without an agent, with its own `known_hosts` containing only the pinned
  key; the private key exists only during the call, in a 0600 file. Report: firmware from `version` (form
  `<version>-RELEASE`) and what pfSense's own updater and package manager offer
  ([ADR-0204](../docs/adr/0204-the-firewall-reports-what-its-own-updater-offers.md)):
  - an offer "pfSense" from `release_installed` to `release_offered` when the configured branch has a newer release
    (the meta package or a core package newer, as `pfSense-upgrade -c` compares);
  - an offer `package <name>` per installed add-on package (`pfSense-pkg-*`) with a newer version, from the installed
    to the offered version;
  - an offer "pfSense (other branch)" for a newer release in another branch, kept back: no install through Vördr takes
    it, the operator switches the branch in pfSense's update settings; the report names the reason
    `kept_back_why: other_branch` ([ADR-0207](../docs/adr/0207-the-hub-says-why-updates-are-held-back.md)); staying on
    the branch, the operator holds the release from Home Assistant
    ([ADR-0208](../docs/adr/0208-a-release-in-another-branch-can-be-held-from-home-assistant.md));
  - every other newer package of the catalog comes with the next release or an add-on's update and offers nothing; the
    fact `packages_behind_release` counts them.

  Update facts in another form than the root job writes are refused (`rejected_unsupported`). Those of a root job in
  form 2 give an offer "pfSense" if the catalog has a newer `pfSense-base` and one `package <name>` per newer package
  ([ADR-0198](../docs/adr/0198-the-firewall-root-job-names-only-real-package-updates-with-their-versions.md)); those
  of an earlier root job without `updates_format` give the packages without a version. `self_update: off`. Backup:
  `config.xml` (XML header, root `<pfsense>`, at least 1 KB).
- **NAS on itself (synology-dsm-files,
  [ADR-0271](../docs/adr/0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md)):** the
  instance runs in an unprivileged container on the NAS and reads what DSM's own jobs write, from folders mounted
  read-only below `root`. No account, no address, nothing over the network to the device:

  ```yaml
  target:
    driver: synology-dsm-files
    root: /host                    # where the device's folders are mounted, read-only
    stale_hours: 72                # default; 24 to 720
  storage:
    volumes:                       # optional: a folder on each volume, mounted into the container
      - {id: volume1, path: /host/volume1}
  ```

  | Read below `root` | Gives |
  |---|---|
  | `etc.defaults/VERSION` | the installed DSM, as `<version>-<build> Update <n>` |
  | `var/update/check_result/update` | an offer "DSM" when DSM's own check found one that is not installed yet; `security` from its type |
  | `run/synopkg/pkglist/installed.enu` | the installed versions; when the package center's window wrote it, one offer `package <name>` per upgrade it offers, every source, and how many packages update themselves |
  | `run/synopkg/pkglist/synoserver.filtered.enu`, `otherserver.filtered.enu` | the versions the vendor's server and the other sources offer: where the full list does not decide, an offer per installed package with a newer stable version |
  | `var/cache/synopkg/notification/autoupgrade.syno` | the daily check of the vendor's packages: an offer the list above does not have yet, left out once the list shows its version or a newer one installed |
  | `usr/syno/etc/update.conf` | fact `dsm_autoupdate_type`; `self_update` stays unknown, the file does not say plainly whether DSM installs |
  | `run/synostorage/disks/<disk>/` | `disk_warning` when a state of the storage manager is not `normal`; the temperature as a fact, of up to 56 disks |
  | `/proc/mdstat` (the kernel's) | `raid_degraded` when a data array or a cache misses a member or has one with a disk error (`E`); the system arrays `md0` and `md1`, spread over every slot, do not count |

  An offer is what DSM offers; the driver compares versions only to leave out what is installed by now, and where
  the source lists decide. A file of the updates in an unknown form ends their check with
  `device_format_unknown` and the file's name. DSM's check older than `stale_hours`, or one that did not reach the
  update server, is `device_check_stale`. The package center's list is a cache of the last query of it, with the fields
  that caller asked for; only the package center's own window asks for the upgrades (then every package has
  `available_operation`). Where it has none, or is older than the source lists, the source lists decide: per installed
  package the newest stable version newer than the installed one, compared by the dotted number groups and the build
  (another form is counted in `packages_uncompared`, not compared). What decides older than `stale_hours`, or nothing
  at all: the fact `sources_unchecked: true` says that updates from other sources are not known. Disks, arrays and the age of DSM's check form the report's source `device-health`, `check_failed` with the
  most urgent code (`raid_degraded`, then `disk_warning`, then `device_format_unknown` for a file of these, then
  `device_check_stale`), also beside a failed check of the updates; the hub counts the updates without
  it, so they stay known beside a problem of the device. There is no configuration backup:
  `check-config` refuses `config_backup` and `install`, an address, credentials and certificate, and `storage.volumes`
  without `path`; the container's own root and `/boot` are not reported, and a volume below `root` is reported by the
  device's own path (`/host/volume1` as `/volume1`).

  The images of the containers on the NAS come through an allowlist proxy beside the instance
  ([ADR-0272](../docs/adr/0272-container-images-through-an-allowlist-proxy-read-from-the-list-alone.md)): it holds the
  engine's socket and lets through the list of the running containers and an image's inspect by its id, nothing else
  (`deploy/nas/haproxy.cfg`). The instance reads the images from these two alone:

  ```yaml
  packages:
    containers: true
    container_engine: http://engine-proxy:2375   # the proxy on the internal network; never the socket
  ```

  The inventory then holds the device's images alone; `check-config` refuses `detect`, `locations` and package updates
  with it, image installs and `docker` health checks. The packages inside the images stay unknown, and an image whose
  tag was moved since its container started counts as skipped.
- **Facts** come from the driver: product and firmware as `os`, the driver as `os_id`, model, update channel, whether
  the device updates itself, time and checksum of the last configuration backup. The hello names `os` and
  `os_version` as the device answered at the instance's start; each check the device answers names them again among
  its report's facts, and the hub takes them for the host, so that a release installed since shows without a restart
  ([ADR-0210](../docs/adr/0210-the-hub-takes-the-system-from-each-check.md)).

### 4.2 Driver interface (agent, Go)

| Step | What the driver does | Result |
|---|---|---|
| check | read the installed firmware, ask the device for the offered version | Report as with apt: source = driver, `pending`, one "package" per firmware or per device package (from → to); `security` only where the vendor marks it, otherwise 0 with fact `security_classification: none` |
| back up | export the configuration, check its form (not empty, readable, expected root or header), store it with time and checksum, delete old versions down to `keep` | Fact `config_backup_at`; failed: `check_failed` with its own code |
| install | precheck (fresh backup, device healthy), trigger the update | Phase `installing`, then `rebooting` while the device does not answer |
| verify | wait until the device answers again and reports the new version (deadline `timeout_min`) | `ok` or `failed_verification` with reason; then `health:` |

Install and verify are built for `pfsense` (ADR-0205): a driver that installs is a `target.Installer` (`Queue` one
offer under a request id, `InstallStatus` of that id). An install of scope `all`:

1. takes a configuration backup and stores it, right before; without it nothing starts (`failed_config_backup`);
2. checks the device; its plan is the release of the configured branch alone (the updater brings the add-ons along),
   else each add-on; a kept-back offer never;
3. per offer: queue it and ask its state every 15 s - `installing` while the device runs it, `rebooting` while it does
   not answer; the device's end decides: `busy` is `rejected_busy`, any other refusal or failure
   `failed_package_manager`, a request the device has not taken after 3 minutes as well, no end within `timeout_min`
   `timeout`;
4. verifies: waits for update facts read after the install's end, and the offer must be gone; after an ok the first
   such facts decide, after a reboot it asks until `timeout_min` (a release upgrade may go on in later boot stages),
   else `failed_verification`. A release reaches the verify only after the updater's last stage and its reboot
   ([ADR-0209](../docs/adr/0209-a-release-install-stays-running-until-the-updaters-last-stage.md)).

Fixed codes as everywhere ([ADR-0007](../docs/adr/0007-fixed-codes-instead-of-error-texts.md)), decided by the type of
the error, never by its text: device not reachable → `precheck_repo_unreachable`; new: device rejects the service
account (`failed_target_auth`), certificate does not match fingerprint or name (`failed_target_tls`), SSH host key does
not match (`failed_target_hostkey`), backup failed or older than `max_age_h` (`failed_config_backup`). Other errors of
the device: `failed_package_manager`.

A check the device does not answer (`precheck_repo_unreachable`) or whose login it refuses (`failed_target_auth`) is
tried again before it is reported: after 30 s and after another 90 s, a refused login only once. Each attempt is in the
instance's log with the driver's detail; the report of a check that still fails says how many attempts there were
([ADR-0220](../docs/adr/0220-a-failed-check-of-an-appliance-is-repeated-before-it-is-reported.md)).

**Report of an instance:** two sources. The firmware under the driver's name (facts `model`, `self_update`,
device-specific ones such as `update_check`), next to it `config-backup` with `config_backup_at` and
`config_backup_sha256`. An export is renewed as soon as the last one is older than `max_age_h` minus 2 hours; if the
device does not answer at all, no export is attempted. If the renewal fails while the last one is still younger than
`max_age_h`, the source stays ok and names the reason in the excerpt; after that `failed_config_backup`.

### 4.3 Self-update of the instances

All instances share one binary. Only the ordinary agent of the container (it reports the container's own Debian
packages) fetches new releases. The instances have `agent_update` off.

- As soon as the container's new agent has confirmed its update (first approved connection), it restarts the running
  instances: `systemctl try-restart --no-block vordr-agent@*.service`. Only then, because a new binary that fails would
  otherwise drag the instances down too; with the rollback they would not come back.
- If the update rolls back, the instances stay untouched. They keep running with the binary that is back in its place.
- A manual install with `deploy/install-agent.sh` replaces the binary as well and follows the same order:
  - Before it changes anything, it checks the policy of each running instance with the new binary. If one fails, it
    installs nothing.
  - Once the new agent stays up, it restarts the running instances (`systemctl try-restart`).
  - If an instance does not come back, the install fails and names it.
- Without this step an instance would keep running with the replaced file until its next start, and HA would show an
  agent update for it permanently.
- The exception is an instance in a container of its own on its device (`synology-dsm-files`,
  [ADR-0273](../docs/adr/0273-an-agent-in-a-container-updates-itself-under-a-supervisor.md)): it shares no binary and
  updates itself. `vordr-agent supervise` is the container's first process; it puts the image's binary into the state
  volume unless a newer release is there (a hand build in place gives way to another image), starts it, starts it again 5 s after it ends and reaps what ends. The update
  then runs as on any Linux host: smoke test, update guard (here a process of its own session, which goes to the
  supervisor once the agent ends), swap, end; the supervisor starts the new binary. The guard's restart is `SIGUSR1` to
  the supervisor, which ends the agent. When the container restarts before the update is confirmed, the supervisor
  starts the guard again. A binary in place that does not answer for its version in time stays. Outside the supervisor such an instance gets no self-update.

### 4.4 Configuration backup (ADR-0090)

- **Who:** the driver itself, daily with the check and once more immediately before every install. Tools do their job
  including the check: An update without a fresh, checked backup does not begin.
- **Where:** in the instance's state directory (0700, root). If the container is backed up like a guest (for example to
  PBS), the versions are also stored outside the device. No vendor account, no cloud.
- **Hub:** For appliances `backup.guests` gets `config_backup: true` instead of a PBS group or `without`. The backup
  check before a job then takes the age from the reported fact `config_backup_at` (same limit `max_age_hours`) and
  rejects as before with `backup_stale` or `backup_missing`. The hub needs no access to the backups for this. The agent
  checks the same again itself. The agent's last report (source `config-backup`) is authoritative; PBS is not asked for
  these hosts. The sensor "Last backup" shows the reported time. Without an entry the appliance stays `unmapped`, and
  every install is rejected.
- **The content is secret:** Configurations can contain password hashes, VPN and Wi-Fi keys. They leave the container
  only through its backup; never into logs, events or HA.

### 4.5 Window and reboot

- **Never automatic through Vördr.** Firmware updates by button; outside the window with a reason as everywhere
  ([ADR-0087](../docs/adr/0087-runs-outside-the-window-with-a-reason.md)). If a device updates itself (mesh master,
  NAS security hotfixes, printer), the driver reports that as a fact (`self_update: on`).
- **Reboot** belongs to the firmware update and is not a verb of its own; the instance does not announce `reboot`.

### 4.6 Offline devices (ADR-0091, ADR-0093)

Some devices are deliberately meant to have no internet (for example through a firewall rule for a group of such
devices). For their update there are two ways, in this order of preference:

1. **The proxy agent fetches the firmware**, checks the vendor's signature or checksum and offers it to the device,
   which pulls it from the local network or has it uploaded. Works where the device accepts a file or a local
   repository: remote server management (signed vendor catalog as local repository), printers (firmware file through
   the interface, to be verified), NAS (update file through the API, to be verified).
2. **Short-term approval**, where the device can load only itself from the vendor (for example consumer electronics
   with network update).
   - In the firewall a runtime table `vordr_update_window` and a rule in front of it: Devices in the table may reach
     only the update servers of their vendor (FQDN alias per vendor), nothing else.
   - The proxy agent does **not change the firewall configuration** but calls a fixed command on the firewall host
     over SSH (`command=` in the key, only for this purpose). The command accepts only addresses from a list that lies
     on the firewall, enters them into the table and removes them itself after 30 minutes at most.
   - The approval belongs to the run: It begins after backup and precheck, ends after verification, and every run
     checks at the start that the table is empty. Event and reason are in the log.
   - The proxy agent thus gets exactly one capability for this: letting listed devices reach listed vendors briefly.
     It gets no access to rules, aliases or settings.

**Built (`deploy/pfsense/`, ADR-0093):**

| Part | Place on the firewall | runs as | does |
|---|---|---|---|
| fixed command `vordr-gna` | `/usr/local/sbin/vordr-gna` (0755) | `vordr-gna`, only through the proxy agent's key (`command=` in the key line) | `version`, `backup`, `services` (ADR-0290), `window status`, `window open <address> <minutes>`, `window close <address>`, `install release <id>`, `install addon <name> <id>`, `install status <id>` (ADR-0205); puts jobs only into the queue |
| root job `vordr-gna-root` | `/usr/local/sbin/vordr-gna-root` (0700), cron every minute under `lockf` | root | checks every job again, enters into the pf table `vordr_update_window`, closes what has expired, reconciles table and state, runs at most one install per run with `pfSense-upgrade -y` (an add-on with `-i <name>`) after checking that its offer is still there and no other run of the updater holds its lock, writes the update facts hourly and after an install, asks `pfSense-upgrade -C -U` once a day for a release in another branch, writes down pfSense's own list of services every 4 minutes (ADR-0290) |
| device list | `/usr/local/etc/vordr-gna-allow` (0644) | – | addresses of the devices that may get a window, one per line, e.g. `192.0.2.40`; the list belongs to the site, the repo ships it empty |
| queue, state | `/var/db/vordr-gna-queue` (vordr-gna, 0700), `/var/db/vordr-gna/` (root) | – | `window`: `entry=<address> <end>`; `updates`: `updates_format=3`, the keys of form 2 (`base_installed`, `base_offered`, `packages_outdated(_count)` with status `<` only, one `package_offer=<name> <installed> <offered>` per such package, ADR-0198), and `release_installed`, `release_offered`, `release_other`, `addon_offer_count`, one `addon_offer=<name> <installed> <offered>` per outdated add-on package, `packages_behind_release` (ADR-0204); `release_other`: the last daily answer; `services`: `services_checked_at` with `services_count` and one `service=<name> <running or stopped> <auto or unknown> <description>` per service, or with `services_error` (ADR-0290); `install`: the last install (`install_job`, `install_kind`, `install_name`, `install_state` running, ok, failed, refused or rebooted, `install_code` busy, not_offered, failed or interrupted, `install_rc`, `install_started`, `install_finished`, `install_boot`), `upgrade.log` the updater's log of it (ADR-0205) |

- Answers are `key=value` lines; a refusal says `state=refused` and `reason=<code>` (`unknown_call`, `bad_arguments`,
  `bad_address`, `bad_minutes`, `not_listed`, `not_ready`, `bad_id`, `bad_name`), the return value the kind (2, 3, 4).
- An install request carries its kind, an add-on's name (`pfSense-pkg-` and at most 36 more of `A-Za-z0-9._+-`) and an
  id (8 to 32 lower-case hex digits), so that it stays within the 100 bytes the root job reads. `install status <id>`
  answers the root job's state of that id, else `queued` while its request waits in the queue, else `unknown`.
- An install that a run left running ended with that run: after a reboot it is `rebooted` (the agent verifies), in the
  same boot `failed` with `interrupted`; while `pfSense-upgrade` holds its lock (a later boot stage of a release
  upgrade) it stays `running`.
- The updater takes a release in stages across reboots: after a stage it notes the next one as the annotation
  `next_stage` of the kernel package, starts the reboot in the background and ends 0; the last stage deletes the note.
  While a kernel package carries it, a release install stays `running`, also after the updater ended 0 and between
  two stages; an add-on install ends `ok` regardless
  ([ADR-0209](../docs/adr/0209-a-release-install-stays-running-until-the-updaters-last-stage.md)).
- A window opens or closes up to a minute after the job; the driver waits for `window status`.
- The rule "table → vendor's update servers" is not part of `deploy/pfsense/`: It comes with the first driver that needs
  a window and names the update servers of its vendor. Without it an entry in the table has no effect.
- The account `vordr-gna` gets a random password that is written nowhere; it is meant to sign in only with the key. If
  the firewall's SSH service also accepts passwords, the binding to the fixed command depends on this password; SSH
  with key only is safer.

### 4.7 Container

- **Name of the parts:** The parts on the firewall are called `vordr-gna…` after Gná, Frigg's messenger, who runs
  errands for others in foreign worlds: proxy agent and jump into other networks in one.
- **Place:** a small, unprivileged container per network from which devices must be reached (first environment: LXC
  under Proxmox VE with Debian), fixed address, backed up like any guest. A proxy agent in a separated segment needs
  toward the outside only the route to the hub (8443) and no leg in another network.
- **Outbound blocked by the hypervisor:** The rules are in the hypervisor's firewall for this container (outbound drop
  by default; allowed: hub 8443, DNS, the devices on their ports). Inside the container an attacker with root could
  switch off nftables, but not the hypervisor's rules.
  - Under Proxmox VE they are in `/etc/pve/firewall/<vmid>.fw`: allows DNS, the hub, the registered devices on their
    ports (e.g. SSH to the firewall), plus 80/443 to the internet (packages, vendor firmware); everything else in the
    private network is dropped.
  - The rules take effect only if the Proxmox firewall is switched on at datacenter and guest level (datacenter on,
    the container's rule file with `enable: 1`). Guests without their own rule file stay unfiltered as long as the
    datacenter policy allows everything.
  - Verification from the container: every allowed target open, a non-allowed one closed.
  - If the hub admits port 8443 only to known senders ([ADR-0056](../docs/adr/0056-firewall-8443.md)), the proxy agent
    container goes on this list as soon as its agent is admitted.
- **No SSH service;** it is managed from the hypervisor (under Proxmox VE `pct exec`).
- **Instances:** one systemd instance `vordr-agent@<device>` per device (template
  `deploy/systemd/vordr-agent@.service`, setup in `deploy/README.md`). Node name = device name, own identity and own
  state per instance. The instance runs as root without capabilities, with a read-only system and only its state
  directory (`systemd-analyze security` 3.7).
  - **Admission:** approve at the hub like any host, after comparing the fingerprint in the container
    (`vordr-agent identity --config …`) with the one at the hub. After that the instance reports the firmware and stores
    configuration backups (0600).
  - **Certificate:** If the instance checks the device's certificate by name with the system roots, the device must,
    for a Let's Encrypt certificate, deliver the cross-signature of the new root over ISRG Root X1; otherwise
    `fingerprint` instead of `server_name`.
  - **Credentials:** The credentials file (`KEY=value`, 0600) is put into the container during setup, for example from
    the hypervisor (`pct push`), and exists outside the container nowhere longer than necessary. The instance reads it
    at start. Vördr does not renew it itself: A new password means rewriting the file and restarting the instance
    (`systemctl restart vordr-agent@<device>`).

## 5. First device classes

How a driver talks to the device class and what to watch for. "To be verified" means: to be proven on the device
before the build, read-only.

| Device | Access | Update status | Back up (driver) | Install | Note |
|---|---|---|---|---|---|
| Firewall (pfSense) | admin interface or SSH, fixed commands | firmware and offered base version, plus package updates; without a driver this appears nowhere in HA (section 2, item 3) | read `config.xml`, check XML root | by button through `pfSense-upgrade`: the release of the configured branch or an add-on; another branch is switched in pfSense (ADR-0204, ADR-0205) | Versions on the device (at every change) are not stored off-site; the vendor's cloud backup is none (4.4: no vendor account) |
| Smart home gateway | web API, SSH | installed version, update channel, offered update | backup function of the interface (to be verified which way is the official one) | by button | – |
| NAS (Synology DSM) | DSM web API | the NAS's update check, also with major versions; whether it installs security hotfixes itself | export through `SYNO.Backup.Config.Backup` (4.1) | by button, later | If the vendor's download list for the model ends, no new major version comes any more; how long the last one still gets security updates is told by the vendor's support status |
| Mesh Wi-Fi | web login (SSH mostly off) | firmware per unit, the vendor's notice; whether a unit updates itself (mostly only the master) | settings file of the interface (to be verified) | report only (ADR-0092) | often **one admin session**: a query can kick an open session out of the browser → query rarely, sign out afterwards |
| Smart home server | web API with app token | installed version; whether it reports an offered update is to be verified (not every one does) | to be verified | report the version only, where it reports no offer | – |

## 6. Further device classes

| Device | Check | Update | Internet |
|---|---|---|---|
| Remote server management (BMC) | Redfish with a **read-only account** (the firmware inventory often needs an account); some BMCs check against a vendor repository themselves on request and name the matching updates without installing | by button from a **local repository at the proxy agent in the management network** (vendor catalog, signed) – BMC, BIOS, RAID controller, network cards | management network, way 1 from 4.6 |
| Printer | version through the device API (often readable without login); offered update and auto-update often only in the admin interface (to be verified) | by button, firmware file through the interface (to be verified) | If it is registered with the vendor's cloud service, it may update itself; better without internet, then way 1 from 4.6 |
| Consumer electronics with network update (e.g. AV receiver) | local API, often without login; a message "new firmware available" can date from the time before the device was cut off from the internet | by button, network update with short approval (way 2 from 4.6) | better without, then way 2 from 4.6 |
| Bridges | local API with its own key | – (later) | – |
| Switches | version often through SSH, but without comparison with the vendor | no | – |
| Devices whose firmware an HA integration already reports (cameras, ESPHome devices, speakers …) | – | leave to HA | – |
| Devices that the vendor updates through its cloud (household appliances, heating, TV boxes …) | – | no | – |

## 7. Security

- **Hub:** holds no credentials. If taken over, it can start checks and, where an instance's policy allows it, a
  firmware update – as with hosts. The threat model (architecture.md 5) has the line: "proxy agent taken over → can
  operate the devices whose credentials it holds and read their configuration backups". For the firewall that means
  starting its vendor's update where the instance allows install (ADR-0205); the request carries no command, and the
  root job checks it again.
- **Container:** only for this purpose; no SSH service, management through the hypervisor. Outbound only what the
  hypervisor's firewall allows (4.7): hub (8443), DNS, the registered devices on their ports, plus HTTP(S) to the
  internet for packages and vendor firmware.
- **Own credentials file and own state per instance,** readable only by root; the unit lets the instance write only into
  its own state directory (4.7). A separate user per instance is not built yet: An instance can also read the files of
  the others in the same container.
- **Own service accounts** on every device, never a personal account or one that another tool already uses. Read-only
  rights where only reporting happens – as far as the device knows them; some (mesh Wi-Fi, firewall interface) know
  only admin.
- **Credentials only in the instance's credentials file** (4.7), never in `agent.yaml`, logs, events or HA, never on the
  hub. Where the operator gets them from (secret store, by hand) is up to the operator; Vördr reads only the file.
- **Closed drivers:** fixed requests or commands; none of it comes from the hub.

## 8. Steps

1. Agent: `target:`, `config_backup:`, driver interface, instance units, codes. Hub: `config_backup: true` in
   `backup.guests`. Tests with recorded answers of the devices; mutation check. **Built.**
2. Set up the proxy agent container (hypervisor firewall, credentials files, service accounts on the devices; 4.7).
3. Driver per device class, each first report + back up; where a device reports no offered update, only the version.
   **Built for pfSense and Synology DSM.**
4. Proxy agent in a management network, driver for remote server management (report through a local vendor
   repository).
5. Install by button, per device class with backup before and verification after. Offline devices that can load only
   themselves, only with the short-term approval (4.6). **Built for pfSense** (ADR-0205).

## 9. Decided and open

Decided:

1. **Mesh Wi-Fi:** The master's self-update stays (ADR-0092). It brings the nodes along; security fixes thus arrive
   without effort. Vördr reports, backs up daily and shows a problem if a unit deviates or an offered update has been
   pending for 7 days.
2. **NAS:** Vördr reports what the NAS's update check offers, also major versions. If the hardware gets no newer one any
   more (vendor's download list for the model), it stays at its version with the vendor's security hotfixes (section 5).
3. **Offline devices:** ADR-0091; a printer that needs no internet belongs here.

Open:

1. **Service accounts per device class:** read-only account at the remote server management, service account at the NAS,
   SSH user with fixed command at the firewall, app token at the smart home server. Mesh Wi-Fi, some printers and
   gateways know only the one admin account; then the proxy agent holds its credentials, with the consequences from
   section 7.
