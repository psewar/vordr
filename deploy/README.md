# Setup

English · [Deutsch](README.de.md)

The hub and the agents run as systemd services. Both install scripts check everything before they change anything,
and leave an existing configuration in place or replace it only with an identical one: changing a local policy is a
decision, not a side effect of an update.

## Hub

Prerequisite: a TLS certificate for the name under which agents and Home Assistant reach the hub.

```bash
./build.sh                                               # dist/vordr-hub-linux-amd64
sudo deploy/install-hub.sh dist/vordr-hub-linux-amd64 hub.yaml
```

`install-hub.sh` creates the system user `vordr-hub` and uses `check-config` **as that user** to check that it can read
`hub.yaml`, the certificate and the key. Then the service starts; on first start it creates the hub key
(`/var/lib/vordr-hub/hub.key`, owned by `vordr-hub`). At the end the script shows the public key for `hub.public_key`
in every `agent.yaml`: the hybrid key and the Ed25519 key, either works; an agent that pins the Ed25519 key
learns the hybrid one at its first login. `vordr-hub key` never creates a key itself: a key created by root would belong to the wrong
user.

The hub reloads a renewed certificate by itself at the next connection setup; no restart needed.

The event log `events.jsonl` only grows unless `hub.yaml` has the section `event_log` (as `hub.example.yaml` does):
then the hub starts a new file at `max_size_mb` and keeps `keep` full ones (`events.jsonl.1` …). An existing hub keeps
its whole log until the section is added; `check-config` says which applies. Whatever copies `events.jsonl` elsewhere
copies the numbered files too.

`install-hub.sh` replaces a changed `hub.yaml` only with a reason: `--replace-config "<reason>"`. The old file stays
as `hub.yaml.bak-<time>`, the difference is shown and the reason is noted in the system log.

## Home Assistant

Install the integration through HACS (custom repository, type Integration; [ha/README.md](../ha/README.md)) or copy
`custom_components/vordr` to `/config/custom_components/vordr`, restart HA, add the integration "Vördr" (address
`wss://<hub>:8443/v1/ha`). It shows its fingerprint; approve it at the hub:

```bash
vordr-hub clients                                        # waiting and approved HA clients
vordr-hub approve-client <name> --fingerprint <fp>       # after comparing with what HA shows
```

The short way to an agent on a new Linux host (systemd, apt) then starts in Home Assistant: with role `admin`
(`vordr-hub client-role <name> --role admin`), a signed agent release on the hub (below, "Signing agent releases") and
the operator key entered in the integration's options (*Configure → Operator keys*), the button *Add host* on the
integration's page reaches the host once over SSH, checks the release and runs `vordr-agent install` there; nothing of
the SSH access is stored, and the host is not stored in Home Assistant either ([ha/README.md](../ha/README.md),
[ADR-0161](../docs/adr/0161-home-assistant-installs-the-agent-once-over-ssh-and-keeps-no-credentials.md),
[ADR-0185](../docs/adr/0185-the-agent-install-starts-from-an-add-host-button-and-stores-no-subentry.md)). The host
then waits for approval at the hub, as below.

Hosts are approved at the hub. To let Home Assistant approve them as well, set `ha_approves_hosts: true` in `hub.yaml`
(off by default; `check-config` names it) and give the client role `admin`: then *Add host* approves the new host in
the same dialog, with the fingerprint it read over the SSH connection whose host key the person confirmed, and the
repair of any other waiting host approves it with the fingerprint `vordr-agent identity` prints on that host.
Rejecting and forgetting hosts stay at the hub
([ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)).

## Agent

The short way needs only the binary for the host's architecture. Before it runs as root, compare its SHA-256 with the
one the release you signed names: `sha256sum vordr-agent-linux-<arch>` on the host, and the `sha256` of
`linux/<arch>` in `manifest.json` of that release on your machine (`release-<version>/manifest.json`, see "Signing
agent releases"). A binary that differs is not yours: do not run it. Then, on the host, as root:

```bash
sudo ./vordr-agent-linux-<arch> install --hub wss://hub.example.org:8443/v1/tunnel --hub-key "<vordr-hub key>" \
  --operator-key "<vordr-release public-key>"     # optional: self-update with releases signed by this key
```

`install` writes a minimal `/etc/vordr/agent.yaml`: the node (default: the host name, or `--node <name>`), the hub
and, with `--operator-key` (and `--backup-operator-key`), self-update. Everything else keeps the strict default: the
agent checks and reports, but installs no updates and never reboots until `agent.yaml` on the host allows it (the
keys are in `agent.example.yaml`). For a hub with a CA of its own: put the CA where only root may change it, e.g.
`sudo install -D -m 0644 hub-ca.pem /etc/vordr/hub-ca.pem`, and give `--ca-file /etc/vordr/hub-ca.pem`; the file
stays there. A CA file that others could change or remove (in a home folder, under `/tmp`) is refused with
`ca_file_unsafe`. Before it changes anything, `install` checks root, systemd, apt, the generated `agent.yaml` as
`check-config` does, an `agent.yaml` that is already installed (a different one only with
`--replace-config "<reason>"`) and whether this host reaches the hub. Then it installs with `install-agent.sh`, which
the binary carries ([ADR-0169](../docs/adr/0169-the-linux-agent-installs-itself-from-one-binary-and-one-command.md)),
from a private folder under `/run` and with a fixed environment. Exit 0 installed, 2 refused (nothing changed), 1
failed after the first change; the last line says the same for a program, e.g.
`result=installed node=web-01 fingerprint=<hex>` or `result=refused code=hub_unreachable stage=tls`. Ctrl-C or
SIGTERM ends it with `code=interrupted`, as refused or failed depending on whether the host had changed yet.

With an `agent.yaml` of your own, from the repository:

```bash
sudo deploy/install-agent.sh dist/vordr-agent-linux-<arch> agent.yaml
```

`install-agent.sh` first runs `check-config` and, with `vordr-agent hub-check`, checks whether this host reaches the
hub: name resolution, connection, TLS chain, tunnel, challenge, and whether the hub signs its challenge with
`hub.public_key` from `agent.yaml`. If a stage fails, nothing is installed; a wrong hub key is named as such, with the
next step: take the key from `vordr-hub key` on the hub. An older hub that does not sign its challenge passes, and
`hub-check` says that the key was not checked, unless this host has seen that hub sign before: then it is refused as
a downgrade (design 6.2). `hub-check` also shows whether the hub signs with its hybrid key, and which TLS key
exchange the connection used. Its exit codes are those of `install`. At the end both print the approval command for the
hub:

```bash
vordr-hub approve <node> --fingerprint <fp>              # at the hub, after comparing with the host
```

A Linux laptop or desktop that sleeps or is switched off is no `offline` problem
([ADR-0286](../docs/adr/0286-a-linux-host-announces-its-sleep-through-logind.md)): the agent tells the hub first. It
goes by `hostnamectl chassis`; a server or a virtual machine announces only its sleep, so that its power-off is still
reported. `journalctl -u vordr-agent` shows what is announced (`power: ...`). Where the kind of device is wrong,
`sudo hostnamectl set-chassis laptop` (or `server`) corrects it; restart the agent afterwards.

## Agent on Windows (Windows Update and winget)

A Windows PC reports the programs winget would update, and updates them at the press of a button (design 11.1).
Example `agent.yaml`:

```yaml
node: pc-a
hub: {url: "wss://hub.example.org:8443/v1/tunnel", public_key: "<vordr-hub key>"}
apps:
  - {id: firefox, name: Firefox, source: winget-package, package: Mozilla.Firefox}
install:
  allowed_scopes: [security, all, "app:firefox"]
  default_scope: all
  timeout_min: 60
```

After a run that changed something, the agent takes the next one only `install.min_interval_h` later (default 6). To
update programs one after the other, add `burst: 5`: five runs in a row, then one more every interval (at most 10,
[ADR-0230](../docs/adr/0230-several-installs-in-a-row-one-comes-back-per-interval.md)). Update the hub and the agent
before you add the key: an older agent refuses the file, and an older hub goes on counting the plain interval.

In a PowerShell **as Administrator**:

```powershell
.\vordr-agent-windows-amd64.exe check-config --config .\agent.yaml
.\vordr-agent-windows-amd64.exe check --config .\agent.yaml       # what Windows Update and winget offer, as JSON
.\vordr-agent-windows-amd64.exe install-service --config .\agent.yaml
```

`install-service` first checks `agent.yaml`, the folders the service reads, the hub and its key (as `install-agent.sh`
does) and an `agent.yaml` that is already installed; until then it changes nothing. A folder that is already there
(`%ProgramData%\vordr`, `state_dir`, `%ProgramFiles%\Vordr`) it takes over only if it belongs to SYSTEM or the
administrators and no other account may change it, anything in it or a folder above it. Otherwise it refuses with
`folder_not_safe` and names what it found: move that folder away and run `install-service` again, it creates the
folder itself; a file you moved in yourself goes back as a copy. Rights added by hand in `%ProgramData%\vordr` and
`state_dir` are removed at every `install-service`. After that it does everything else in one step:
binary to `%ProgramFiles%\Vordr`, `agent.yaml` to `%ProgramData%\vordr` (SYSTEM and Administrators only),
PowerShell 7 and the PowerShell module `Microsoft.WinGet.Client` for all users, service `vordr-agent` under
LocalSystem. The service needs PowerShell 7 because the module runs as LocalSystem only there; the Store version in
the user profile does not count, so `install-service` installs the MSI through winget. A different
`agent.yaml` that already lies there it replaces only with a reason, like `install-agent.sh`:
`install-service --config .\agent.yaml --replace-config "<reason>"`. The old file stays as
`agent.yaml.bak-<time>`, the difference is shown and the reason is noted in `agent.log`. If a step fails after the
service is stopped, the service runs again afterwards with the previous binary and `agent.yaml` (exit 3).
At the end it prints this PC's fingerprint and the command to approve it at the hub, as `install-agent.sh` does.
Remove with `vordr-agent uninstall-service`; identity and `agent.yaml` stay.

Self-update (ADR-0084): with `agent_update` in `agent.yaml` (as on Linux) the service fetches new versions through the
hub. For this, `install-service` puts `rollback.cmd` next to the binary and sets up service recovery: restart after
10 s and 1 min, on the third failure `rollback.cmd`. That puts the old binary back only while a self-update is open,
and starts the service again. A manual installation removes a leftover update marker, like `install-agent.sh`.
A self-update does not rewrite `rollback.cmd` and the recovery: only `install-service` does.

A program that must stay on its version, for example a backup client whose server is no longer updated, goes into
`install.hold` in `agent.yaml`, with the reason ([ADR-0229](../docs/adr/0229-a-winget-package-is-held-in-agent-yaml-and-shown-as-held.md)):

```yaml
install:
  hold:
    - {source: winget-package, package: Example.BackupClient, reason: "its server stays on 2.x"}
```

Then `check-config`, and restart the service `vordr-agent`. No install takes the package any more; it stays visible in
Home Assistant with the reason. `vordr-agent check` names an entry that matches no installed package in the fact
`winget_hold_not_installed`. `winget pin add` in your own shell does not do this: winget keeps pins per account, and the
service runs under LocalSystem. Such a pin still makes sense for your own `winget upgrade`, which does not know
`agent.yaml`.

Store packages (ADR-0275): Windows lets no service install an MSIX package, the format of the Microsoft Store. The agent
leaves such updates out and names them in the fact `winget_msix_not_by_service` (`vordr-agent check`). The store updates
them for each user, or `winget upgrade` in the user's own shell.

With `install.msix_in_user_session: true` in `agent.yaml` the service updates them itself, in the session of whoever is
signed in and with that user's rights (ADR-0276). While nobody is signed in, they wait. An open app may be closed by its
update. The fact `winget_user_session` says whether somebody was signed in and winget answered there.

Windows Update (ADR-0086): the agent also reports the software updates from Windows Update, without drivers, feature
updates, definition updates (Defender fetches those itself) and optional updates; security updates count as on Linux.
With `security`, the button installs only the security updates of Windows; with `all`, first Windows Update, then
winget; for this, `security` belongs in `allowed_scopes` as in the example. On Windows the agent installs nothing
automatically (it rejects `install.auto: hub`), and reboots stay manual. The automatic updates of Windows keep
running. `check` shows the status of the search in the facts `windows_update_*`.

Programs only (ADR-0227): where Windows' own updates come from somewhere else, for example a central patch management,
`programs` lets the button update every program winget would update and never touches Windows Update. The host still
reports its pending Windows updates.

```yaml
install:
  allowed_scopes: [programs]
  default_scope: programs
```

Unused .NET packages (ADR-0228): an update of .NET often leaves the older patch behind, and a scanner goes on reporting
it. With this switch a client can have the agent uninstall a .NET package that nothing on the host needs:

```yaml
remove:
  unused_dotnet: true
```

The agent checks right before and refuses when something needs it. It never restarts the host. Only the window, the
minimum interval and the burst of `install` hold for it, not `allowed_scopes`. Update the agent before you add the key:
an older one refuses the file. `vordr-agent check-config` says whether the switch is on; installing the same version
again is the way back.

Older copies of a program (ADR-0236): some installers put a new version beside the old one, and no update removes the
old copy. With this switch a client can have the agent uninstall it:

```yaml
remove:
  older_copies: true
```

The agent uninstalls only what Windows Installer installed for the whole machine, and only when that takes nothing the
newest version or another program has and nothing runs from it. Everything else stays a step on the host;
`vordr-hub show` and the clients name the reason, for example `other_account`: sign in with the account that installed
it and uninstall it there. Settings such as environment variables are not checked: look whether `PATH` or a script
still names the folder of the old version. The same window, interval and burst hold as above.

Older versions of a CI runner (ADR-0238): the Azure Pipelines agent and the GitHub Actions runner keep the version before
their last update beside the one they run, and with it the vulnerabilities of its files. With this switch a client can
have the agent take it away:

```yaml
remove:
  older_runner_versions: true
```

The agent takes away only a version older than the one `bin` and `externals` lead to, and only when nothing starts from
it or has its files open. It moves all its folders aside before it deletes them, or none. The runner's own update is not
asked: it still has to happen in the CI system. The same window, interval and burst hold as above.

After an update the runner's service itself still runs from the version before, until it restarts, and the removal is
refused with `rejected_in_use`. With a second switch the agent restarts that service first (ADR-0255):

```yaml
remove:
  older_runner_versions: true
  restart_runner_service: true
```

It restarts only the service of this runner, only when that service holds the version, and not while the runner works on
a job. An agent from before this switch refuses an `agent.yaml` that has it: update the agent first.

## Which containers and services run (ADR-0288)

Off by default. In `agent.yaml`, Linux:

```yaml
software:
  containers: true
  services: [shop, 'worker@*']
```

On Windows there are only services, by their name or display name: `services: ['Example Shop*']`. Name your own; an entry
of `*` alone is refused. The hub gets names, images, states and health, never an environment, a command line, mounts or
ports. `vordr-agent software` prints at once what is reported, `vordr-agent check-config` checks the section. Then restart
the service.

With `problem: true` something that should run and does not is a problem of the host as well, with a repair in Home
Assistant. On a host of the first ring it holds back the automatic installs of the later rings until it runs again.

Update the hub, the integration and the agent before you add the section: an older agent refuses the file, and an older
hub gets no list.

## Free space and watched folders (ADR-0237)

Every agent reports the free space of the host's own volumes after each check, without an entry: `/` and `/boot`, on
Windows every local fixed drive with a letter. Folders that may grow without end, and further volumes, go into
`agent.yaml`. Windows:

```yaml
storage:
  folders:
    - {id: iis-logs, name: IIS logs, path: 'C:\inetpub\logs\LogFiles', files: 'u_ex*.log', max_mb: 1024, older_than_days: 7}
    - {id: temp, name: Windows Temp, path: 'C:\Windows\Temp', max_mb: 5120, older_than_days: 30}
```

Linux:

```yaml
storage:
  volumes:
    - {id: data, path: /srv, low_mb: 20480}
  folders:
    - {id: web-logs, name: Web server logs, path: /var/log/nginx, files: '*.log*', max_mb: 1024, older_than_days: 7}
```

`vordr-agent storage` prints at once what is measured and names the largest subfolders; `vordr-agent check-config` refuses
an entry that could not be measured, such as a folder on a network drive or `/tmp`, of which the service has its own.
Then restart the service. The reading deletes nothing; its pattern and age are there so that the repair in Home
Assistant can say whether deleting the old files would be enough.

Update the hub, the integration and the agent before you add the section: an older agent refuses the file, and an older
hub gets no readings.

### Deleting old files by button (ADR-0248)

On Windows a folder's entry can allow a client to delete its old files: those that match `files` and are older than
`older_than_days`. Folders stay.

```yaml
storage:
  folders:
    - {id: iis-logs, name: IIS logs, path: 'C:\inetpub\logs\LogFiles', files: 'u_ex*.log', max_mb: 1024, older_than_days: 30, remove_old: true}
```

- Choose the age so that what is older may go without asking: a client cannot lower it.
- The agent needs an administrator's rights; without them it logs that deleting is off, and the hub offers nothing.
- The hub offers command `remove_old_files:<id>` while the last reading counts old files. It runs in the install window,
  or outside it with a reason; it does not wait for the minimum interval and needs no backup.
- The result counts what was deleted and what stayed (a log the server still has open, for example). The run's log in
  `<state_dir>\runs\<job id>.log` names the deleted files; they never leave the host.

Update the agent before you add `remove_old`: an older agent refuses the file.

### Deleting old files every day (ADR-0250)

For a folder that grows every day, such as the logs an application writes per day, the hub can start the same run
itself. `auto_remove` needs `remove_old` and an `install.window`:

```yaml
storage:
  folders:
    - {id: app-logs, name: App logs, path: 'D:\Logs', files: '*.log', max_mb: 4096, older_than_days: 14, remove_old: true, auto_remove: true}
```

- The hub starts it once a day in the install window the agent announces, while the last reading counts old files
  there. The run shows `by: auto` and ends like a button run.
- Choose `max_mb` so that `older_than_days` of files fit: then the folder stays below its limit, and the monitoring
  reports nothing. A window on one day of the week deletes once a week.
- With an `install.window` the install and delete buttons also hold it; outside it the hub gives the button's reason.
  Without a window `check-config` refuses `auto_remove`.
- Nothing is deleted while the hub is down. A host whose window the hub cannot read (no or an unknown time zone) is
  logged once as `auto_remove_unavailable`.

Update the agent before you add `auto_remove`, as for `remove_old`.

## Proxy agent for appliances (ADR-0089)

A device without its own agent (NAS, firewall, …) gets an **instance** of the agent in the proxy agent's container,
one per device: systemd template `vordr-agent@<device>`, policy `/etc/vordr/targets/<device>.yaml`, credentials file
`/etc/vordr/targets/<device>.cred` (`KEY=value`, 0600), state `/var/lib/vordr/<device>` (identity, journal,
configuration backups). The node name is the device's.

```yaml
node: nas-a
state_dir: /var/lib/vordr/nas-a
hub: {url: "wss://hub.example.org:8443/v1/tunnel", public_key: "<vordr-hub key>"}
target:
  driver: synology-dsm
  address: https://192.0.2.10:5001
  server_name: nas-a.example.org            # or fingerprint: <sha256 of the leaf>
  credentials: /etc/vordr/targets/nas-a.cred
config_backup: {keep: 30, max_age_h: 26}
```

```bash
sudo install -m 0644 deploy/systemd/vordr-agent@.service /etc/systemd/system/
vordr-agent check-config --config /etc/vordr/targets/nas-a.yaml
sudo systemctl daemon-reload && sudo systemctl enable --now vordr-agent@nas-a
vordr-agent identity --config /etc/vordr/targets/nas-a.yaml       # fingerprint for vordr-hub approve
```

In target mode `check-config` rejects everything that would mean the container instead of the device: install,
reboot, self-update (but for an agent in a container on its NAS, below), apps, packages and health checks other than http. All instances share the container's binary:
the container's ordinary agent updates it (`vordr-agent.service` with `agent_update`, set up with `install-agent.sh`)
by self-update, and after its confirmation it restarts the running instances. `install-agent.sh` does the same when it
replaces the binary by hand: it first checks each running instance's policy with the new binary, and it restarts the
instances once the new agent stays up
(design [proxy agent 4.3](../design/proxy-agent.md#43-self-update-of-the-instances)).

### Agent in a container on a NAS (ADR-0271)

A NAS with DSM gets an agent of its own in a container on the NAS, without an account and without its password
([ADR-0271](../docs/adr/0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md)). It reads what
DSM's own jobs write, from folders mounted read-only; the images of the containers come through an allowlist proxy
([ADR-0272](../docs/adr/0272-container-images-through-an-allowlist-proxy-read-from-the-list-alone.md)), and the agent
updates itself under `vordr-agent supervise`
([ADR-0273](../docs/adr/0273-an-agent-in-a-container-updates-itself-under-a-supervisor.md)). Everything is in
`deploy/nas/`.

1. On the NAS, a folder for the project (e.g. `/volume1/docker/vordr`) with `compose.yaml`, `haproxy.cfg` and
   `agent.yaml` (from `agent.yaml.example`: node, hub, operator key). An empty folder on each volume whose free space
   is to be reported (`/volume1/vordr`), and a line for it in `compose.yaml` and `storage.volumes`.
2. The image, from the binary of a signed release for the NAS's architecture, in a folder of its own:

   ```bash
   docker build --build-arg BINARY=vordr-agent-linux-amd64 -f deploy/nas/Dockerfile -t vordr-agent-nas <folder>
   ```

   Built elsewhere, it goes to the NAS with `docker save` and `docker load`. It is needed once: the agent updates
   itself in its state volume, and a newer image only brings a new supervisor.
3. Check the configuration and start, in the project's folder, as root on the NAS:

   ```bash
   docker compose run --rm --entrypoint /usr/local/bin/vordr-agent agent check-config
   docker compose up -d
   docker compose logs agent        # "placed <version>", then the fingerprint for vordr-hub approve
   ```

The containers have no capability, no published port and a read-only root; only the proxy holds the engine's socket,
on a network with the agent alone. `check-config` refuses for this driver what would change the NAS or read beyond
these files: install, reboot, configuration backup, an address or credentials, apps, health checks other than http,
image installs. What the files give and what they do not: design
[proxy agent](../design/proxy-agent.md#41-agentyaml-of-an-instance).

## Signing agent releases

Agents update themselves only with a release signed by the operator key from their own `agent.yaml`
([ADR-0032](../docs/adr/0032-self-update-signed-by-operator.md),
[ADR-0139](../docs/adr/0139-the-release-signer-is-part-of-the-repository.md)). Signing happens on the operator's
machine, never on the hub:

```bash
vordr-release keygen operator.key                   # once: create the key (0600), shows the public key
vordr-release public-key operator.key               # -> agent_update.public_key in agent.yaml and hub.yaml
                                                    #    (hybrid; --ed25519 prints the Ed25519 key alone)
./build.sh 1.2.3                                    # binaries with exactly this version
vordr-release sign operator.key 1.2.3 dist release-1.2.3   # binaries, manifest.sig, manifest.hybrid.sig,
                                                           # manifest.hybrid.key, manifest.json
```

Copy the contents of `release-1.2.3` to `<state_dir>/agent` of the hub, `manifest.json` last. A backup of the key
belongs stored separately from the hub; a replacement key (`backup_public_key`) separately from the main key
([ADR-0035](../docs/adr/0035-backup-operator-key.md)). An existing key is never replaced.

The key is hybrid, Ed25519 and ML-DSA-65, derived from the same key file; a key file from before keeps its Ed25519
key. `agent_update.public_key` may hold either form. An agent that pins the Ed25519 key learns the hybrid key from
the first release that carries it and from then on takes only releases with `manifest.hybrid.sig`; so sign every
release with a `vordr-release` that writes it ([ADR-0225](../docs/adr/0225-the-move-to-hybrid-keys-learns-once-then-requires.md)).

## Isolation of the services

| Service | User | Isolation | `systemd-analyze security` |
|---|---|---|---|
| `vordr-hub` | `vordr-hub` | no capabilities, system read-only, only its own state and runtime directory, system calls limited to `@system-service` | 1.3 OK |
| `vordr-agent` | root | only what never disturbs a package run (own `/tmp`, address families, realtime, architecture) | 8.5 – deliberate |
| `vordr-agent@<device>` | root without capabilities | system read-only, no `/home`, only its own state directory, no devices, no W^X break, no new privileges | 3.7 OK |

The proxy agent instance installs nothing on its container; it talks only to its device and the hub. So the tight
isolation applies to it, which would break package runs for the host agent.

The agent runs as root because apt needs it: it installs packages and, on self-update, replaces itself.
`ProtectSystem`, `ProtectHome` or `ProtectKernelModules` would break package installations: maintainer scripts write
to `/usr`, `/etc`, `/home` and `/usr/lib/modules`. Its limits are the local policy and the closed set of verbs, not
the sandbox.

## Commands from Home Assistant

Commands come only over the authenticated connection of an approved HA client. The hub checks them against the host's
verbs and policy before it signs them, and the agent checks every job once more. A client cannot change anything in
the hosts' policies, and it approves a waiting host only where `hub.yaml` sets `ha_approves_hosts` and it has role
`admin`, with the fingerprint the hub holds; it never rejects or forgets a host
([ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)).
`vordr-hub reject-client` / `forget-client` revoke it and cut its connection immediately.
