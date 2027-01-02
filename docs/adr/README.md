# Architecture Decision Records

Why Vördr is built the way it is. The design documents in `design/` describe *how* it works; the ADRs here say *why*.
Format: [MADR 4.0](https://adr.github.io/madr/), in English.

## Rules

- One decision per ADR: `docs/adr/NNNN-title-in-kebab-case.md`, numbered from `0001` without gaps.
- Front matter: `status`, `date` (the day of the decision), `decision-makers`.
- Status: `proposed` → `accepted` or `rejected`; later `deprecated` or `superseded by ADR-NNNN`.
- Accepted ADRs are not rewritten. A changed decision gets a new ADR that supersedes the old one; the old one only
  changes its status. Both link to each other. Typos and links may be fixed, and site details redacted
  ([ADR-0099](0099-the-repository-is-site-neutral-checked-by-the-build.md)): the decision and its reasons stay.
- The ADR comes in the same PR as the change, or before it as `proposed`. The PR description names it.
- ADRs 0001–0063 were backfilled on 2026-10-30 from the design documents, the history of pull requests and the
  operator's notes. Each says when it was decided and from which source.
- ADRs 0064–0071 came with the pip/npm package work, first in German under other numbers; they were renumbered,
  translated to English and set to `accepted` with their merge; each says so at the end.
- A decision about one site's own operation carries `scope: site` in its front matter and is published only as a stub
  ([ADR-0133](0133-site-decisions-stay-with-the-site.md)).

## Numbers on branches

A branch that adds ADRs takes the next free numbers of `main`. If two branches are open at the same time, the one that
is merged later renumbers its ADRs to the next free numbers before its merge: file names, this index, cross-links and
`superseded by` lines. Placeholder numbers (for example `01xx`) never reach `main`.

## Index

Generated from the files by `python3 docs/adr/check_index.py --write`. `build.sh` runs the same script without
`--write` and stops when the index, the numbers, the front matter or a supersede link is off
([ADR-0072](0072-decisions-as-adrs-checked-by-the-build.md)).

<!-- adr-index:begin -->
| ADR | Title | Status | Date |
|---|---|---|---|
| [0001](0001-own-agent-instead-of-patchmon.md) | Own update agent instead of PatchMon | accepted | 2026-10-28 |
| [0002](0002-own-project-following-an-earlier-agent.md) | Own project following the pattern of an earlier agent | accepted | 2026-10-28 |
| [0003](0003-go.md) | Go for agent and hub | accepted | 2026-10-28 |
| [0004](0004-name-vordr.md) | The name Vördr | accepted | 2026-10-28 |
| [0005](0005-closed-verbs-without-shell.md) | Closed set of verbs, no shell | accepted | 2026-10-28 |
| [0006](0006-local-policy-decides.md) | The local policy on the host has the last word | superseded by ADR-0087 | 2026-10-28 |
| [0007](0007-fixed-codes-instead-of-error-texts.md) | Fixed codes instead of error texts | accepted | 2026-10-28 |
| [0008](0008-hub-writes-ha-texts.md) | The hub writes the texts for Home Assistant, in German | superseded by ADR-0027 | 2026-10-28 |
| [0009](0009-ha-via-mqtt-discovery.md) | Home Assistant via MQTT discovery from the hub, agents without MQTT | superseded by ADR-0023 | 2026-10-28 |
| [0010](0010-administration-only-local.md) | Administration and approval only locally at the hub | superseded by ADR-0192 | 2026-10-28 |
| [0011](0011-state-in-files.md) | Hub state in files, no database | accepted | 2026-10-28 |
| [0012](0012-copy-parts-of-the-earlier-agent.md) | Copy parts of the earlier agent instead of a shared library | accepted | 2026-10-28 |
| [0013](0013-scope-limits.md) | Scope limits: what Vördr does not do, and who gets no agent | accepted | 2026-10-28 |
| [0014](0014-stale-after-seven-days.md) | "Stale" as a catch-all state after 7 days | accepted | 2026-10-28 |
| [0015](0015-windows-service-localsystem.md) | Windows agent as a service under LocalSystem | accepted | 2026-10-28 |
| [0016](0016-site-decision.md) | A decision about the operation of one site | accepted | 2026-10-28 |
| [0017](0017-entity-ids-with-prefix.md) | Entity IDs with the prefix `vordr_`, unchanged across every rebuild | accepted | 2026-10-28 |
| [0018](0018-agent-root-hub-own-user.md) | Agent as root, hub as its own user with tight sandboxing | accepted | 2026-10-28 |
| [0019](0019-site-decision.md) | A decision about the operation of one site | superseded by ADR-0054 | 2026-10-28 |
| [0020](0020-certificate-from-lets-encrypt.md) | TLS certificate of the hub from Let's Encrypt, not from an internal PKI | accepted | 2026-10-28 |
| [0021](0021-device-name-vordr-node.md) | Device name `Vördr <node>` | accepted | 2026-10-29 |
| [0022](0022-hub-stays-own-service.md) | The hub stays a service of its own and keeps the signing key | accepted | 2026-10-29 |
| [0023](0023-own-ha-integration.md) | Own HA integration as an approved client over `/v1/ha` instead of MQTT | accepted | 2026-10-29 |
| [0024](0024-repair-issues.md) | One repair issue per host problem | accepted | 2026-10-29 |
| [0025](0025-distribution-via-deploy-tool.md) | Ship the integration with a deploy tool, not via HACS | superseded by ADR-0136 | 2026-10-29 |
| [0026](0026-remove-mqtt.md) | Remove MQTT from the code after the switch | accepted | 2026-10-29 |
| [0027](0027-protocol-2-codes-and-translations.md) | Protocol 2: the hub sends codes, the integration writes the texts | accepted | 2026-10-29 |
| [0028](0028-site-decision.md) | A decision about the operation of one site | accepted | 2026-10-29 |
| [0029](0029-runs-survive-disconnects.md) | A run does not belong to its connection, and dpkg is never stopped halfway | accepted | 2026-10-29 |
| [0030](0030-backup-required.md) | A fresh backup before every install, checked at the hub | accepted | 2026-10-29 |
| [0031](0031-install-mode-full-upgrade.md) | `install.mode`: `full-upgrade` selectable per host, not the default | superseded by ADR-0076 | 2026-10-29 |
| [0032](0032-self-update-signed-by-operator.md) | Self-update: signed by the operator, distributed by the hub, in rings | accepted | 2026-10-29 |
| [0033](0033-one-host-as-the-canary.md) | One host as the canary | superseded by ADR-0058 | 2026-10-29 |
| [0034](0034-only-newer-releases.md) | Agents only take newer releases | accepted | 2026-10-29 |
| [0035](0035-backup-operator-key.md) | Backup operator key, secret part only with the operator | accepted | 2026-10-29 |
| [0036](0036-automatic-install-in-rings.md) | The hub starts installs by itself, in rings | accepted | 2026-10-29 |
| [0037](0037-auto-install-uses-default-scope.md) | Automatic runs use `default_scope` | superseded by ADR-0059 | 2026-10-29 |
| [0038](0038-health-checks-after-install.md) | Health checks after an install (`health:`), result `failed_health` | accepted | 2026-10-29 |
| [0039](0039-ha-client-roles.md) | Roles for Home Assistant clients: observe, operate, admin | accepted | 2026-10-29 |
| [0040](0040-brand-rune-shield.md) | Brand: the rune shield with Algiz | accepted | 2026-10-29 |
| [0041](0041-reboot-with-window-and-proof.md) | Reboot on request, only inside the window, with proof | superseded by ADR-0087 | 2026-10-29 |
| [0042](0042-replaced-packages-are-no-removal.md) | A package the run replaces is no removal | superseded by ADR-0146 | 2026-10-29 |
| [0043](0043-queue-per-host.md) | Commands for a busy host wait in a queue at the hub | accepted | 2026-10-29 |
| [0044](0044-same-command-joins-running-run.md) | The same command as the running run joins it instead of waiting | accepted | 2026-10-29 |
| [0045](0045-site-decision.md) | A decision about the operation of one site | accepted | 2026-10-29 |
| [0046](0046-site-decision.md) | A decision about the operation of one site | superseded by ADR-0078 | 2026-10-29 |
| [0047](0047-site-decision.md) | A decision about the operation of one site | accepted | 2026-10-29 |
| [0048](0048-winget-before-windows-update.md) | On Windows, winget first; Windows Update later | accepted | 2026-10-29 |
| [0049](0049-site-decision.md) | A decision about the operation of one site | accepted | 2026-10-30 |
| [0050](0050-winget-via-powershell-module.md) | winget through Microsoft's PowerShell module, not the CLI table | accepted | 2026-10-30 |
| [0051](0051-sleep-is-no-outage.md) | Sleep is no outage: a PC announces sleep and shutdown | accepted | 2026-10-30 |
| [0052](0052-major-version-jumps.md) | Mark major version jumps from winget in Home Assistant | accepted | 2026-10-30 |
| [0053](0053-powershell-7-for-the-service.md) | PowerShell 7 for the Windows service | accepted | 2026-10-30 |
| [0054](0054-hub-in-own-container.md) | The hub in a container of its own | accepted | 2026-10-30 |
| [0055](0055-files-copied-no-secret-access.md) | Certificate and PBS token are copied in; the hub container has no secret access | accepted | 2026-10-30 |
| [0056](0056-firewall-8443.md) | Port 8443 of the hub only for known senders | accepted | 2026-10-30 |
| [0057](0057-site-decision.md) | A decision about the operation of one site | accepted | 2026-10-30 |
| [0058](0058-site-decision.md) | A decision about the operation of one site | superseded by ADR-0080 | 2026-10-30 |
| [0059](0059-own-auto-scope.md) | Automatic runs have their own scope (`install.auto_scope`) | accepted | 2026-10-30 |
| [0060](0060-event-log-off-host.md) | The event log also leaves the hub: file copy and syslog | accepted | 2026-10-30 |
| [0061](0061-restart-containers-after-install.md) | The agent starts containers again after an install | accepted | 2026-10-30 |
| [0062](0062-docker-live-restore.md) | Docker `live-restore` to keep containers running during Docker updates | rejected | 2026-10-30 |
| [0063](0063-winget-skip-unknown-versions.md) | winget: leave out packages with an unknown installed version | accepted | 2026-10-30 |
| [0064](0064-osv-data-local-at-the-hub.md) | OSV data held locally at the hub instead of querying api.osv.dev | accepted | 2026-10-30 |
| [0065](0065-scope-of-package-locations.md) | Scope of package locations: global, Node-RED, projects and venvs; containers later | accepted | 2026-10-30 |
| [0066](0066-inventory-from-metadata.md) | Read the inventory from metadata, start no package manager | accepted | 2026-10-30 |
| [0067](0067-hub-announces-features.md) | New message types only after a feature the hub announces | accepted | 2026-10-30 |
| [0068](0068-minimum-age-for-target-versions.md) | Minimum age for the target versions of pip and npm updates | accepted | 2026-10-30 |
| [0069](0069-package-updates-by-button-only.md) | pip and npm updates only by button, never automatically | accepted | 2026-10-30 |
| [0070](0070-hub-vets-and-signs-the-update-plan.md) | The hub vets the whole update plan and signs its answer | accepted | 2026-10-30 |
| [0071](0071-no-code-during-install.md) | No code during install: npm without scripts, pip wheels only | accepted | 2026-10-30 |
| [0072](0072-decisions-as-adrs-checked-by-the-build.md) | Decisions as ADRs in English, with the index checked by the build | accepted | 2026-10-30 |
| [0073](0073-soft-memory-limit-for-the-hub.md) | Soft memory limit for the hub (GOMEMLIMIT), no hard cap | accepted | 2026-10-30 |
| [0074](0074-refuse-auto-local-until-built.md) | `install.auto: local` is refused until it is built | accepted | 2026-10-30 |
| [0075](0075-display-names-follow-system-language.md) | Display names follow Home Assistant's system language | accepted | 2026-10-30 |
| [0076](0076-full-upgrade-by-default.md) | `full-upgrade` is the default for scope `all` | accepted | 2026-10-30 |
| [0077](0077-hold-docker-packages.md) | Hold Docker packages back during updates | rejected | 2026-10-30 |
| [0078](0078-site-decision.md) | A decision about the operation of one site | accepted | 2026-10-30 |
| [0079](0079-detect-packages-in-msix-app-containers.md) | Detect pip and npm packages inside MSIX app containers | accepted | 2026-10-30 |
| [0080](0080-security-updates-everywhere-unattended-upgrades-off.md) | Automatic security updates on every Linux host, unattended-upgrades off | superseded by ADR-0088 | 2026-10-30 |
| [0081](0081-container-images-own-source.md) | Container images: Vördr's own source, updates2mqtt rejected | accepted | 2026-10-30 |
| [0082](0082-repo-stays-private-for-now.md) | The repo stays private for now; publishing needs testing and a review first | accepted | 2026-10-30 |
| [0083](0083-snapshot-before-install.md) | A snapshot of the guest before every install | rejected | 2026-10-30 |
| [0084](0084-windows-self-update-without-code-signing.md) | Self-update on Windows, without code signing | accepted | 2026-10-30 |
| [0085](0085-keep-osv-data-when-a-dump-is-implausible.md) | Keep the OSV data when a new dump is empty or far smaller | accepted | 2026-10-30 |
| [0086](0086-windows-update-source.md) | Windows Update as a source on Windows, installed by button together with winget | accepted | 2026-10-30 |
| [0087](0087-runs-outside-the-window-with-a-reason.md) | A person may start a run outside the window, with a reason | superseded by ADR-0109 | 2026-10-30 |
| [0088](0088-hypervisor-updates-by-button-only.md) | The hypervisor gets updates by button only, and never a reboot through Vördr | superseded by ADR-0108 | 2026-10-30 |
| [0089](0089-appliances-through-a-proxy-agent.md) | Appliances through a proxy agent, not through the hub | accepted | 2026-10-30 |
| [0090](0090-appliance-installs-need-a-fresh-config-backup.md) | Appliance installs need a fresh configuration backup, taken and checked by the proxy | accepted | 2026-10-30 |
| [0091](0091-firmware-for-devices-without-internet.md) | Firmware for devices without internet: the proxy fetches it, otherwise a short, narrow opening | accepted | 2026-10-30 |
| [0092](0092-mesh-keeps-its-vendor-self-update.md) | A mesh Wi-Fi keeps its vendor self-update; Vördr reports and backs up | accepted | 2026-10-30 |
| [0093](0093-firewall-command-unprivileged-root-job-works-a-checked-queue.md) | The firewall command stays unprivileged; a root job works a checked queue | accepted | 2026-10-31 |
| [0094](0094-ssh-drivers-use-the-system-openssh-client.md) | SSH drivers use the system's OpenSSH client with a pinned host key | accepted | 2026-10-31 |
| [0095](0095-install-mode-fact-reports-the-mode-the-host-runs.md) | The fact `install_mode` reports the mode the host runs | accepted | 2026-10-31 |
| [0096](0096-fresh-backup-right-before-the-install.md) | A fresh backup right before every install of a hypervisor guest, made by the hypervisor's agent | accepted | 2026-10-31 |
| [0097](0097-synology-active-backup-for-business-for-backups-before-installs.md) | Synology Active Backup for Business for the backup before installs | rejected | 2026-10-31 |
| [0098](0098-update-guard-rolls-back-a-hung-new-agent.md) | An update guard outside the new binary rolls back a new agent that hangs | accepted | 2026-10-31 |
| [0099](0099-the-repository-is-site-neutral-checked-by-the-build.md) | The repository is site-neutral, checked by the build | accepted | 2026-11-01 |
| [0100](0100-publish-as-a-new-repository-with-one-start-commit.md) | Publish as a new repository with one start commit | accepted | 2026-11-01 |
| [0101](0101-package-lists-stay-out-of-the-recorder.md) | Package lists stay in the state but out of the recorder | accepted | 2026-11-02 |
| [0102](0102-offer-an-agent-release-only-where-it-has-a-binary.md) | Offer an agent release only to hosts it has a binary for | accepted | 2026-11-02 |
| [0103](0103-windows-service-restarts-cleanly-after-a-self-update.md) | The Windows service stops cleanly after a self-update, and the update guard starts it again | accepted | 2026-11-02 |
| [0104](0104-refresh-indirect-dependencies-within-their-ranges.md) | Refresh indirect dependencies with findings within the ranges their dependents allow | accepted | 2026-11-02 |
| [0105](0105-global-npm-plan-leaves-out-what-is-installed.md) | The plan of a global npm update leaves out versions the location already has | accepted | 2026-11-03 |
| [0106](0106-update-entity-on-only-when-vordr-would-install.md) | An update entity is on only when Vördr would install something | accepted | 2026-11-04 |
| [0107](0107-ring-delay-per-update-ended-by-a-clean-canary-run.md) | The ring delay counts per update, and a clean canary run ends it | accepted | 2026-11-04 |
| [0108](0108-automatic-installs-take-every-update-on-linux-guests.md) | Automatic installs take every pending update on Linux guests, not only security updates | accepted | 2026-11-04 |
| [0109](0109-the-install-button-installs-at-once.md) | The install button in Home Assistant installs at once, also outside the window | accepted | 2026-11-04 |
| [0110](0110-the-hub-checks-the-minimum-interval-before-the-backup.md) | The hub checks the minimum interval before it has a guest backed up | accepted | 2026-11-04 |
| [0111](0111-shorter-minimum-age-for-security-fixes.md) | A shorter minimum age for releases that fix a known vulnerability | accepted | 2026-11-04 |
| [0112](0112-windows-time-zone-through-the-cldr-table.md) | The Windows agent reports its time zone through the CLDR table | accepted | 2026-11-05 |
| [0113](0113-report-outdated-container-images.md) | Report outdated container images: same tag rebuilt, or a newer tag of the same form | accepted | 2026-11-05 |
| [0114](0114-agent-names-its-run-and-the-hub-acknowledges-results.md) | The agent names its running job in the hello, and the hub acknowledges final results | accepted | 2026-11-05 |
| [0115](0115-recognize-images-compose-built-on-the-host.md) | Recognize images Compose built on the host | accepted | 2026-11-05 |
| [0116](0116-security-runs-stay-within-security-archives-and-the-release.md) | Security runs stay within the security archives and the host's release | accepted | 2026-11-05 |
| [0117](0117-compare-pinned-images-under-their-tag.md) | Compare pinned images under their tag | accepted | 2026-11-05 |
| [0118](0118-a-canary-run-meets-only-what-it-installed.md) | A canary run meets only what it installed | accepted | 2026-11-05 |
| [0119](0119-update-container-images-by-button.md) | Update container images by button | accepted | 2026-11-05 |
| [0120](0120-known-vulnerabilities-inside-container-images.md) | Known vulnerabilities inside container images | accepted | 2026-11-05 |
| [0121](0121-read-tag-lists-of-up-to-60000-tags.md) | Read tag lists of up to 60000 tags | accepted | 2026-11-06 |
| [0122](0122-kernel-advisories-in-images-do-not-count.md) | The kernel's advisories in images do not count | accepted | 2026-11-06 |
| [0123](0123-stopped-containers-of-the-project-do-not-share-the-tag.md) | Stopped containers of the same Compose project do not share the tag | accepted | 2026-11-06 |
| [0124](0124-a-failed-system-install-stays-until-one-goes-through.md) | A failed system install stays until one goes through | accepted | 2026-11-06 |
| [0125](0125-bring-back-containers-after-an-interrupted-run.md) | Bring back containers after an interrupted run | accepted | 2026-11-06 |
| [0126](0126-say-why-an-image-comparison-got-no-answer.md) | Say why an image comparison got no answer | accepted | 2026-11-06 |
| [0127](0127-count-only-what-the-upgrade-mode-installs.md) | Count only what the upgrade mode installs | accepted | 2026-11-06 |
| [0128](0128-check-npm-tarball-origins-and-let-npm-12-fetch-them.md) | Check npm tarball origins and let npm 12 fetch them | accepted | 2026-11-06 |
| [0129](0129-findings-say-where-their-fix-is.md) | Findings say where their fix is | accepted | 2026-11-06 |
| [0130](0130-image-entity-needs-attention-only-with-a-newer-image.md) | The image entity needs attention only when a newer image exists | accepted | 2026-11-07 |
| [0131](0131-name-the-newest-tag-of-the-running-major-version.md) | Name the newest tag of the running major version beside a new one | accepted | 2026-11-07 |
| [0132](0132-a-needed-reboot-is-a-repair-from-the-first-report.md) | A needed reboot is a repair from the first report | accepted | 2026-11-08 |
| [0133](0133-site-decisions-stay-with-the-site.md) | Decisions about one site's operation stay with that site; the public tree carries a stub | accepted | 2026-11-11 |
| [0134](0134-the-neutral-check-also-stops-operations-wording.md) | The neutral check also stops the wording of an operations log | accepted | 2026-11-11 |
| [0135](0135-mit-license.md) | MIT license | accepted | 2026-11-11 |
| [0136](0136-integration-via-hacs-as-a-zip-release.md) | The integration ships through HACS as a zip release of the public repository | superseded by ADR-0144 | 2026-11-11 |
| [0137](0137-checks-run-in-github-actions.md) | The checks run in GitHub Actions on the public repository | accepted | 2026-11-11 |
| [0138](0138-vulnerabilities-are-reported-privately-on-github.md) | Vulnerabilities are reported privately through GitHub | accepted | 2026-11-11 |
| [0139](0139-the-release-signer-is-part-of-the-repository.md) | The release signer is part of the repository | accepted | 2026-11-11 |
| [0140](0140-work-stays-private-the-public-repository-gets-snapshots.md) | Work stays in the private repository; the public one gets checked snapshots | accepted | 2026-11-11 |
| [0141](0141-readme-in-english-with-a-german-version.md) | The README is English, with a German version beside it | superseded by ADR-0143 | 2026-11-11 |
| [0142](0142-the-hub-waits-for-its-sessions-work-when-it-stops.md) | The hub waits for its sessions' work when it stops | accepted | 2026-11-11 |
| [0143](0143-every-document-in-english-and-german.md) | Every document exists in English and German | accepted | 2026-11-11 |
| [0144](0144-the-integration-lives-at-the-repository-root.md) | The integration lives at the repository root, where HACS looks for it | accepted | 2026-11-11 |
| [0145](0145-the-integrations-own-texts-live-in-the-common-section.md) | The integration's own texts live in the `common` section, and its translations pass hassfest | accepted | 2026-11-11 |
| [0146](0146-an-old-library-the-run-supersedes-is-no-removal.md) | An old library the run supersedes is no removal | accepted | 2026-11-11 |
| [0147](0147-a-backup-waits-for-a-hypervisor-busy-with-a-check-of-its-own.md) | A backup waits for a hypervisor busy with a check of its own | accepted | 2026-11-11 |
| [0148](0148-a-kept-failed-install-is-a-repair-that-installs-again.md) | A kept failed install is a repair that installs again | accepted | 2026-11-11 |
| [0149](0149-any-backup-system-plugs-in-through-a-status-contract-and-a-backup-command.md) | Any backup system plugs in through a read-only status contract and a backup command | proposed | 2026-11-11 |
| [0150](0150-the-image-entity-is-on-only-when-its-install-button-would-take-something.md) | The image entity is on only when its install button would take something | accepted | 2026-11-13 |
| [0151](0151-an-installer-that-does-not-match-its-hash-gets-its-own-result-code.md) | An installer that does not match its hash gets its own result code | accepted | 2026-11-15 |
| [0152](0152-the-hash-mismatch-next-step-does-not-recommend-a-winget-pin.md) | The hash mismatch next step does not recommend a winget pin | accepted | 2026-11-15 |
| [0153](0153-a-reboot-that-did-not-take-holds-further-reboots-until-the-host-boots-another-way.md) | A reboot that did not take holds further reboots until the host boots another way | accepted | 2026-11-16 |
| [0154](0154-a-host-can-keep-reboots-inside-its-window-even-with-a-reason.md) | A host can keep reboots inside its window even with a reason | accepted | 2026-11-16 |
| [0155](0155-an-idle-check-of-the-host-can-hold-a-reboot.md) | An idle check of the host can hold a reboot | accepted | 2026-11-16 |
| [0156](0156-the-config-flow-keeps-its-key-until-the-client-is-set-up.md) | The config flow keeps its key for a hub and client name until the client is set up | accepted | 2026-11-17 |
| [0157](0157-a-waiting-host-is-a-repair-that-names-the-approval-command.md) | A waiting host is a repair that names the approval command | superseded by ADR-0192 | 2026-11-17 |
| [0158](0158-home-assistants-own-updates-follow-vordrs-rules-in-the-integration.md) | Home Assistant's own updates follow Vördr's rules in the integration, closed by default | accepted | 2026-11-17 |
| [0159](0159-the-minimum-age-of-a-home-assistant-update-counts-from-its-first-sight.md) | The minimum age of a Home Assistant update counts from its first sight | accepted | 2026-11-17 |
| [0160](0160-a-new-major-version-of-a-home-assistant-update-stays-manual.md) | A new major version of a Home Assistant update stays manual | accepted | 2026-11-17 |
| [0161](0161-home-assistant-installs-the-agent-once-over-ssh-and-keeps-no-credentials.md) | Home Assistant installs the agent on a new Linux host once over SSH and keeps no credentials | accepted | 2026-11-17 |
| [0162](0162-home-assistants-own-updates-install-only-when-switched-on-and-a-pause-holds-them.md) | Home Assistant's own updates install only when switched on, from one entry, and a pause holds them | accepted | 2026-11-17 |
| [0163](0163-a-backup-before-every-automatic-home-assistant-update.md) | A backup before every automatic Home Assistant update | accepted | 2026-11-17 |
| [0164](0164-home-assistant-updates-install-one-at-a-time-with-core-os-and-supervisor-last.md) | Home Assistant updates install one at a time, with Core, OS and Supervisor last | accepted | 2026-11-17 |
| [0165](0165-a-failed-home-assistant-update-stays-until-an-install-of-it-goes-through.md) | A failed Home Assistant update stays until an install of it goes through | accepted | 2026-11-17 |
| [0166](0166-optional-ai-explanations-of-failed-runs-go-through-home-assistants-ai-task-and-only-advise.md) | Optional AI explanations of failed runs go through Home Assistant's AI Task and only advise | accepted | 2026-11-17 |
| [0167](0167-home-assistant-gets-one-time-downloads-of-the-signed-agent-release.md) | Home Assistant gets one-time downloads of the signed agent release | accepted | 2026-11-17 |
| [0168](0168-known-exploitation-comes-from-the-kev-catalog-fetched-whole-at-the-hub.md) | Known exploitation comes from the KEV catalog, fetched whole at the hub | accepted | 2026-11-17 |
| [0169](0169-the-linux-agent-installs-itself-from-one-binary-and-one-command.md) | The Linux agent installs itself from one binary and one command | accepted | 2026-11-17 |
| [0170](0170-the-hub-signs-its-challenge-and-the-agent-checks-its-key.md) | The hub signs its challenge, and the agent checks the hub key before it logs in | accepted | 2026-11-17 |
| [0171](0171-the-hub-command-line-gives-programs-a-versioned-host-view.md) | The hub's command line gives programs a versioned host view | accepted | 2026-11-17 |
| [0172](0172-the-event-log-is-rotated-by-size-and-keeps-a-fixed-number-of-files.md) | The event log is rotated by size and keeps a fixed number of files | accepted | 2026-11-17 |
| [0173](0173-notifications-are-shipped-as-blueprints-the-user-imports.md) | Notifications are shipped as blueprints that the user imports | accepted | 2026-11-17 |
| [0174](0174-the-hub-stays-a-standalone-service-and-does-not-run-as-a-home-assistant-app.md) | The hub stays a standalone service and does not run as a Home Assistant app | rejected | 2026-11-17 |
| [0175](0175-a-host-can-join-with-a-one-time-token-issued-at-the-hub.md) | A host can join with a one-time token issued at the hub | proposed | 2026-11-17 |
| [0176](0176-an-ai-may-not-change-maintenance-windows-minimum-ages-ring-delays-or-scopes.md) | An AI may not change maintenance windows, minimum ages, ring delays or scopes | rejected | 2026-11-17 |
| [0177](0177-a-fix-for-a-known-exploited-vulnerability-does-not-skip-the-ring-delay.md) | A fix for a known-exploited vulnerability does not skip the ring delay | rejected | 2026-11-17 |
| [0178](0178-updates-carry-a-fixed-urgency-code-from-deterministic-signals.md) | Updates carry a fixed urgency code from deterministic signals | proposed | 2026-11-17 |
| [0179](0179-a-newer-release-of-a-version-line-inherits-the-lines-age-with-two-days-of-its-own.md) | A newer release of a version line inherits the line's age, with two days of its own | accepted | 2026-11-17 |
| [0180](0180-device-firmware-and-the-radio-adapter-wait-at-least-14-days.md) | Device firmware and the radio adapter wait at least 14 days | accepted | 2026-11-17 |
| [0181](0181-device-firmware-and-the-radio-adapter-install-without-a-backup-of-home-assistant.md) | Device firmware and the radio adapter install without a backup of Home Assistant | accepted | 2026-11-17 |
| [0182](0182-the-repairs-fix-installs-a-failed-home-assistant-update-at-once.md) | The repair's fix installs a failed Home Assistant update at once | accepted | 2026-11-17 |
| [0183](0183-device-firmware-and-the-radio-adapter-get-two-hours-to-report-their-version.md) | Device firmware and the radio adapter get two hours to report their version | accepted | 2026-11-17 |
| [0184](0184-with-ai-explanations-off-nothing-is-sent-and-no-event-is-fired.md) | With AI explanations off, nothing is sent and no event is fired | accepted | 2026-11-17 |
| [0185](0185-the-agent-install-starts-from-an-add-host-button-and-stores-no-subentry.md) | The agent install starts from an "Add host" button and stores no subentry | accepted | 2026-11-18 |
| [0186](0186-the-ssh-install-asks-for-the-ed25519-host-key-first-and-never-for-sha-1-signatures.md) | The SSH install asks for the ED25519 host key first and never for SHA-1 signatures | accepted | 2026-11-18 |
| [0187](0187-the-agent-reports-its-reboot-window-and-home-assistant-says-when-a-reboot-can-run.md) | The agent reports its reboot window, and Home Assistant says when a reboot can run | accepted | 2026-11-18 |
| [0188](0188-the-hub-device-counts-the-hosts-with-updates-and-a-reboot-due.md) | The hub device counts the hosts with updates and a reboot due | accepted | 2026-11-18 |
| [0189](0189-the-diagnostics-download-names-no-site.md) | The diagnostics download names no site | accepted | 2026-11-18 |
| [0190](0190-one-public-check-runs-the-install-script-as-root-under-the-real-systemd.md) | One public check runs the install script as root under the real systemd | accepted | 2026-11-18 |
| [0191](0191-the-hub-bounds-every-field-of-an-agents-hello-before-it-keeps-it.md) | The hub bounds every field of an agent's hello before it keeps it | accepted | 2026-11-18 |
| [0192](0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md) | An admin Home Assistant may approve a waiting host when the hub allows it | accepted | 2026-11-18 |
| [0193](0193-the-cancel-verb-is-not-built-until-a-run-needs-stopping.md) | The cancel verb is not built until a run needs stopping | accepted | 2026-11-18 |
| [0194](0194-the-public-checks-run-govulncheck-at-a-pinned-version.md) | The public checks run govulncheck at a pinned version | accepted | 2026-11-18 |
| [0195](0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md) | The hub bounds reports, inventories and the Home Assistant hello | accepted | 2026-11-18 |
| [0196](0196-the-hub-refuses-a-vet-request-out-of-bounds-whole.md) | The hub refuses a vet request out of bounds whole | accepted | 2026-11-18 |
| [0197](0197-the-stale-repair-names-only-a-way-that-exists.md) | The stale repair names only a way that exists | accepted | 2026-11-19 |
| [0198](0198-the-firewall-root-job-names-only-real-package-updates-with-their-versions.md) | The firewall's root job names only real package updates, with their versions | superseded by ADR-0204 | 2026-11-19 |
| [0199](0199-the-backup-gate-names-the-hypervisors-state-and-waits-for-its-restart.md) | The backup gate names the hypervisor's state and waits for its restart | accepted | 2026-11-19 |
| [0200](0200-the-agent-itself-finds-processes-running-replaced-libraries.md) | The agent itself finds processes running replaced libraries | accepted | 2026-11-19 |
| [0201](0201-the-reboot-repair-names-its-reason-and-the-services-to-restart.md) | The reboot repair names its reason and the services to restart | accepted | 2026-11-19 |
| [0202](0202-entities-carry-a-category-by-their-role.md) | Entities carry a category by their role | accepted | 2026-11-19 |
| [0203](0203-the-stale-repair-installs-what-a-button-takes.md) | The stale repair installs what a button takes | accepted | 2026-11-20 |
| [0204](0204-the-firewall-reports-what-its-own-updater-offers.md) | The firewall reports what its own updater offers | accepted | 2026-11-20 |
| [0205](0205-the-firewall-installs-through-its-own-updater-by-button.md) | The firewall installs through its own updater, by button | accepted | 2026-11-20 |
| [0206](0206-the-ssh-driver-probes-the-device-only-after-ssh-fails.md) | The SSH driver probes the device only after ssh fails | accepted | 2026-11-20 |
| [0207](0207-the-hub-says-why-updates-are-held-back.md) | The hub says why updates are held back | accepted | 2026-11-21 |
| [0208](0208-a-release-in-another-branch-can-be-held-from-home-assistant.md) | A release in another branch can be held from Home Assistant | accepted | 2026-11-21 |
| [0209](0209-a-release-install-stays-running-until-the-updaters-last-stage.md) | A release install stays running until the updater's last stage | accepted | 2026-11-21 |
| [0210](0210-the-hub-takes-the-system-from-each-check.md) | The hub takes the system from each check | accepted | 2026-11-21 |
| [0211](0211-the-repair-of-vulnerable-packages-refreshes-dependencies.md) | The repair of vulnerable packages refreshes dependencies | accepted | 2026-12-02 |
| [0212](0212-the-websocket-library-is-pinned-to-the-commit-that-fixes-the-mask-key.md) | The WebSocket library is pinned to the commit that fixes the mask key | accepted | 2026-12-03 |
| [0213](0213-the-go-toolchain-and-the-modules-are-raised-to-their-newest-release.md) | The Go toolchain and the modules are raised to their newest release | accepted | 2026-12-03 |
| [0214](0214-the-workflow-actions-and-the-test-packages-are-raised-to-their-newest-release.md) | The workflow actions and the test packages are raised to their newest release | accepted | 2026-12-03 |
| [0215](0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md) | The agent reads a security inventory of Windows hosts itself, in Go, first as a local command | proposed | 2026-12-01 |
| [0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md) | Findings are data compared with the inventory, never a path to act on; through the hub they are matched there | proposed | 2026-12-01 |
| [0217](0217-remedies-go-through-the-verbs-that-exist.md) | Remedies go through the verbs that exist; the report names the install scope, and some kinds stay with people | proposed | 2026-12-01 |
| [0218](0218-a-remove-verb-for-unused-runtimes-and-orphaned-files-allowed-in-agent-yaml.md) | A verb `remove` for unused runtimes and orphaned files, allowed entry by entry in `agent.yaml` | proposed | 2026-12-01 |
| [0219](0219-windows-update-names-the-cves-of-each-pending-update.md) | Windows Update names the CVEs of each pending update, and the agent says which update service the host uses | proposed | 2026-12-01 |
| [0220](0220-a-failed-check-of-an-appliance-is-repeated-before-it-is-reported.md) | A failed check of an appliance is repeated before it is reported | accepted | 2026-12-03 |
| [0221](0221-the-button-of-a-repair-names-what-it-does.md) | The button of a repair names what it does | accepted | 2026-12-04 |
| [0222](0222-people-are-never-named-and-commit-identities-are-checked.md) | People are never named, and the identities of commits are checked | accepted | 2026-12-09 |
| [0223](0223-signatures-are-hybrid-ed25519-and-ml-dsa-65.md) | Signatures are hybrid: Ed25519 and ML-DSA-65 | accepted | 2026-12-15 |
| [0224](0224-the-ml-dsa-key-is-derived-from-the-existing-seed.md) | The ML-DSA key is derived from the existing seed | accepted | 2026-12-15 |
| [0225](0225-the-move-to-hybrid-keys-learns-once-then-requires.md) | The move to hybrid keys learns each key once, then requires it | accepted | 2026-12-15 |
| [0226](0226-the-tls-key-exchange-is-post-quantum-and-reported.md) | The TLS key exchange is post-quantum by default and reported as a fact | accepted | 2026-12-15 |
| [0227](0227-the-scope-programs-installs-what-winget-manages.md) | The scope `programs` installs what winget manages and never Windows Update | accepted | 2026-12-16 |
| [0228](0228-unused-dotnet-packages-are-removed-by-their-own-installer.md) | An unused .NET package is removed by its own installer, with a verb `remove` that `agent.yaml` allows with one switch | accepted | 2026-12-16 |
| [0229](0229-a-winget-package-is-held-in-agent-yaml-and-shown-as-held.md) | A winget package is held in agent.yaml and shown as held | accepted | 2026-12-16 |
| [0230](0230-several-installs-in-a-row-one-comes-back-per-interval.md) | A host takes several installs in a row, and one comes back every minimum interval | proposed | 2026-12-16 |
| [0231](0231-pip-check-fails-an-update-only-for-what-it-did-not-report-before.md) | pip check fails an update only for what it did not report before | accepted | 2026-12-16 |
| [0232](0232-the-agent-searches-all-drives-where-agent-yaml-says-so.md) | The agent searches all drives where agent.yaml says so | accepted | 2026-12-17 |
| [0233](0233-processes-windows-protects-are-no-doubt-about-dotnet.md) | Processes Windows protects are no doubt about .NET | accepted | 2026-12-17 |
| [0234](0234-a-library-beside-the-programs-that-may-load-it-is-no-leftover.md) | A library beside the programs that may load it is no leftover | accepted | 2026-12-17 |
| [0235](0235-an-older-copy-beside-the-newest-version-is-no-pending-update.md) | An older copy beside the newest version is no pending update | accepted | 2026-12-17 |
| [0236](0236-an-older-copy-is-uninstalled-where-windows-installer-says-what-goes.md) | An older copy is uninstalled where Windows Installer says what goes | accepted | 2026-12-17 |
| [0237](0237-the-agent-reports-free-space-and-the-size-of-watched-folders.md) | The agent reports free space and the size of watched folders | accepted | 2026-12-17 |
| [0238](0238-a-runners-older-version-is-removed-once-its-links-lead-to-a-newer-one.md) | A runner's older version is removed once its links lead to a newer one | accepted | 2026-12-18 |
| [0239](0239-the-inventory-says-where-it-searched-so-the-hub-knows-a-library-is-gone.md) | The inventory says where it searched, so the hub knows a library is gone | accepted | 2026-12-18 |
| [0240](0240-only-the-maintainers-commits-must-carry-a-no-reply-address.md) | Only the maintainer's commits must carry a no-reply address | accepted | 2026-12-18 |
| [0241](0241-exploit-prediction-comes-from-the-epss-scores-fetched-whole-at-the-hub.md) | Exploit prediction comes from the EPSS scores, fetched whole at the hub | accepted | 2026-12-18 |
| [0242](0242-security-findings-carry-kev-and-epss-and-neither-needs-osv.md) | Security findings carry KEV and EPSS, and neither needs osv | accepted | 2026-12-18 |
| [0243](0243-nuget-packages-of-dotnet-applications-are-read-from-their-deps-json.md) | NuGet packages of .NET applications are read from their deps.json | accepted | 2026-12-18 |
| [0244](0244-go-modules-of-go-programs-are-read-from-their-build-information.md) | Go modules of Go programs are read from their build information | accepted | 2026-12-18 |
| [0245](0245-crates-of-rust-programs-are-read-from-their-cargo-auditable-section.md) | Crates of Rust programs are read from their cargo-auditable section | accepted | 2026-12-18 |
| [0246](0246-installed-gems-are-read-from-their-specifications.md) | Installed gems are read from their specifications | accepted | 2026-12-18 |
| [0247](0247-maven-artifacts-are-read-from-the-pom-properties-in-java-archives.md) | Maven artifacts are read from the pom.properties in Java archives | accepted | 2026-12-18 |
| [0248](0248-old-files-of-a-watched-folder-are-deleted-by-button-where-agent-yaml-allows-it.md) | Old files of a watched folder are deleted by button where agent.yaml allows it | accepted | 2026-12-18 |
| [0249](0249-a-new-or-rewritten-branch-is-checked-for-what-it-adds-to-the-default-branch.md) | A new or rewritten branch is checked for what it adds to the default branch | accepted | 2026-12-18 |
| [0250](0250-the-hub-deletes-old-files-of-a-watched-folder-once-a-day-where-agent-yaml-asks-for-it.md) | The hub deletes old files of a watched folder once a day where agent.yaml asks for it | accepted | 2026-12-18 |
| [0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md) | The hub evaluates Sigma rules on Windows events the agents forward | accepted | 2026-12-21 |
| [0252](0252-the-investigate-verb-runs-pinned-tools-on-request.md) | The investigate verb runs pinned tools on request | accepted | 2026-12-21 |
| [0253](0253-the-inventory-lists-a-products-version-folders-so-the-hub-knows-an-old-one-is-gone.md) | The inventory lists a product's version folders, so the hub knows an old one is gone | accepted | 2026-12-22 |
| [0254](0254-the-integrations-tests-run-on-the-framework-home-assistant-publishes.md) | The integration's tests run on the framework Home Assistant publishes | accepted | 2026-12-22 |
| [0255](0255-a-runners-own-service-is-restarted-when-it-still-runs-from-the-version-to-remove.md) | A runner's own service is restarted when it still runs from the version to remove | accepted | 2026-12-22 |
| [0256](0256-a-host-shows-its-load-and-its-services-while-someone-watches.md) | A host shows its load and its services while someone watches | accepted | 2026-12-22 |
| [0257](0257-the-control-verb-starts-and-stops-only-what-agent-yaml-names.md) | The control verb starts and stops only what agent.yaml names | accepted | 2026-12-22 |
| [0258](0258-the-agents-powershell-scripts-stand-in-plain-text-on-the-command-line.md) | The agent's PowerShell scripts stand in plain text on the command line | accepted | 2026-12-22 |
| [0259](0259-a-match-says-what-ran-and-one-exact-call-can-be-known.md) | A match says what ran, and one exact call can be marked as known | accepted | 2026-12-22 |
| [0260](0260-a-powershell-script-is-known-by-its-whole-text.md) | A PowerShell script is known by its whole text | accepted | 2026-12-23 |
| [0261](0261-the-rules-see-the-whole-text-of-a-powershell-script.md) | The rules see the whole text of a PowerShell script | accepted | 2026-12-23 |
| [0262](0262-the-rules-see-a-command-line-of-any-length.md) | The rules see a command line of any length | accepted | 2026-12-23 |
| [0263](0263-data-in-a-rule-means-every-value-without-a-name.md) | Data in a rule means every value without a name | accepted | 2026-12-23 |
| [0264](0264-rules-for-module-logging-read-the-event-that-has-their-fields.md) | Rules for module logging read the event that has their fields | accepted | 2026-12-23 |
| [0265](0265-the-rules-for-powershell-see-powershell-7.md) | The rules for PowerShell see PowerShell 7 | accepted | 2026-12-23 |
| [0266](0266-the-agent-subscribes-again-to-a-channel-it-cannot-read.md) | The agent subscribes again to a channel it cannot read | accepted | 2026-12-23 |
| [0267](0267-a-known-call-is-known-on-every-host-and-for-every-rule-it-had-matched.md) | A known call is known on every host and for every rule it had matched | accepted | 2026-12-23 |
| [0268](0268-a-powershell-script-microsoft-signed-is-known-by-its-signature.md) | A PowerShell script Microsoft signed is known by its signature | accepted | 2026-12-23 |
| [0269](0269-the-signature-of-a-script-powershell-7-read-without-a-mark-counts.md) | The signature of a script that PowerShell 7 read without a mark counts | accepted | 2026-12-24 |
| [0270](0270-matches-nobody-can-tell-apart-are-known-until-another-one-comes.md) | Matches nobody can tell apart are known until another one comes | accepted | 2026-12-24 |
| [0271](0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md) | An agent in a container on a NAS reads the device from its own files | proposed | 2026-12-23 |
| [0272](0272-container-images-through-an-allowlist-proxy-read-from-the-list-alone.md) | Container images through an allowlist proxy, read from the list alone | proposed | 2026-12-23 |
| [0273](0273-an-agent-in-a-container-updates-itself-under-a-supervisor.md) | An agent in a container updates itself under a supervisor | proposed | 2026-12-23 |
| [0274](0274-the-version-of-an-update-entity-names-what-its-button-would-take.md) | The version of an update entity names what its button would take | accepted | 2026-12-24 |
| [0275](0275-the-windows-service-leaves-msix-packages-to-the-user.md) | The Windows service leaves MSIX packages to the user | accepted | 2026-12-26 |
| [0276](0276-the-service-updates-msix-packages-in-the-users-session-where-agent-yaml-allows-it.md) | The service updates MSIX packages in the user's session where agent.yaml allows it | accepted | 2026-12-26 |
| [0277](0277-a-host-speaks-only-for-itself-and-a-waiting-host-for-nothing.md) | A host speaks only for itself, and a waiting host for nothing | accepted | 2026-12-23 |
| [0278](0278-one-hosts-reports-cost-no-other-host-its-view.md) | One host's reports cost no other host its view | accepted | 2026-12-23 |
| [0279](0279-what-changes-a-host-needs-an-administrator-of-home-assistant.md) | What changes a host needs an administrator of Home Assistant | accepted | 2026-12-23 |
| [0280](0280-the-agent-reads-only-regular-files-and-waits-for-none.md) | The agent reads only regular files, and waits for none | accepted | 2026-12-23 |
| [0281](0281-a-waiting-command-is-decided-again-when-its-turn-comes.md) | A waiting command is decided again when its turn comes | accepted | 2026-12-23 |
| [0282](0282-a-package-update-starts-nothing-that-another-account-can-change.md) | A package update starts nothing that another account can change | accepted | 2026-12-23 |
| [0283](0283-the-windows-service-install-takes-over-no-folder-another-account-controls.md) | The Windows service install takes over no folder another account controls | accepted | 2026-12-23 |
| [0284](0284-the-windows-service-install-starts-programs-by-their-full-path.md) | The Windows service install starts programs by their full path | accepted | 2026-12-27 |
| [0285](0285-npm-on-windows-is-the-one-its-installer-registered.md) | npm on Windows is the one its installer registered | accepted | 2026-12-27 |
| [0286](0286-a-linux-host-announces-its-sleep-through-logind.md) | A Linux host announces its sleep through logind, a personal one its power-off too | proposed | 2026-12-27 |
| [0287](0287-the-package-index-is-written-package-by-package-without-versions-its-ranges-cover.md) | The package index is written package by package, without versions its ranges cover | proposed | 2026-12-28 |
| [0288](0288-hosts-report-which-containers-and-named-services-run.md) | Hosts report which containers and named services run | accepted | 2026-12-30 |
| [0289](0289-hosts-report-their-hardware-without-anything-that-identifies-the-device.md) | Hosts report their hardware, without anything that identifies the device | accepted | 2026-12-30 |
| [0290](0290-a-firewall-lists-its-own-services-through-the-proxy-agent.md) | A firewall lists its own services through the proxy agent | accepted | 2026-12-30 |
| [0291](0291-the-hardware-of-a-host-is-one-sensor-in-home-assistant.md) | The hardware of a host is one sensor in Home Assistant | proposed | 2026-12-31 |
| [0292](0292-an-updates-vulnerabilities-are-weighed-against-the-installed-ones.md) | An update's vulnerabilities are weighed against the installed ones | proposed | 2027-01-01 |
| [0293](0293-each-guest-names-its-hypervisor-and-only-a-running-guest-is-backed-up.md) | Each guest names its hypervisor, and only a running guest is backed up | accepted | 2026-12-28 |
<!-- adr-index:end -->
