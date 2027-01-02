# Vördr – own Home Assistant integration instead of MQTT

English · [Deutsch](ha-integration.de.md)

> **Status:** Built (section 10). Home Assistant talks to the hub only through the integration; MQTT no longer exists
> since hub 0.6 ([ADR-0026](../docs/adr/0026-remove-mqtt.md)). Details from the build are in sections 5a, 6a and 6b;
> Home Assistant's own updates under Vördr's rules, planned and, once switched on, installed, in 6c.
> Complements [architecture.md](architecture.md), section 8 (HA entities). Technical names are English, display names
> come from the integration's translations (de/en, they follow the system language of HA).

## 1. Reason

Hubs up to 0.5 reported to Home Assistant through MQTT discovery. This showed
([ADR-0023](../docs/adr/0023-own-ha-integration.md)):

1. **The devices are listed under "MQTT"** among all the other MQTT devices instead of under an integration of their
   own. Devices of the same name from other integrations could only be told apart by a prefix in the name.
2. **An MQTT update entity cannot show "unknown".** HA checks `latest_version` as text and discards the whole message
   on `null`. The workaround is "unavailable". An own `UpdateEntity` knows `latest_version = None` and shows "unknown".
3. **Commands over MQTT are not authenticated.** Without a broker ACL, any account of the broker can write to
   `vordr/host/+/cmd`. Hub and agent do check every command against verbs and policy, but as soon as Vördr installs,
   a broker ACL would be mandatory – and it affects all accounts of the broker.

The firewall is not a reason: agents do not speak MQTT, a host only needs the way to the hub.

## 2. Decision: the hub stays its own service

Rationale as an ADR: [ADR-0022](../docs/adr/0022-hub-stays-own-service.md).

| | A: integration as a client of the hub (chosen) | B: hub as part of HA |
|---|---|---|
| Signing key | stays in the hub; HA can only ask | would sit in HA; a compromised HA signs jobs for all hosts |
| Reachability | agents reach only the hub | every network would need a path to HA |
| HA restart (updates!) | disconnects only the integration; agents stay connected | disconnects all tunnels |
| Approval of new hosts | at the hub; in HA only where the hub allows it (5c) | in HA |
| Effort | endpoint in the hub + integration | rebuild the hub in Python |

## 3. Overview

```
vordr-agent ──wss /v1/tunnel──▶ vordr-hub ◀──wss /v1/ha── HA integration "vordr" (in Home Assistant)
 (per host)                     (hub,                     devices "Vördr <node>", entities,
                                 signs)                   buttons -> commands
```

Both endpoints run on the same port (8443) with the same certificate. The connection goes out from HA; the hub needs no
path to HA. MQTT is gone entirely (section 8).

## 4. Trust and rights

- On setup, the integration generates its own key, a 32-byte seed (stored in the config entry); its public key is
  hybrid, Ed25519 and ML-DSA-65, where the `cryptography` library offers ML-DSA, and Ed25519 alone where it does
  not ([ADR-0223](../docs/adr/0223-signatures-are-hybrid-ed25519-and-ml-dsa-65.md)). Until the entry exists,
  the key waits in the integration's storage file `vordr.pending_keys` (mode 0600), per hub and client name: setting up
  again after a timeout, a closed dialog or a restart uses the same key and so continues the request the hub keeps; the
  entry takes the key over and the file forgets that hub
  ([ADR-0156](../docs/adr/0156-the-config-flow-keeps-its-key-until-the-client-is-set-up.md)).
- It is approved **only at the hub**, never by another client: `vordr-hub clients` shows waiting clients,
  `vordr-hub approve-client <name> --fingerprint <fp>` approves, `reject-client` / `forget-client` revoke.
  The config flow shows the fingerprint and the command and waits until the approval is there.
- An approved HA client may:
  - read the state of all approved hosts and the list of waiting hosts (name, fingerprint, OS),
  - request commands from the fixed list (`check`, `install`, `install_security`, `install_app:<id>`,
    `remove_dotnet:<package>`, `remove_older:<package>/<version>`, `remove_runner:<key>`, `remove_old_files:<folder>`, `reboot`, `agent_update`); the hub checks them against verbs and the host's policy as today and only then signs,
  - with role `admin`: fetch the signed agent release to install a new host (`agent_download`, 5b),
  - with role `admin`, where `hub.yaml` sets `ha_approves_hosts`: approve a host that waits for approval, with the
    fingerprint the hub holds for it (`approve_host`, 5c).
- It may not: reject or forget hosts, approve one without the hub's permission or undo a rejection, change policies,
  sign by itself, see other clients, get the operator key from the hub (it has it from the person who sets it up, 5b).
- Several HA clients are possible (e.g. a test HA), each approved individually and revocable.
- **Inside Home Assistant** the integration lets only an administrator start what changes a host
  ([ADR-0279](../docs/adr/0279-what-changes-a-host-needs-an-administrator-of-home-assistant.md)):
  - A command a signed-in user starts - a button, the install of an update entity, one of the integration's own
    actions - is sent only if that user is an administrator of Home Assistant. Otherwise the action fails with
    `needs_admin`, and nothing reaches the hub. The switch that pauses the install of Home Assistant's own updates
    (6c) follows the same rule, in both directions.
  - `check` is open to every user: it changes nothing on the host.
  - A call without a user is taken. An automation runs without one, whoever triggered it; a script runs as the
    user who starts it. A repair's fix is not asked again: Home Assistant lets only administrators into a repair
    flow.
  - The check sits where every command passes (`VordrCoordinator.command`, `command_outside_window`). Both take the
    call's context as an argument they cannot be called without (`custom_components/vordr/access.py`).
  - The hub's roles (architecture.md 12) stay: they bound what this Home Assistant as a whole can make the hub
    sign.

Change to the threat model (architecture.md, 5): A compromised HA can, as before, only trigger allowed jobs. The path
through any MQTT account is gone; the hub no longer needs an account at the broker.

## 5. Protocol `/v1/ha`

JSON messages over WebSocket, like the agent tunnel; `protocol: 1` in the hello.

| Direction | Message | Content |
|---|---|---|
| Hub → HA | `challenge` | nonce; `features` with `hybrid_signatures` from a hub of ADR-0223 on |
| HA → Hub | `hello` | `role: "ha"`, name, public key, signature (context `vordr/ha-hello/v1`), integration version, `protocol`; key and signature hybrid when the challenge named `hybrid_signatures` and ML-DSA is there, else Ed25519 ([ADR-0225](../docs/adr/0225-the-move-to-hybrid-keys-learns-once-then-requires.md)) |
| Hub → HA | `status` | `pending_approval` / `approved` / `rejected` with reason; again on change and after a role change; `features`: what the hub accepts beyond the base protocol (`agent_download`; `approve_host` only where 5c allows it; `hold_release` for role `operate` or `admin`; `findings` while the hub keeps security inventories; `live`) |
| Hub → HA | `snapshot` | hub (version, `protocol`, waiting hosts) and all hosts as `HostView`; after every approval and every connection setup |
| Hub → HA | `host` / `host_removed` | one `HostView` on every change / host forgotten or rejected |
| Hub → HA | `hub` | hub state on change (waiting hosts) |
| HA → Hub | `command` | `request_id`, `node`, `command`; `reason` for a run outside the window (architecture.md 6.4) |
| Hub → HA | `command_result` | `request_id`, `code` (`ok` = job signed and sent, waits for the running run, or is that run already, then with its `job_id`; otherwise a fixed reason such as `verb_unsupported_by_agent`, `not_allowed_by_host_policy`, `not_connected`), `job_id`; the result of the run comes later in the `HostView` (`last_run`) |
| HA → Hub | `agent_download` | `request_id`, optionally `os` and `arch` of a new host (5b); only to a hub whose `status` named `agent_download` |
| Hub → HA | `agent_download_result` | `request_id`, `code`; with `ok` the signed manifest, its signature, the hub's key and a download path per binary (5b) |
| HA → Hub | `approve_host` | `request_id`, `node`, `fingerprint` of a host waiting for approval (5c); only to a hub whose `status` named `approve_host` |
| Hub → HA | `approve_host_result` | `request_id`, `code` (`ok` = approved, otherwise why not, 5c) |
| HA → Hub | `hold_release` | `request_id`, `node`, `to`: the release the host offers only in another branch (`other_branch`), to hold ([ADR-0208](../docs/adr/0208-a-release-in-another-branch-can-be-held-from-home-assistant.md)); only to a hub whose `status` named `hold_release` |
| Hub → HA | `hold_release_result` | `request_id`, `code` (`ok` = held; otherwise why not, e.g. `not_offered`, `role_forbids`) |
| client → Hub | `known_call` | `request_id`, `node`, `rule`, `call`, `known`, `reason`, `count`: marks one exact process start or PowerShell script that matched a Sigma rule as known, or takes the mark back ([ADR-0259](../docs/adr/0259-a-match-says-what-ran-and-one-exact-call-can-be-known.md)); `node` and `rule` say where it was seen, the mark holds on every host and for every rule it matched ([ADR-0267](../docs/adr/0267-a-known-call-is-known-on-every-host-and-for-every-rule-it-had-matched.md)). Without `call`: the matches of `rule` on `node` that nobody can tell apart, until another one comes, with `count` as the person saw it ([ADR-0270](../docs/adr/0270-matches-nobody-can-tell-apart-are-known-until-another-one-comes.md)). Only to a hub whose `status` named `known_call`, without `call` `known_rest` |
| Hub → client | `known_call_result` | `request_id`, `code` (`ok` = marked or taken back; otherwise why not, e.g. `unknown_call`, `call_changed` when `count` is no longer right, `too_many_known`, `role_forbids`) |
| client → Hub | `findings` | `request_id`, `node`, `findings`: the findings list of a host, in the form of a finding of [security-findings.md](security-findings.md) 4.1; replaces the host's last one, an empty list drops it ([ADR-0216](../docs/adr/0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md)); only to a hub whose `status` named `findings` |
| Hub → client | `findings_result` | `request_id`, `code` (`ok` = kept and checked; `role_forbids` below role `operate`, `unknown_node` for a host that is not approved, `bad_request` out of bounds: more than 500 findings, more than 32 paths, 200 CVEs or 32 task ids in one, a text or path over 1,024 characters, a control character, an empty software or version, a CVE id that is none) |
| client → Hub | `watch` | `request_id`, `node`, `detail` (someone opened this host, not an overview of many); holds for 30 s, renewed while someone looks ([ADR-0256](../docs/adr/0256-a-host-shows-its-load-and-its-services-while-someone-watches.md)); only to a hub whose `status` named `live`, for a host with `capabilities.live` |
| Hub → client | `watch_result` | `request_id`, `code` (`ok` = the host was asked; otherwise why not, e.g. `not_connected`, `too_many_watches` above 100 hosts) |
| Hub → client | `live` | `node`, `live`: what the watched host shows now - `cpu`, `memory`, `volumes`, `units` with `key`, `kind`, `state`, `start` and `control` |
| client → Hub | `control` | `request_id`, `node`, `action`, `kind`, `key` of a unit whose `control` is true ([ADR-0257](../docs/adr/0257-the-control-verb-starts-and-stops-only-what-agent-yaml-names.md)); for a host with `capabilities.control` |
| Hub → client | `control_result` | `request_id`, `code`, `detail` once the host is done, after at most 8 min; `ok`, a result code of the job, or why the hub sent none, e.g. `role_forbids` below role `operate` |
| both | `heartbeat` | every 30 s; 90 s of silence = connection dead |

`HostView` is the transport-neutral version of the former MQTT state: device (name, model, agent version, `hardware`), `online`,
`problem` (reasons, next step), `pending`/`security`, `system` (installed, newest version or `null`), reboot need
(`true`/`false`/`null` with reason, packages, answered signals), `last_report`, `last_run` and `capabilities` (which
buttons there may be: verb announced **and** allowed by the policy). `security_findings`, absent until the hub has a
host's list and its security inventory, is the check of the one against the other: `list_at`, `inventory_at`,
`counts` per status, the findings with status, product and remedy (without the evidence) and their KEV and EPSS marks
where the hub has `kev:` or `epss:`, and the .NET runtimes with their assessment
([security-findings.md](security-findings.md) 6). `readings`, absent until the host sent some, is its
last reading: `checked_at`, `volumes` and `folders`, each with its id, code and numbers in bytes (architecture.md 7.7). `software`,
absent for a host whose `agent.yaml` asks for none, is which containers and named services run: `read_at`, `kinds`,
`unread`, `entries`, `cut`, `running_only` and `problem` (architecture.md 7.8).
A client ignores fields it does not know. `null` may appear here – it is our protocol, and the integration turns it into
`None`.

A view can arrive cut ([ADR-0278](../docs/adr/0278-one-hosts-reports-cost-no-other-host-its-view.md),
architecture.md 12): where a host's view is larger than the hub passes on, or all views together are larger than one
message, the hub sends who the host is and the problem `view_too_large` first among its reasons, with `last_report`
`null`. The integration needs nothing for that. Without a report the entities that depend on one stay and show
unknown; those for container images, free space and watched folders go while the view is cut and come back under the
same ids. The problem has its own texts (6b), and the run keeps its job id, so `vordr_run_finished` does not fire
again.

If the integration cannot handle the hub's `protocol` version, it does not connect and reports this as a repair issue
("hub too old/too new") instead of working halfway.

### 5a. Settled while building H1

- **Types** in `internal/wire/ha.go` (messages) and `internal/wire/view.go` (`HostView`, `HubView`). The views are
  computed in one place (`internal/hub/view.go`).
- **Rejected before the registry** (`status` `rejected`, connection closed): hello with a wrong signature, `role` ≠
  `ha`, name not `^[a-z0-9][a-z0-9.-]{0,62}$` (`bad_hello`); a different `protocol` version (`protocol_mismatch`). An
  agent hello on `/v1/ha` and an HA hello on `/v1/tunnel` both fail as `bad_hello`.
- **Integration version** ([ADR-0195](../docs/adr/0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md)):
  empty or a version as a signed manifest carries it (up to 64 letters, digits, `.`, `+`, `-`, starting with a letter
  or a digit). Otherwise the hub drops it and the client connects; for an approved client the event
  `ha_hello_fields_dropped` names it with its code and the key's `fingerprint` (not for a waiting one, which could
  double the log with every reconnect).
- **Rejected in the registry:** a different key under a known name (`key_mismatch`), the Ed25519 key of a client the
  hub holds with its hybrid key (`key_downgrade`), a rejected client (`rejected`), more than 5 waiting clients
  (`too_many_pending`).
- **Upgraded in the registry:** a hybrid key that extends the registered Ed25519 key replaces it; the approval stays,
  the event `ha_key_upgraded` names both fingerprints ([ADR-0225](../docs/adr/0225-the-move-to-hybrid-keys-learns-once-then-requires.md)). The event `ha_hello` carries `hybrid` and
  the TLS key exchange `key_exchange` ([ADR-0226](../docs/adr/0226-the-tls-key-exchange-is-post-quantum-and-reported.md)).
- **Waiting client:** gets only its `status` and answers to heartbeats. A `command` from it is answered with
  `client_not_approved`. It is decided at every command after the registry, as it is right now (state and key), not
  by the status at login.
- **Approval during the connection:** `status` `approved`, then `snapshot`. Rejecting sends `status` `rejected` and
  disconnects; forgetting disconnects.
- **`command`:** `request_id` `^[A-Za-z0-9_-]{1,64}$`, `node` like a host name, `command` at most 512 bytes (the
  longest command a scope takes has 361).
  Otherwise the hub disconnects (protocol violation, in the event log) instead of guessing. Answer codes:
  `ok` (with `job_id`), `client_not_approved`, `unknown_node`, `not_approved`, `bad_request`,
  `verb_unsupported_by_agent`, `not_allowed_by_host_policy`, `not_connected`, `send_failed`. With `reason`
  ([ADR-0087](../docs/adr/0087-runs-outside-the-window-with-a-reason.md)) additionally `bad_reason` (empty, over 200
  bytes, control characters) and `outside_window_unsupported` (the agent does not know it yet); `bad_request` when the
  verb has no window (`check`, `agent_update`). An invalid reason does not disconnect, it is input from people.
  `outside_window`: an install without a reason while the window is closed, for an agent that accepts no reasons;
  rejected without a backup and without a job. Otherwise the hub itself gives an install without a reason outside the
  window one ([ADR-0109](../docs/adr/0109-the-install-button-installs-at-once.md)).
  `rate_limited`: an install of the system packages or of an app while the agent's minimum interval since its last run
  is still running and no run of its `install.burst` is left; rejected without a backup and without a job.
  `HostView.next_install` says from when it works again
  ([ADR-0110](../docs/adr/0110-the-hub-checks-the-minimum-interval-before-the-backup.md)).
- **Pushes:** on every change and at the latest every 30 s (the offline limit and the age of pending updates expire
  without an event). Only what changed compared with the last thing sent is sent; a host that is no longer approved
  comes as `host_removed`.
- **`HostView`:** `last_report` `null` means "never reported". Whether package entities exist is then open (neither
  create nor remove). With a report, they exist exactly when `system` is set. `capabilities` offers exactly what
  `Resolve` accepts. The only exception: `install_security` has no button of its own when security is already the
  default scope of the update entity. A test checks this for all 96 combinations of verbs and policies.

### 5b. The agent release for a new host

Built in the hub; the integration does not send the request yet
([ADR-0167](../docs/adr/0167-home-assistant-gets-one-time-downloads-of-the-signed-agent-release.md)). It is meant for
setting up a host from Home Assistant: Home Assistant reaches the new device once over SSH, fetches the agent there and
runs `vordr-agent install`. The hub has nothing to do with SSH and never sees the device's credentials.

- **Request:** `agent_download` with `request_id` (as with `command`; a malformed one ends the connection) and
  optionally `os` and `arch` as the manifest names the platform (`linux`/`amd64`, `arm64`, `arm`; `windows`/`amd64`),
  both or neither. Neither: every binary of the release. Only to a hub whose `status` carries `agent_download` in
  `features`; an older hub ends the connection on a message it does not know.
- **Answer** with `ok` (other codes carry only `request_id` and `code`):

  ```json
  {"t": "agent_download_result", "request_id": "add-1", "code": "ok", "version": "1.4.0",
   "manifest": "<base64 of manifest.json>", "manifest_sig": "<base64 of manifest.sig>",
   "manifest_hybrid_sig": "<base64 of manifest.hybrid.sig>", "manifest_hybrid_key": "<base64>", "hub_key": "<base64>",
   "expires_at": "2030-01-01T12:15:00Z",
   "downloads": [{"file": "vordr-agent-linux-arm64",
                  "path": "/v1/agent-download/vordr-agent-linux-arm64?token=<hex>"}]}
  ```

  `manifest` and `manifest_sig` are the exact bytes the operator signed; `manifest_hybrid_sig` and
  `manifest_hybrid_key` come with a release signed with a hybrid key. `hub_key` is the Ed25519 key of the hub that
  signs every job, in the form of `hub.public_key` in `agent.yaml` and of `--hub-key`; the new agent extends it at
  its first login ([ADR-0225](../docs/adr/0225-the-move-to-hybrid-keys-learns-once-then-requires.md)). Each path opens its file once, until
  `expires_at` (15 minutes).
- **Codes:** `ok`, `client_not_approved` (and the hub ends the connection), `role_forbids` (only role `admin`),
  `bad_request` (only one of `os`/`arch`, or not `[a-z0-9]{1,16}`), `no_release`, `no_binary_for_platform`,
  `release_incomplete` (a binary of the manifest is missing on the hub, has another size or other bytes than its
  hash), `too_many_downloads` (8 paths exist, or 4 of this client; a path counts until it expires, used or not).
- **What the integration does with the answer**, before anything reaches the new host:
  1. It checks the signature over `vordr/agent-manifest/v1`, a zero byte and `manifest` with the operator key (and
     the backup key) the person entered, in the key's form: `manifest_hybrid_sig` for a hybrid key, `manifest_sig`
     for an Ed25519 key. Never with a key from the hub: `manifest_hybrid_key` is not used. A hybrid key without
     `manifest_hybrid_sig` ends with `manifest_not_hybrid`. Without such a key, no install.
  2. It reads platform, `sha256` and `size` only from the manifest it checked, and takes from `downloads` only the
     `path` of that `file`.
  3. On the new host it fetches the hub's address (scheme `https`, host and port of its `wss://` address) followed by
     `path`, once, compares size and SHA-256 before the binary runs, and then calls
     `vordr-agent install --hub wss://<host>:<port>/v1/tunnel --hub-key <hub_key> --operator-key <the person's key>`.
  4. It keeps the paths out of logs, diagnostics and the config entry: each carries its token.
- **Download** `GET /v1/agent-download/<file>?token=<hex>`: the binary as `application/octet-stream` with its length.
  Every refusal has a fixed status and its code as the body, and leaves the token as it was:

  | Code | Status | When |
  |---|---|---|
  | `bad_method` | 405 | not a GET |
  | `unknown_token` | 403 | no token, a malformed or unknown one, or one that expired over an hour ago |
  | `token_expired` | 410 | the 15 minutes have passed |
  | `token_used` | 409 | its download has started already |
  | `wrong_file` | 404 | the token opens another file |
  | `client_revoked` | 403 | the client the path was issued to is no longer approved with that key and role `admin` |
  | `release_changed` | 410 | the current release no longer names the file with the hash the token was issued for |
  | `binary_unreadable` | 500 | the file on the hub cannot be read or has another size |
  | `binary_mismatch` | 500 | the file on the hub has other bytes than the manifest's hash |

  With `token_used` or `release_changed`, Home Assistant asks again; a download that broke off, or was cut off for
  reading slower than 64 KiB/s, has used its token.
- **Event log:** `agent_download_issued`, `agent_downloaded`, `agent_download_refused`, with `download_id` instead of
  the token (architecture.md 10.4).

### 5c. Approving a waiting host

Off unless `hub.yaml` sets `ha_approves_hosts: true`; `check-config` names it either way
([ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)).

- **Feature:** the hub names `approve_host` in the `status` of a client that is approved with its key and role
  `admin`, as the client register has it when the status goes out: at login, at the approval of the client, and again
  after `vordr-hub client-role`, so that it comes or goes during the connection. The session is registered before
  its login status goes out, and each of these statuses reads the register under the session's lock: of two at once,
  the later names the state as it is then. As with every feature
  ([ADR-0067](../docs/adr/0067-hub-announces-features.md)), a client sends the message only while its last status
  named it.
- **Request:** `approve_host` with `request_id` and `node` as with `command` (malformed: protocol violation, the
  connection ends) and `fingerprint`.
- **Decision**, on the registers as they are at that moment: a client that is not approved (or not with this key) gets
  `client_not_approved`, and the connection ends as with `agent_download`; this comes first, so that a waiting client
  cannot write the event log full. Then `ha_approval_off` (the switch), `role_forbids` (not `admin`), `bad_request`
  (the fingerprint is not 64 lower-case hex digits). The node and its key are decided in one step under the host
  register's lock: `unknown_node`, `not_waiting` (approved, or rejected: a rejection at the hub is never undone from
  Home Assistant), `fingerprint_mismatch` (not the key the hub holds for the node); `store_failed` if the register
  cannot be written, and nothing changes.
- **With `ok`** the host is approved as by `vordr-hub approve`: a connected agent gets its `status`, the clients get
  the new views (the host leaves `waiting` and comes as a `host`).
- **Event log:** `approve` with the client's name and `code`, as `vordr-hub approve` logs it without one;
  `approve_refused` with the client, its `code` and, for `role_forbids`, the role.
- Rejecting and forgetting hosts, and everything about clients, stay at the hub's command line.

## 6. The integration `custom_components/vordr`

- **Config flow:** address (e.g. `wss://vordr-hub.example:8443/v1/ha`), optional own CA certificate (PEM), name of the
  client. Generates the key, shows the fingerprint and the approval command, waits as a progress step (at most an
  hour). Checks reachability beforehand itself (the stages of `vordr-agent hub-check` up to the challenge; it does not
  know the hub key, so there is no stage `hub_key`) and names the failing stage. A later attempt for the same hub and
  name takes the kept key (section 4). The fingerprint shown is that of the key the hello will carry: the probe reads
  whether the challenge names `hybrid_signatures`. A refusal names the client and this Home Assistant's fingerprint;
  `key_mismatch` and `key_downgrade` add `vordr-hub forget-client <name>` as the way out, for a name that belongs
  to no other Home Assistant.
- **Connection:** one background task per config entry, backoff 1–30 s, push instead of polling
  (`DataUpdateCoordinator` without an interval, `async_set_updated_data`). Without a connection, all entities are
  unavailable.
- **Devices:** hub device "Vördr hub", per host "Vördr <node>" with `via_device` to the hub device; "Vördr Home
  Assistant" for Home Assistant's own updates (6c), without `via_device`, since it does not need the hub.
- **Entities** (same meaning as architecture.md 8.1/8.2, now native):

| Entity | Platform | New compared with MQTT |
|---|---|---|
| `update.vordr_<id>_system` | `UpdateEntity` | `latest_version = None` → **unknown**; `INSTALL` only with the capability; `in_progress`, progress |
| `sensor.vordr_<id>_pending_updates`, `_security_updates` | `SensorEntity` | – |
| `sensor.vordr_<id>_last_report` | `SensorEntity` (timestamp) | – |
| `sensor.vordr_<id>_hardware` | `SensorEntity` | new, not from MQTT: the machine the host runs on, from `device.hardware` ([ADR-0291](../docs/adr/0291-the-hardware-of-a-host-is-one-sensor-in-home-assistant.md)) |
| `sensor.vordr_<id>_last_run` | `SensorEntity` (enum) | – |
| `binary_sensor.vordr_<id>_online`, `_problem`, `_reboot_required` | `BinarySensorEntity` | `None` → unknown without a template workaround. A PC that has announced that it sleeps (`power` in the host view, hub from 0.15.0) is not online and still not a problem; the integration does not show `power` as a state of its own yet |
| `sensor.vordr_<id>_software_not_running` | `SensorEntity` | new, not from MQTT: how many containers and named services are down, with the whole list as an attribute ([ADR-0288](../docs/adr/0288-hosts-report-which-containers-and-named-services-run.md)); no entity per container, because these come and go. A repair and `vordr_problem` only where the host's `agent.yaml` calls it a problem (`software_not_running`); the text names the first five |
| `sensor.vordr_<id>_free_<volume>`, `_folder_<folder>`, `binary_sensor.vordr_<id>_storage` | `SensorEntity` (data_size), `BinarySensorEntity` | new, not from MQTT: free space and watched folders ([ADR-0237](../docs/adr/0237-the-agent-reports-free-space-and-the-size-of-watched-folders.md)); one per entry of the host's readings, gone with it |
| `button.vordr_<id>_check`, `_install_security`, `_reboot` | `ButtonEntity` | command authenticated through the own connection |
| `sensor.vordr_hub_*`, `binary_sensor.vordr_hub_online` | hub device | – |

- **Entity IDs stay** `*.vordr_<id>_<object>`, so that dashboards, automations and blueprints that name
  `update.vordr_*` (such as an auto-update blueprint that is to leave them out,
  [ADR-0028](../docs/adr/0028-site-decision.md)) keep fitting. The way: set the `entity_id` as a
  suggestion before adding, proven by a test against the HA version (6a).
- **Entity categories** by role ([ADR-0202](../docs/adr/0202-entities-carry-a-category-by-their-role.md)): what a
  host's maintenance is about has none (the updates for system packages, pip/npm packages and container images,
  update problem, reboot required, storage, last run, the counts, the buttons for security updates, reboot and apps; the
  hub's counts). How Vördr sees a host or the hub is `diagnostic` ("Connected", "Last report", "Last backup", the free
  space and folder sizes; on the
  hub "Hub", "Connection", "Vulnerability data"). How Vördr itself works is `config` (the button "Check now", the
  update "Agent", the switch "Pause Home Assistant updates"). The update entities set their category themselves, so
  none moves with a capability.
- **Repair issues** (section 11): one issue per host with a problem, with the reason and the next step; it disappears
  as soon as the problem is gone.
- **Diagnostics download:** connection, versions, host list – without keys, and naming no site, as people attach it to
  public issues: the hub's address becomes `hub.invalid`, host names and this Home Assistant's name at the hub become
  placeholders (`host-1`, `host-2` … in the order of the names, `client`), so do the ids of the pip/npm locations
  (`location-1` …) and of the volumes and folders an operator named (`volume-1`, `folder-1` … per host); paths, image
  repositories, log excerpts, log files, the names and patterns of watched folders and free text (`outside_window`,
  `exempt`) are redacted, field names and codes stay. The repair issues that Home Assistant adds to the download still name
  the hosts in their ids ([ADR-0189](../docs/adr/0189-the-diagnostics-download-names-no-site.md)).
- **Translations:** en and de for the config flow, entities and issues.
- **Dependencies:** what HA brings (`aiohttp` for the WebSocket, `cryptography` for Ed25519 and ML-DSA-65), and `asyncssh` for
  installing the agent over SSH (6d), as a range (`>=2.24.0,<3`) that holds the version HA pins for its own
  `sftp_storage` integration. Only the install item imports it; everything else loads without it.

### 6a. Settled while building H2

- **Entity IDs** are set explicitly by the integration (`self.entity_id` before adding); HA 2026.10 takes them over as
  long as they are free. Proven in the test (`test_entity_ids_as_mqtt_had_them`).
- **Unique IDs** `<node>:<key>` or `hub:<key>`; devices `("vordr", "host:<node>")` under the hub device
  (`via_device_id`, since HA 2026.10; `via_device` and `async_get_device(identifiers=…)` are deprecated there).
- **Entities come and go with the view:** it is decided only after a snapshot (complete view). Without a report
  (`last_report` null), package entities stay open; buttons follow `capabilities`; removal goes through the entity
  registry, so that leftovers from before a restart disappear too. Hosts that the hub no longer has lose their device.
- **Additional entity** `sensor.vordr_hub_connection` (diagnostic): `connecting`, `unreachable`, `pending_approval`,
  `approved`, `rejected` – the state as a fact, not guessed from errors.
- **Events for automations:** `vordr_problem` `{node, active, reason, reasons, check_failed_code, message}` on a new,
  changed or ended problem (after an HA restart once for each one that still exists); `vordr_run_finished`
  `{node, job_id, verb, scope, state, message}` (since H5, see 6b).
- **Repair issues** `problem_<node>` per host problem, `protocol_mismatch` and `client_rejected` for the connection.
- **Reboot as a repair issue** `reboot_<node>` from the first report "Reboot required" (only a clear yes) until the host
  needs none ([ADR-0132](../docs/adr/0132-a-needed-reboot-is-a-repair-from-the-first-report.md)):
  - with "Fix" where the hub offers the reboot (capability `reboot`): confirm, then the same command as the reboot
    button; on confirming it is checked again (connection, host, need, capability), each refusal with its own reason;
    otherwise "restart by hand" (`reboot_required_manual`);
  - the text says why where the host's view has what it names
    ([ADR-0201](../docs/adr/0201-the-reboot-repair-names-its-reason-and-the-services-to-restart.md)): `_libraries`
    names the services still on replaced libraries (`reboot.services`) and that restarting them would be enough,
    `_kernel` the running and the newest kernel where they differ, `_windows_update` (by hand only) that Windows Update
    waits; every other case keeps the general text. The dialog names the same, as the host last reported it; a change
    of the reason or the services makes the repair again;
  - warning, from the hub's `reboot_pending` an error; if the problem consists only of `reboot_pending`, `problem_<node>`
    is omitted for it (problem sensor and `vordr_problem` stay);
  - after an accepted "Fix" it stays away until the reboot run ends, at most 30 minutes;
  - while the host's reboot window is closed (`HostView.next_reboot`), "Fix" sends nothing: the dialog ends when it
    opens, and again at confirmation, with the time from when the reboot runs and, with `window_only`, that a reason
    does not open the window either
    ([ADR-0187](../docs/adr/0187-the-agent-reports-its-reboot-window-and-home-assistant-says-when-a-reboot-can-run.md)).
- **Install again as a repair issue** `install_again_<node>` while the hub keeps a failed install of the host
  (`failed_install`, ADR-0124) and offers the install (capability `install`)
  ([ADR-0148](../docs/adr/0148-a-kept-failed-install-is-a-repair-that-installs-again.md)):
  - its fix dialog names the code and the run's detail, from the host's state when it opens (a fixable repair has its
    text in the dialog, not as a description of its own: hassfest allows one of the two); "Fix" confirms, then sends
    the same command as the install button; on confirming it is checked again (connection, host, kept failure,
    capability), each refusal with its own reason;
  - a run that goes through clears the failure at the hub, and the repair goes with it; one that fails again keeps both;
  - if the problem consists only of the kept failed install, `problem_<node>` is omitted for it (problem sensor and
    `vordr_problem` stay); without the install offered, `problem_<node>` stays as before.
- **Space as repair issues** ([ADR-0237](../docs/adr/0237-the-agent-reports-free-space-and-the-size-of-watched-folders.md)):
  `storage_<node>:volume:<id>` for each volume that is low, `storage_<node>:folder:<id>` for each watched folder over
  its limit.
  - Each code has its own text: `storage_low`; `storage_over_limit` where no age is set; `storage_over_limit_old` where
    deleting the old files would be enough; `storage_over_limit_recent` where it would not, and what to look for instead.
  - Warnings without "Fix": Vördr deletes nothing. They follow the numbers, and go once the host measures otherwise, its
    `agent.yaml` no longer names the entry, or the hub no longer has the host, also after a reload of the entry.
  - Sizes of a folder read only in part stand with "≥". Name and path are shown as code, so nothing in them is markup.
  - They are no `problem_<node>` and no event `vordr_problem`; an automation uses `binary_sensor.vordr_<id>_storage`.- **Installing updates pending too long from their repair:** `problem_<node>` is fixable, with the text `stale_install`,
  while its problem is `stale` alone, the hub sends `installable` above zero, and a button takes them: the install
  button (capability `install`), or the button for security updates where it is the only one (`install_security`)
  ([ADR-0203](../docs/adr/0203-the-stale-repair-installs-what-a-button-takes.md)):
  - the fix dialog names how many of the pending updates the button takes, from the host's state when it opens; "Fix"
    confirms, then sends that button's command (`install` or `install_security`), without a reason, as the button
    does; on confirming it is checked again (connection, host, problem, button and count), each refusal with its own
    reason, and the hub's refusals have the install button's texts;
  - a run that installs them ends the problem, and the repair goes with it; updates no button takes keep it;
  - the problem sensor's `next_step` and `vordr_problem` keep the `stale` text; without the count (an older hub), with
    another reason besides `stale`, or where no button takes the updates, the repair keeps its text without a fix.
- **Holding a release in another branch from its repair:** `problem_<node>` is fixable, with the text `hold_release`,
  while its problem is `stale` alone, every pending update is a release the host offers only in another branch
  (`stale_other_branch`), the hub names it (`other_branch`) and its status names `hold_release`
  ([ADR-0208](../docs/adr/0208-a-release-in-another-branch-can-be-held-from-home-assistant.md)):
  - the fix dialog names the release and both ways: switch the device's update branch, or stay on it and hold the
    release; "Fix" sends `hold_release` with that release; on confirming it is checked again (connection, host, the
    same release), and each refusal of the hub has its own text;
  - the hub holds exactly that release: it stays pending and kept back but no longer counts as pending too long, so
    the problem ends and the repair goes with it; the count of pending updates names it (attribute `held_release`);
  - the hub ends the hold by itself once the host no longer offers exactly that release (a newer one, another branch,
    installed), and the repair comes back with the next stale problem; `vordr-hub unhold <node>` ends it by hand;
  - without the feature (an older hub, role `observe`) or the release, the repair keeps the text of ADR-0207 without a
    fix; it follows a changed status at once.
- **Refreshing vulnerable dependencies from their repair:** `problem_<node>` is fixable, with the text
  `refresh_dependencies`, while its problem is `vulnerable_package` alone and at least one finding has reach `refresh`
  in a location the hub offers the refresh for (`capabilities.dependency_refresh`)
  ([ADR-0211](../docs/adr/0211-the-repair-of-vulnerable-packages-refreshes-dependencies.md)):
  - the fix takes one location, the first with such a finding; its dialog names the location and the findings there a
    refresh reaches; "Fix" sends `refresh_deps:<location>`, without a reason, as the service
    `vordr.refresh_dependencies` does; on confirming it is checked again (connection, host, problem, the same
    location), each refusal with its own reason, and the hub's refusals have the texts of the stale repair;
  - a run that raises them ends their part of the problem; findings in another location make the repair again with
    that location, findings with another reach leave the repair without a fix, naming them;
  - the problem sensor's `next_step` and `vordr_problem` keep the `vulnerable_package` text; without `reach` (an older
    hub), without the capability, or with another reason besides `vulnerable_package`, the repair keeps its text
    without a fix.
- **Deciding on an update with new vulnerabilities:** `decide_<node>:<id>`, text `accept_findings`, one for each entry of
  `packages.decisions` in the host view
  ([ADR-0292](../docs/adr/0292-an-updates-vulnerabilities-are-weighed-against-the-installed-ones.md)):
  - its dialog names the update, the vulnerabilities installed now and the worst of them, how many the update closes,
    and the new ones with rating and EPSS score, five at most, with their number;
  - "Install anyway" sends `accept_findings:<id>`, without a reason; on confirming it is checked again (connection,
    host, the same decision), and the hub's refusals have the texts of the stale repair;
  - it stands beside the repair of the host's problem and goes once the hub no longer names the decision.
- **A problem repair is made again when a run ends:** Home Assistant removes a repair once its fix dialog is
  confirmed. When a host's run reaches a final state, `problem_<node>` is made again from the host's state, so a
  problem the run did not end has its repair back, with its fix where one applies (ADR-0211).
- **Waiting host as a repair issue** `waiting_<node>` while the hub lists the host as waiting for approval
  ([ADR-0157](../docs/adr/0157-a-waiting-host-is-a-repair-that-names-the-approval-command.md)):
  - a warning: a new host is news, not an alarm;
  - the text names the node, the system the host reports, the fingerprint the hub saw and
    `vordr-hub approve <node> --fingerprint <fp>`, and asks first to compare with `vordr-agent identity` on the host
    itself; if they differ, not to approve (`vordr-hub reject <node>`);
  - not fixable unless the hub's last `status` names `approve_host` (5c,
    [ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)). Then
    it is fixable, with its own text (`waiting_host_approve`: compare on the host, then fix it here, or run the command
    at the hub) and the data `kind: approve_host`. The issues follow every `status`: when the feature comes or goes, or
    the connection ends, they are made again at once, not with the next change of the hub's view;
  - its fix (`ApproveHostFlow` in `repairs.py`) asks for the fingerprint `vordr-agent identity` printed on the host,
    without spaces and in lower case; anything but 64 hex digits is a form error, and so is a fingerprint other than
    the one in the hub's waiting list, whose text says not to approve and how to reject at the hub; nothing is sent
    then. When it opens and before it sends, it checks again: hub not connected, host no longer waiting, feature gone
    each end it with their own reason. A matching fingerprint goes to the hub as `approve_host`; every code of 5c, and
    `no_answer`, has its own text, any other is named as it is;
  - it follows the hub's own view (snapshot and `hub`): gone as soon as the host is approved, rejected or forgotten;
  - only for a node that is a host name and a fingerprint of 64 hex digits; the system is the host's own word and shows
    as one line of code, at most 64 characters, without backticks. `sensor.vordr_hub_pending_approvals` keeps listing
    every waiting host as the hub sent it.
- **Buttons** raise a refusal by the hub into the UI as an error; the fix dialogs of the reboot and install-again
  repairs end with the same text. A code the integration knows says why: `role_forbids`, `outside_window`,
  `rate_limited` with the time from `HostView.next_install`, the backup check with what is missing. Any other names its
  code (`command_refused`). A fix dialog says why only for the codes the hub can send for its command, the reboot only
  for `role_forbids`. The update entity has `INSTALL` only with the capability `install`.
- **Reboot window** ([ADR-0187](../docs/adr/0187-the-agent-reports-its-reboot-window-and-home-assistant-says-when-a-reboot-can-run.md)): the reboot button
  sends nothing while `HostView.next_reboot` lies ahead and raises `reboot_window_closed` or, on a host with
  `window_only`, `reboot_window_only`, with the time in Home Assistant's local time. `vordr.press_outside_window` holds
  a reboot only with `window_only`. The button has the attributes `reboot_window` (`days`, `start`, `end`, `tz`),
  `window_only` and `next_reboot`. Without the fields (an older hub or agent) everything is as before.
- **Known exploitation** ([ADR-0168](../docs/adr/0168-known-exploitation-comes-from-the-kev-catalog-fetched-whole-at-the-hub.md)):
  the KEV fields of each finding (`known_exploited`, `kev_cves`, `kev_added`, `kev_ransomware`) pass through in the
  attribute `findings` of `_vulnerable_packages` and `_malicious_packages`; `_vulnerable_packages` has the host's count
  as `known_exploited`, `sensor.vordr_hub_vulnerability_data` the catalog's state as `kev`. Each is absent while the
  hub does not send it (no `kev:` section, or no catalog yet). The integration takes no decision from them: no repair, no
  event, no new text.
- **Exploit prediction** ([ADR-0241](../docs/adr/0241-exploit-prediction-comes-from-the-epss-scores-fetched-whole-at-the-hub.md)):
  `epss`, `epss_percentile` and `epss_cve` of each finding pass through in the attribute `findings` the same way;
  `sensor.vordr_hub_vulnerability_data` has the state of the scores as `epss`. Absent while the hub does not send them
  (no `epss:` section, no scores yet, or no scored CVE). No decision, no new text.

### 6b. Languages (H5, protocol 2)

Before H5, the hub sent finished German texts (`next_step`, `latest_version` "n pending …", the package list). A repair
issue therefore mixed languages: frame in the profile language, reason in the system language, next step in German.
Since H5, the hub sends only codes and numbers, and the integration writes every text from its translation files
([ADR-0027](../docs/adr/0027-protocol-2-codes-and-translations.md)):

- **Protocol 2:** `problem` without `next_step`; `last_run` without `next_step`; `system` with `packages` (at most 30,
  in the order of the report) instead of `latest_version`/`release_summary`; `hub.limits` with the thresholds
  (`offline_after_minutes`, `stale_after_days`, `reboot_pending_after_days`, `no_report_after_hours`). The hub rejects
  an integration with protocol 1 (repair issue `protocol_mismatch`).
- **What the frontend translates** (profile language): repair issues – one text of its own per problem key
  `problem_<key>` with the thresholds as placeholders –, states and the attribute values of `_problem` (`reason`,
  `next_step`, `check_failed_code`; all three codes).
- **What the backend writes** (system language, like the names): `latest_version` and `release_summary` of the update
  entity, the device name of the hub. Their texts are in the section `common` of the translation files, the one Home
  Assistant keeps for texts of the integration's own
  ([ADR-0145](../docs/adr/0145-the-integrations-own-texts-live-in-the-common-section.md)).
- **Problem key:** the first reason; for `check_failed` and failed runs the result code, because the next step depends
  on it; an unknown code becomes `unknown`. The key names only a way that exists on the host:
  - `reboot_pending` and `ok_reboot_required` become `…_manual` where the hub offers no reboot (capability `reboot`);
  - `stale` stays where the install button takes some of the pending updates (`installable` above zero, or no count
    from the hub); otherwise it becomes `stale_policy` where the host takes installs through Vördr but its policy none
    of these, and `stale_manual` where it takes none
    ([ADR-0197](../docs/adr/0197-the-stale-repair-names-only-a-way-that-exists.md)); before both, where the host holds
    back every pending update (the hub's `kept_back` equals `pending`), the one step the hub's `kept_back_why` names
    ([ADR-0207](../docs/adr/0207-the-hub-says-why-updates-are-held-back.md)): `stale_other_branch` for a release an
    appliance offers only in another branch (switch the device's update branch, or ignore the repair while it stays on
    its branch), `stale_install_mode` for apt's install mode `upgrade` (set `install.mode: full-upgrade`, or install by
    hand); without a reason, or with one the integration does not know, `stale_kept_back`, which names both
    ([ADR-0204](../docs/adr/0204-the-firewall-reports-what-its-own-updater-offers.md)); packages the host's
    `agent.yaml` holds (`kept_back_why: held`) need no text, because the hub never counts them for `stale`
    ([ADR-0229](../docs/adr/0229-a-winget-package-is-held-in-agent-yaml-and-shown-as-held.md));
  - the repair follows a changed key even while the problem stays the same; `vordr_problem` does not fire for it.
- **Events** carry `message` in every supplied language, so that an automation chooses the language of its recipient,
  independent of the system language.
- `tests/test_texts.py` keeps the files together: every language has every text, every issue text contains the next
  step of its key, a code is called the same everywhere. It also checks what hassfest, Home Assistant's own check,
  requires: only sections Home Assistant knows, and no text that looks like an HTML tag.

### 6c. Home Assistant's own updates under Vördr's rules

Home Assistant offers update entities for Core, OS, Supervisor, apps, HACS, ESPHome and device firmware, and installs
them without rules of its own. The integration plans them under Vördr's rules ([ADR-0158](../docs/adr/0158-home-assistants-own-updates-follow-vordrs-rules-in-the-integration.md)) and installs what is
ready once its options switch that on ([ADR-0162](../docs/adr/0162-home-assistants-own-updates-install-only-when-switched-on-and-a-pause-holds-them.md)).

- **Rules in the integration's options** (options flow as a menu, item "Home Assistant updates", key `ha_updates`):
  allowed kinds (`core`, `os`, `supervisor`, `app`, `hacs`, `esphome`, `firmware`, `radio`, `other`) and single update
  entities; a window (days, start, end in Home Assistant's time zone, past midnight as the agent's `install.window`); a
  minimum age in days (default 7, 1–90; device firmware and radio at least 14, see below); "Install automatically"
  (`auto_install`, off by default; options saved
  without it read as off). Closed by default: nothing chosen, nothing allowed, nothing installed. Refused with a text:
  something allowed without a day, start equal to end, a minimum age that is no whole number; the form itself refuses
  unknown choices, other domains and Vördr's own entities. The hub has no say: no field, no message.
- **Kinds from the registries,** never from entity ids: Core, OS and Supervisor by their device of the Supervisor
  integration, its other devices are apps; HACS and ESPHome by their integration; the radio adapters' firmware by
  theirs (`radio`, a kind of its own); other firmware by the device class `firmware`; the rest is `other`.
- **The plan** (`custom_components/vordr/ha_updates.py`, pure functions): per update entity with a pending or skipped
  version one code, in this order: `in_progress`, `self_updating` (the entity's `auto_update`: reported, never
  installed), `no_install` (no install feature), `not_allowed`, `major`
  ([ADR-0160](../docs/adr/0160-a-new-major-version-of-a-home-assistant-update-stays-manual.md)), `last_failed`
  (Vördr's install of this version failed and is held, [ADR-0165](../docs/adr/0165-a-failed-home-assistant-update-stays-until-an-install-of-it-goes-through.md)), `too_new`
  ([ADR-0159](../docs/adr/0159-the-minimum-age-of-a-home-assistant-update-counts-from-its-first-sight.md)),
  `outside_window`, `ready`; `skipped` for a version skipped in Home Assistant. `too_new` and `outside_window` carry the
  earliest time it would be ready. Vördr's own update entities are left out, by the registry's platform `vordr`.
  Unavailable or unknown entities are not listed.
- **First sight:** Home Assistant gives no release date, so the age counts from when the integration first saw the
  version, kept per update entity in `.storage/vordr.ha_updates.<entry_id>` (written 10 s after a change and on
  unload, removed with the entry). A newer version starts its own age; an installed one, or an entity gone from the
  registry, drops it; an unavailable entity keeps it.
- **Line** ([ADR-0179](../docs/adr/0179-a-newer-release-of-a-version-line-inherits-the-lines-age-with-two-days-of-its-own.md)):
  the major and minor number of a version that is numbers separated by dots after an optional `v` (`v1.4.2` → `1.4`,
  Core `2026.11.1` → `2026.11`); firmware numbers, commits, pre-releases and build suffixes have none. The Store also
  keeps per entity when each line it reports, installed or offered, was first seen (`lines`); a line stays while the
  entity reports a version of it, also after the install. A version of a line seen before it counts its age from the
  line's first sight but must itself be 2 days old (never more than the minimum age); the first release of a line, a
  new line and a version without a line wait their own full age.
- **Minimum age per kind** ([ADR-0180](../docs/adr/0180-device-firmware-and-the-radio-adapter-wait-at-least-14-days.md)):
  `firmware` and `radio` wait at least 14 days, or the minimum age of the options if it is longer; a fixed rule, not an
  option, which the form names in its description.
- **When it is computed:** on every state change of an update entity, when the options are saved (without a reload),
  and once a minute, since windows open and versions grow old without any change. Independent of the hub connection.
- **Sensor** `sensor.vordr_ha_updates_ready` on its own device "Vördr Home Assistant" (no `via_device`, cannot be
  removed by hand, available without the hub): state = the number of `ready`; attributes: one count per code (their
  names are the codes' texts), `min_age_days`, `min_age_days_firmware`, and `updates`, per entity `entity_id`, `kind`,
  `code`, `installed_version`, `latest_version`, `first_seen`, `line_first_seen` (where the version inherits its
  line's age), `earliest` (times in Home Assistant's time zone). `updates` stays out of the recorder
  ([ADR-0101](../docs/adr/0101-package-lists-stay-out-of-the-recorder.md)).
- **Installing** (`custom_components/vordr/ha_updates_installer.py`): only while "Install automatically" is on, the
  switch `switch.vordr_ha_updates_paused` "Pause Home Assistant updates" is off (kept across restarts), and no other
  enabled Vördr entry has installing on; the options refuse a second one (`auto_install_other_entry`) ([ADR-0162](../docs/adr/0162-home-assistants-own-updates-install-only-when-switched-on-and-a-pause-holds-them.md)).
  The attribute `installer` of the last-run sensor says which: `off`, `paused`, `other_entry`, `idle`, `running`.
  Only an administrator of Home Assistant turns the switch, on or off; an automation may (4).
- **One at a time, the system last** ([ADR-0164](../docs/adr/0164-home-assistant-updates-install-one-at-a-time-with-core-os-and-supervisor-last.md)): a run starts only when none runs, no update entity at all reports
  `in_progress` and Home Assistant's backup manager is `idle`. Order: every other kind by entity id, then
  `supervisor`, `core`, `os`; a system update only when nothing else is `ready`, and after one nothing more starts in
  that opening of the window. Vördr's own entities never. A run:

| Step | What happens | Ends with |
|---|---|---|
| Backup ([ADR-0163](../docs/adr/0163-a-backup-before-every-automatic-home-assistant-update.md)) | an entity with the `BACKUP` feature backs itself up (`backup: true` below); device firmware and radio without it need none (`exempt`, [ADR-0181](../docs/adr/0181-device-firmware-and-the-radio-adapter-install-without-a-backup-of-home-assistant.md)); for the others, Home Assistant's last successful automatic backup (the backup integration's sensor, found by platform and unique id) at most 26 h old, else `backup.create_automatic` and the sensor must show the new one within 5 min | `backup_failed` with `backup_unavailable`, `failed` or `timeout` |
| Check again | the plan computed again from the states as they are: installing on, not paused, no other entry, still `ready` for the same version, nothing busy | `skipped_paused`; `skipped_not_ready` with `target_changed`, `gone`, `auto_install_off`, `other_entry`, `busy` or the plan's code |
| Keep | the run written to `.storage/vordr.ha_updates_runs.<entry_id>` | – |
| Install | `update.install`, with `backup: true` where `BACKUP`, with `version` (the checked one) where `SPECIFIC_VERSION`; its errors caught here only | `failed`; `timeout` after 2 h |
| Verify | no longer in progress and reporting the target version (or up to date on another one than it started from) | `ok`; after 30 min, device firmware and radio after 2 h ([ADR-0183](../docs/adr/0183-device-firmware-and-the-radio-adapter-get-two-hours-to-report-their-version.md)), `timeout` while still in progress, else `not_reached` |

- **Restart:** at start, before anything else, a kept run is verified from the entity's state once Home Assistant has
  started (`restarted: true`); nothing else starts until it is decided. An entry that unloads leaves a run going (an
  install may be half done); the next start decides it from the Store.
- **After a failed backup:** no new backup for 24 h and no install of an entity that needs Home Assistant's backup
  (no `BACKUP`, not device firmware or radio) until Home Assistant shows a newer automatic backup; the repair
  `ha_updates_backup_failed` stays until then.
- **Report:** the event `vordr_ha_update_finished` with `entity_id`, `kind`, `from_version`, `to_version`,
  `installed_version`, `result`, `reason`, `backup` (`entity`, `existing`, `created`, `exempt`), `started`, `finished`,
  `restarted`. The sensor `sensor.vordr_ha_updates_last_run` on the device "Vördr Home Assistant": the phase while a
  run goes (`backing_up`, `installing`, `verifying`), then its result; the run's fields as attributes, `installer`, and
  `queue` (the ready updates in the order they would go, out of the recorder); kept across restarts.
- **Failures** ([ADR-0165](../docs/adr/0165-a-failed-home-assistant-update-stays-until-an-install-of-it-goes-through.md)): `failed`, `not_reached` and `timeout` are kept per entity in the same Store; the version
  is held (`last_failed`); a fixable repair `ha_update_failed_<object id>` with a text per result. Cleared once the
  entity reports the version or is up to date, once an install of it ends `ok`, or once it leaves the registry.
- **The repair's fix installs at once** ([ADR-0182](../docs/adr/0182-the-repairs-fix-installs-a-failed-home-assistant-update-at-once.md)):
  checked first, it starts the entity's run now, outside the window but under every other rule, with the backup and
  the check right before acting; or it aborts with a fixed code and queues nothing: `busy` (another install runs, or
  the backup manager works), `paused`, `auto_install_off`, `other_entry`, `not_ready` (the plan does not let it
  through apart from the window), `backup_held`, `no_longer_needed`, `entry_not_loaded`. The repair goes while the run
  goes; a kept result brings it back, and so does a run that does not get to install (the version is held again).
- **Not yet:** one entity of a model first (a canary across several devices of one model), a restart of Home Assistant
  after HACS updates, runs reported to the hub.

### 6d. Installing the agent on a new Linux host over SSH

Home Assistant reaches a new host once over SSH, has it fetch and check the signed agent release, and runs
`vordr-agent install` there. It keeps nothing of the SSH access; afterwards the host waits for approval at the hub
like any new host
([ADR-0161](../docs/adr/0161-home-assistant-installs-the-agent-once-over-ssh-and-keeps-no-credentials.md), with the
threat comparison), unless the hub lets this Home Assistant approve hosts: then the flow approves it
([ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)). Linux
with systemd and apt only.

- **Operator keys**, an item of the options menu (key `operator_keys`): the operator key and an optional backup,
  base64 as `vordr-release public-key` prints them: hybrid, or Ed25519 alone. Checked (1,984 or 32 bytes, the backup
  not the same holder as the key and only with it, a hybrid key only where ML-DSA is there), stored like any option: they are public. Empty removes them. Never taken from the hub.
- **The button "Add host"** on the integration's page starts the install
  ([ADR-0185](../docs/adr/0185-the-agent-install-starts-from-an-add-host-button-and-stores-no-subentry.md)): the
  config flow names the subentry type `host` (`async_get_supported_subentry_types`), and the button opens its subentry
  flow (`AddHostFlow` in `config_flow.py`), which only administrators can start. Every entry offers it. The flow stores
  nothing, no option and no subentry: the hub's registry stays the one list of hosts. It ends with an abort whose code
  has a text in `config_subentries.host.abort`, success included; what the person can correct (host, port, user,
  node, the login, sudo) shows in the form as an error (`config_subentries.host.error`). The options menu offers no
  install.
- **Steps** (the subentry flow's step ids in brackets):

| Step | What it does | Ends with |
|---|---|---|
| Start (`user`) | the SSH library installed, entry loaded, operator key stored, hub connected, its status names `agent_download`; each checked before the form shows. The form names the role the hub asks for (`vordr-hub client-role <client> --role admin`): the hub's status does not tell a client its role | `install_needs_ssh_library`, `entry_not_loaded`, `install_needs_operator_key` (names Configure → Operator keys), `hub_not_connected`, `hub_without_download` |
| Target (`user`) | host, SSH port, user (`root`), node (empty: the host's own name) | form errors; `ssh_unreachable`, `ssh_timeout`, `ssh_failed` |
| Host key (`host_key`) | fetched without logging in (`asyncssh.get_server_host_key`), asking for ED25519, then ECDSA, then RSA with SHA-2 signatures, never `ssh-rsa` with SHA-1 signatures ([ADR-0186](../docs/adr/0186-the-ssh-install-asks-for-the-ed25519-host-key-first-and-never-for-sha-1-signatures.md)); shown as algorithm and SHA256 fingerprint with the host's file to compare it with (`ssh-keygen -lf /etc/ssh/ssh_host_<type>_key.pub`); the login asks for the same types and accepts only the confirmed key; a menu: the same (`login`), or stop (`host_key_rejected`) | `host_key_rejected` |
| Login (`login`) | password or pasted private key with its passphrase, sudo's password (empty: the login password); the login accepts only the confirmed key, nothing goes to a `known_hosts` file | form errors `ssh_auth_failed`, `ssh_key_invalid`, `sudo_failed`, `sudo_needs_password`; `ssh_host_key_changed` |
| Probe | as the user, `key=value` facts: `uname -s`, `uname -m`, `id -u`, systemd, `apt-get`, `curl`/`wget`, `sha256sum`, `base64`, `mktemp`, `timeout`, `systemd-run`, `sudo`; then `sudo -k -n true`, else `sudo -k -S` with the password on stdin | `not_linux`, `unknown_arch`, `no_systemd`, `no_apt`, `no_download_tool`, `missing_tools`, `no_sudo`, `probe_failed` |
| Release | `agent_download` for `linux/<arch>` (`x86_64` → `amd64`, `aarch64` → `arm64`, `armv7l`/`armv8l` → `arm`); the operator's signature over `vordr/agent-manifest/v1\0` + manifest with the stored keys, each in its form; the manifest read as strictly as the agent's `VerifyManifest`; file, SHA-256 and size only from it; the download path must open that file; not older than the newest release an install of this entry took (kept in `.storage/vordr.agent_release.<entry_id>`, compared as the agent's `NewerRelease`) | the hub's codes (`role_forbids` with `vordr-hub client-role <client> --role admin`, `no_release`, `too_many_downloads`, …), `hub_refused`, `manifest_signature_invalid`, `manifest_invalid`, `no_binary_for_platform`, `release_too_old`, `download_invalid` |
| Install (`install`, progress) | as root, as a transient service of its own (`systemd-run --pipe --wait --collect`), outside the login session; one script, with no `${…}` and no `$$` in it or its values, as systemd expands them in a service's command line; a private temporary folder (`mktemp -d`, umask 077, refused if nothing may run from it); download over HTTPS from the integration's host and port with the hub's CA if it has one, the URL read from a file in that folder (`curl -K`, `wget -i`), bounded by the signed size (`curl --max-filesize`, `ulimit -f` for both) and in time (`curl --max-time 900`, `timeout 900 wget`); both give up on a connection after 20 s (`--connect-timeout`, wget with `--tries=1`); curl without a connection made (`%{num_connects}` is 0) stops with `download_unreachable`, every other failure, and every wget failure (wget's exit 4 does not tell a refused connection from a failed TLS handshake), with `download_failed`; size and SHA-256 compared before anything runs; the hub's CA to `/etc/vordr/hub-ca.pem` (compared if there, removed again after a refusal); `vordr-agent install --hub wss://<host>:<port>/v1/tunnel --hub-key <from the answer> --operator-key … [--backup-operator-key] [--node] [--ca-file]`; the folder removed by a trap in every case | `size_mismatch`, `hash_mismatch`, `download_failed`, `download_unreachable`, `download_refused`, `download_too_large`, `ca_differs`, `ca_failed`, `temp_noexec`, `temp_failed`, `bad_input`; the agent's codes as `agent_<code>`, others as `agent_refused`/`agent_failed`; `agent_no_result`, `install_no_result`, `ssh_lost`, `ssh_timeout` |
| Approval (`install`, progress) | only after `agent_installed` and while the hub's status names `approve_host` (5c), and, where the person named the node, only if the agent reports that node; the SSH connection and every secret are gone by then. Waits up to 60 s, looking at the hub's view every second, until its waiting list has the node with exactly the fingerprint the install read on the host, then sends `approve_host`. That fingerprint came over the connection whose host key the person confirmed: the comparison is made by construction | `agent_installed_approved`; `agent_installed_not_approved` with the hub's code; without the feature, for another node than the one named, or when the host does not show up in time, `agent_installed` |
| End (`result`) | the agent's last line `result=installed node=<n> fingerprint=<hex>`; an abort, also on success: no subentry is stored | `agent_installed` with node, fingerprint and version; the repair `waiting_<node>` then names the approval command, and once approved the host is a device of the entry; `agent_installed_approved`: the host is approved and shows as a device shortly |

- **What is read from the host:** only `key=value` fields: the probe's lines, the script's own last line
  (`step=<step> code=<code>`), and after `step=agent exit=<n>` the agent's last line. Prose is never read; a line that is
  not all fields counts as no result. Of each command at most 64 KiB of stdout is read and stderr not at all; a host
  that prints more ends the flow with `host_output_too_long`.
- **Credentials and tokens** live only in the flow object (`AgentInstall`): the login password and the key until the
  login, sudo's password until the install command is sent, the connection until the install ends. asyncssh gets the
  password and the key once, when it asks for them; the open connection keeps neither. sudo's password and the
  download path (it carries the single-use token) go over stdin, never on a command line; on the host the download
  tool reads the path from a file in the private folder. Nothing of it is in the config entry, its options, Home
  Assistant's storage, the logs (also asyncssh's debug log), the diagnostics, a form default or an exception. The flow
  drops it when it ends in any way. Closing the dialog during the login closes the connection at once and ends the
  waiting step with `install_cancelled`: the hub is not asked and nothing runs on the host. Closing it during the
  install cancels the task and closes the connection; the host finishes on its own (the install runs outside the login
  session, also where logind ends a session's processes with `KillUserProcesses=yes`) and removes its temporary folder.
- **Boundary:** `custom_components/vordr/ssh.py` is the only place that speaks SSH; it maps every failure to a code by
  its type and reads nothing from `~/.ssh`, uses no SSH agent and no default keys. `agent_install.py` holds the pure
  parts (checks, scripts, reading), `agent_installer.py` the steps and what they hold, `config_flow.py` the subentry
  flow of "Add host".
- **The client** keeps the `features` of the hub's last status and sends `agent_download`, `approve_host` and
  `hold_release` only to a hub that named them ([ADR-0067](../docs/adr/0067-hub-announces-features.md)); the answer goes to the one who asked,
  never to the coordinator or an entity.

### 6e. AI explanations of failed runs (optional)

When a run fails, an AI Task entity of Home Assistant that the person chose may explain it: a short text, a likely
cause and next steps from fixed lists, and a quote from the run's log as evidence. Advice only: it changes nothing
that Vördr decides, and the hub knows nothing of it
([ADR-0166](../docs/adr/0166-optional-ai-explanations-of-failed-runs-go-through-home-assistants-ai-task-and-only-advise.md)).
`custom_components/vordr/ai_explain.py` holds the pure parts (options, replacements, facts, the check of the answer)
and `Explainer`, which asks; the coordinator hands it every run that ended.

- **Item "AI explanations"** of the options menu (key `ai_explanations`): `entity_id`, an `ai_task` entity, and
  `data_ack`, the confirmation that package names and log excerpts of failed runs go to its provider. Empty: off.
  The form refuses `ai_entity_invalid` (no `ai_task` entity), `ai_data_ack_missing`, `ai_entity_missing` (not there or
  unavailable) and `ai_entity_unsupported` (cannot generate data, or AI Task's action is missing). Emptying the entity
  removes the item's options; the other items' options stay.
- **Which runs:** the result codes in `EXPLAINED`, failures whose log carries the cause. Never `ok`, a refusal
  (`rejected_*`), a decision of Vördr's rules (`precheck_version_flagged`, `precheck_version_too_new`,
  `precheck_decision_needed`, `precheck_vetting_unavailable`, `precheck_not_from_registry`) or a security signal (`precheck_hash_mismatch`,
  `precheck_writable_by_others`, `failed_target_tls`, `failed_target_hostkey`). A test keeps every code in one of the
  two sets.
- **Steps:**

| Step | What happens | Code if not |
|---|---|---|
| Options | an entity chosen and confirmed; without one it is off: nothing is sent, no event, no attribute, and the run is taken so that switching on later does not explain it ([ADR-0184](../docs/adr/0184-with-ai-explanations-off-nothing-is-sent-and-no-event-is-fired.md)); stored options the form would refuse send nothing and are logged once | `not_configured` (off has no code) |
| Excerpt | the run has a log excerpt | `no_excerpt` |
| Entity | in the state machine and not `unavailable`, `supported_features` with generate data (1), the action `ai_task.generate_data` there; checked again right before the call | `entity_missing`, `unsupported` |
| Call | `ai_task.generate_data` through `hass.services.async_call` with `task_name` `vordr_failed_run`, `entity_id`, `instructions` and `structure`, `return_response`; at most 60 s; one question at a time | `no_answer`: a timeout, or whatever the provider raises (caught only there) |
| Answer | `data` with `explanation` (text), `likely_cause` (one value of the list), `next_steps` (values of the list), `quote` (text) | `invalid_answer` |
| Quote | part of the excerpt as it was sent, character for character, runs of white space as one space, 8 to 300 characters | `unverified`: nothing of the answer is shown |

- **What is sent:** instructions in English that name the placeholders, say that the facts are data and ask for the
  explanation in Home Assistant's language (its tag, e.g. `de`), then between the lines `BEGIN RUN FACTS` and
  `END RUN FACTS`: the result code, the verb, the package names of the run's summary (at most 50) and the end of the
  log excerpt (at most 2000 characters). A marker line inside the facts is taken out; control characters go.
- **Replaced before sending** (`redact`), in this order: the hub's URL and host → `<hub>`; the run's host and every
  other host the hub knows, case-insensitive and with the domain after it → `<host>`, `<other-host>`; names in the
  hub's domain when it has two labels or more (`*.site.example` for `hub.site.example`) → `<server>`; the host of any
  other URL, with user and password → `<server>`; IPv4 addresses (four numbers up to 255) and IPv6 addresses (eight
  groups, or fewer with one `::`) → `<ip>`, not a version like `10.0.26100.1`, a time or a MAC address. Replaced first,
  shortened then. Other words go as they are.
- **The fields asked for:** `likely_cause` one of `package_conflict`, `package_source`, `disk_space`, `package_lock`,
  `network`, `configuration`, `service`, `credentials`, `interrupted`, `other`, `unknown`; `next_steps` up to three of
  `retry_later`, `free_disk_space`, `check_package_sources`, `repair_package_manager`, `resolve_conflict_by_hand`,
  `check_service`, `check_configuration`, `check_credentials`, `check_network`, `read_run_log`. With `ok` the
  explanation is put on one line and shortened to 600 characters, and repeated steps go.
- **Result:** the event `vordr_ai_explanation` `{node, job_id, state, code, entity_id}`, with `ok` also
  `likely_cause`, `next_steps`, `explanation` and `quote`; while on, for every run of `EXPLAINED`, also when it cannot
  ask; while off, never.
  The host's `sensor.vordr_<id>_last_run` shows `ai_code`, `ai_entity_id` and with `ok` `ai_likely_cause`,
  `ai_next_steps`, `ai_explanation`, `ai_quote` while it shows that run, out of the recorder; nothing while off. Their
  values are translated like states (`state_attributes` of `last_run`).
- **Bounds:** a run is asked about once (node and job id; the last 256 are kept); an `ok` answer is kept by a digest
  of the entity and the text sent (the last 32), so the same failure on several hosts is asked about once.
- **Never:** a window, a minimum age, a scope, the policy, a button, a repair or a command. Nothing reads the free
  text.
- **Not yet:** release notes and changelogs, a daily limit, the explanation in a push (an automation on the event can
  do that).

### 6f. Notification blueprints

Four automation blueprints in `blueprints/automation/vordr/` turn the events and entities above into notifications
([ADR-0173](../docs/adr/0173-notifications-are-shipped-as-blueprints-the-user-imports.md)). The user imports them
(`ha/README.md`); the integration does not install them and its version does not change with them.

| Blueprint | Starts on | Does |
|---|---|---|
| `problem.yaml` | `vordr_problem` | `message.<language>` of the problem to a notify service; optional wait (a problem that ends or changes inside the wait is dropped), ignored reasons, a note when it ends (without a wait only) |
| `run_failed.yaml` | `vordr_run_finished`, `state` not `ok` | `message.<language>` of the result; filter by kind of run and by ignored results (`ok_reboot_required` by default) |
| `reboot_offer.yaml` | `vordr_run_finished` with `ok_reboot_required`; `vordr_problem` with `reboot_pending` | the text, and the action "Reboot now" where the host has a reboot button; a tap presses that button, or, while the host's reboot window is closed, says from when the reboot runs (ADR-0187) |
| `hub_offline.yaml` | the hub's online entity off for N minutes | a notice, and one when the connection is back |

- Inputs are selectors: the notify service (text), hosts (device selector of this integration, empty means every
  host), the language (`en`, `de`, free text; a language the integration does not ship falls back to English). No
  entity id is written into a blueprint; the reboot offer finds the host's reboot button and reboot sensor through the
  host's device.
- The action appears only where the host offers the reboot (the button exists then). A tap presses the button only if
  the sensor still says that the host needs the reboot and the button is available; otherwise it says that nothing was
  done. Each offer has its own action id and expires after the chosen hours. A blueprint never installs or reboots
  by itself.
- `mode: parallel` for the problem (waits per host) and the reboot offer (a pending tap per host); `queued` for the
  others.
- `ha/tests/test_blueprints.py` loads each blueprint with Home Assistant's blueprint schema, checks its events, event
  fields, reasons, result codes and inputs against the integration, and runs the blueprints against events of the fake
  hub with a mocked notify service.

## 7. Changes to the hub

- Endpoint `/v1/ha` next to `/v1/tunnel`; client registry `clients.json` (0600) separate from the host registry.
- CLI: `clients`, `approve-client`, `reject-client`, `forget-client`, `client-role`; admin codes as with the hosts.
- `HostView` computed in one place (`internal/hub/view.go`, 5a); `/v1/ha` is the only way to HA.
- Commands go through the same `Resolve` as the MQTT commands did before.
- `agent_download` and the download path `/v1/agent-download/` for installing a new host (5b).
- `approve_host` where `hub.yaml` sets `ha_approves_hosts`, for clients with role `admin` (5c).
- For the migration, up to hub 0.5 there was `mqtt.mode: remove`: connect once, delete all own retained topics,
  disconnect.

## 8. Migration

Applies only to an installation that still runs a hub up to 0.5 with MQTT. A new installation sets up the integration
right away (`ha/README.md`).

1. Roll out the hub with `/v1/ha` (0.5); MQTT keeps running.
2. Put the integration into `/config/custom_components/vordr`, restart HA.
3. `mqtt.mode: remove`: the MQTT entities disappear, their IDs become free.
4. Set up the integration, approve it at the hub: devices and entities appear under the same IDs.
   Gap: a few minutes without vordr entities.
5. Hub 0.6 or newer without an `mqtt` section in `hub.yaml`; remove the hub's MQTT account at the broker and its
   password file.
6. Cross-check: all IDs present, the button "Check now" produces a run.

## 9. Testing

- Hub (Go): approval of the client, client cannot approve hosts unless the hub allows it and it has role `admin` (5c:
  every code, the feature with switch and role and again after a role change), snapshot and push, commands with all
  reasons for refusal, revocation disconnects; mutation test on the rights check.
- Integration (Python): `pytest-homeassistant` under Linux, with the HA version that
  `ha/requirements_test.txt` fixes. Config flow including waiting for approval, all entities, `None` → unknown,
  availability, buttons → commands, entity IDs, repair issues. The install over SSH (6d) against a fake hub and a real
  SSH server whose commands run the integration's scripts in a sandbox (`ha/tests/fake_ssh_host.py`). Installing
  Home Assistant's own updates (6c) against update entities of integrations the test plays and a played backup
  integration, including a restart in the middle. The AI explanations (6e) against a played AI Task entity and action,
  no provider. Ruff and Pyright.
- End to end: the Python test starts the real `vordr-hub` binary with a test certificate.

## 10. Stages

| Stage | Content | Done when |
|---|---|---|
| H1 (built) | Hub: `/v1/ha`, client registry and CLI, `HostView`, tests | a test client gets snapshot, pushes and command results; one that is not approved gets nothing |
| H2 (built) | Integration: config flow with approval, connection, entities, de/en, tests | all entities from section 6 in one HA test, IDs proven |
| H3 (built) | Repair issues, diagnostics, `mqtt.mode: remove`, migration (section 8) | the hub runs without MQTT, all IDs unchanged |
| H5 (built) | Protocol 2: codes instead of texts, translations (6b) | every language has every text (`tests/test_texts.py`) |
| H6 (built as a dry run) | Home Assistant's own updates under Vördr's rules: options, plan, first sight, sensor (6c) | every code tested; nothing installs |
| H7 (built, Linux) | Installing the agent on a new host over SSH: operator keys, host key, login, probe, checked release, install (6d) | every end tested against a fake hub and a real SSH server; no credential left anywhere |
| H8 (built) | Installing Home Assistant's own updates under the plan: switch, pause, backup, one at a time with the system last, check before acting, verification, restart, event, last run, repair (6c) | every result tested in Home Assistant's test harness; nothing installs until switched on |
| H9 (built) | Optional AI explanations of failed runs through AI Task: item, checks, replacements, checked quote, event, sensor attributes (6e) | every code tested against a played AI Task; nothing sent until switched on, nothing else changes |

## 11. Decisions

1. Repair issues per host problem: **yes** ([ADR-0024](../docs/adr/0024-repair-issues.md)).
2. Device name "Vördr <node>" also under an own integration: **yes**, the device list is global
   ([ADR-0021](../docs/adr/0021-device-name-vordr-node.md)).
3. Distribution: **through HACS** as `vordr.zip` on every release of the public repository; the integration lives in
   `custom_components/vordr/` at the root of the repository, because HACS checks that layout before it downloads
   anything ([ADR-0144](../docs/adr/0144-the-integration-lives-at-the-repository-root.md), supersedes
   [ADR-0136](../docs/adr/0136-integration-via-hacs-as-a-zip-release.md) and through it
   [ADR-0025](../docs/adr/0025-distribution-via-deploy-tool.md)); copying it by hand to
   `/config/custom_components/vordr` still works (`ha/README.md`).
4. **Remove MQTT from the code entirely** after the migration ([ADR-0026](../docs/adr/0026-remove-mqtt.md)).
5. Home Assistant's own updates: **rules in the integration, closed by default, first as a dry run**
   ([ADR-0158](../docs/adr/0158-home-assistants-own-updates-follow-vordrs-rules-in-the-integration.md)); minimum age
   from first sight, a patch release with the age of its line, firmware and radio at least 14 days
   ([ADR-0159](../docs/adr/0159-the-minimum-age-of-a-home-assistant-update-counts-from-its-first-sight.md));
   a new major version by hand ([ADR-0160](../docs/adr/0160-a-new-major-version-of-a-home-assistant-update-stays-manual.md)).
6. Setting a host up from Home Assistant: **once over SSH, credentials only in the flow's memory, the release checked
   against the operator key entered in Home Assistant and on the host before it runs, approval at the hub**
   ([ADR-0161](../docs/adr/0161-home-assistant-installs-the-agent-once-over-ssh-and-keeps-no-credentials.md));
   **started from the button "Add host", which stores nothing, not even a subentry**
   ([ADR-0185](../docs/adr/0185-the-agent-install-starts-from-an-add-host-button-and-stores-no-subentry.md));
   **approval in Home Assistant only where `hub.yaml` allows it, for role `admin`: in "Add host" and in the waiting
   host's repair**
   ([ADR-0192](../docs/adr/0192-an-admin-home-assistant-may-approve-a-waiting-host-when-the-hub-allows-it.md)).
7. Installing Home Assistant's own updates: **only when switched on, from one entry, with a pause**
   ([ADR-0162](../docs/adr/0162-home-assistants-own-updates-install-only-when-switched-on-and-a-pause-holds-them.md)); **a backup before each**, the entity's own or Home Assistant's automatic backup at most 26 h old
   ([ADR-0163](../docs/adr/0163-a-backup-before-every-automatic-home-assistant-update.md)); **one at a time, Core, OS and Supervisor last, checked again before acting, verified by the
   version, across restarts** ([ADR-0164](../docs/adr/0164-home-assistant-updates-install-one-at-a-time-with-core-os-and-supervisor-last.md)); **a failure stays until an install of it goes through**
   ([ADR-0165](../docs/adr/0165-a-failed-home-assistant-update-stays-until-an-install-of-it-goes-through.md)).
8. AI: **optional, in the integration through Home Assistant's AI Task, for failed runs, advice only**, with the
   site's names replaced and the quote checked; the hub stays without AI and API keys
   ([ADR-0166](../docs/adr/0166-optional-ai-explanations-of-failed-runs-go-through-home-assistants-ai-task-and-only-advise.md));
   **off means silent**: no call and no event
   ([ADR-0184](../docs/adr/0184-with-ai-explanations-off-nothing-is-sent-and-no-event-is-fired.md)).
9. Home Assistant's own updates, refined: **a newer release of a line inherits the line's age, with 2 days of its own**
   ([ADR-0179](../docs/adr/0179-a-newer-release-of-a-version-line-inherits-the-lines-age-with-two-days-of-its-own.md));
   **device firmware and radio wait at least 14 days**
   ([ADR-0180](../docs/adr/0180-device-firmware-and-the-radio-adapter-wait-at-least-14-days.md)), **install without a
   backup of Home Assistant**
   ([ADR-0181](../docs/adr/0181-device-firmware-and-the-radio-adapter-install-without-a-backup-of-home-assistant.md))
   and **get 2 hours to report their version**
   ([ADR-0183](../docs/adr/0183-device-firmware-and-the-radio-adapter-get-two-hours-to-report-their-version.md)); **the
   repair's fix installs at once**
   ([ADR-0182](../docs/adr/0182-the-repairs-fix-installs-a-failed-home-assistant-update-at-once.md)).

## 12. Result of the migration

After the migration (section 8), all entity IDs stand unchanged under the platform `vordr`; only
`sensor.vordr_hub_connection` is new, no MQTT devices remain. The display names follow the system language of HA; under
MQTT they were fixed German ([ADR-0075](../docs/adr/0075-display-names-follow-system-language.md)).
