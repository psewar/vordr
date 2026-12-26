---
status: proposed
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for an agent in a container on the NAS); proposed by Claude
---

# An agent in a container updates itself under a supervisor

Applies the signed self-update ([ADR-0032](0032-self-update-signed-by-operator.md)) and its update guard
([ADR-0098](0098-update-guard-rolls-back-a-hung-new-agent.md)) to the agent in a container on a NAS
([ADR-0271](0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md)).

## Context and Problem Statement

An agent updates itself from the release the operator signed: it checks the signature, swaps its binary, and an update
guard puts the old one back when the new one does not confirm in time. On Linux the guard is a transient unit started
by `systemd-run`, and systemd restarts the agent. A container has no systemd, and a binary swapped inside the image is
gone when the container is recreated.

Proxy instances in a shared container have `agent_update` off, because the container's own agent updates their binary
(design/proxy-agent.md 4.3). The agent in a container on a NAS is alone in its container; nothing else updates it.

How does it stay on the operator's releases, with the same guard, and without anything that can change the container
from inside?

## Decision Drivers

* The same signed releases and the same guard as every other agent. No second way of signing.
* The agent gets no write access to the container engine ([ADR-0272](0272-container-images-through-an-allowlist-proxy-read-from-the-list-alone.md)).
* A release needs no step on the NAS.
* A rebuilt image never takes the agent back to an older release.

## Considered Options

1. **A supervisor as the container's first process:** `vordr-agent supervise` from the image starts the agent binary
   from the state volume and restarts it when it ends. The agent updates that binary like on Windows, with a detached
   guard.
2. **A new image for each release**, from a registry, pulled in the NAS's container manager by hand.
3. **The agent recreates its own container** with a new image.
4. **The engine's restart policy** in place of a supervisor, with the binary in the volume.

## Decision Outcome

Chosen: **option 1**.

* **Supervisor.** The image's entry point is `vordr-agent supervise --exe <state>/bin/vordr-agent -- run --config …`.
  It is the container's first process:
  * at start it copies the image's own binary to `--exe` when none is there, or when the image's is a newer release.
    It never replaces a newer one with an older one, nor a release with a hand build (not `X.Y.Z`). A hand build in
    place came from an image, since a self-update installs releases only, so it gives way to an image of another
    version. One that does not answer for its version within three attempts of 30 seconds stays: it may be a newer
    release on a device that is busy starting;
  * it starts the update guard again, from the image's binary, when an update is still pending: the guard the agent
    started ended with the container. The guard has its whole window again. When the supervisor just put the image's
    binary in place, there is nothing to watch;
  * it starts the binary at `--exe`, restarts it 5 seconds after it ends, reaps orphaned processes, and passes a stop
    of the container on to it;
  * it knows nothing of the hub or signatures, and of an update only the marker's job.
* **Update.** The agent in the container announces `agent_update` like any agent. The update runs as on Windows: the
  old agent writes the marker, starts the guard as a detached process, swaps the binary at `--exe` and ends. The
  supervisor starts the new one. When the guard acts, it ends the agent's process and the supervisor starts the binary
  the guard put back. A guard whose parent ended belongs to the supervisor, which reaps it.
* **check-config** allows `agent_update` for the driver `synology-dsm-files`, alone of the drivers. The agent takes it
  only under `supervise`: as a systemd instance it would replace the binary of the host's agent, so outside the
  container it logs why and announces no `agent_update`. The supervisor names itself in the agent's environment, and
  the agent believes it only while that process is its parent.
* **Restart by the guard.** Where systemd would restart the unit, the guard sends the supervisor `SIGUSR1`; the
  supervisor ends the agent with `SIGKILL`, as a crash would, and starts the binary in place.
* **Image.** Built from `deploy/nas/Dockerfile` with the binary of a signed release, on Alpine for its CA roots and a
  shell to look around. A new image is only needed for a
  change of the supervisor itself, which is kept small for that reason.

Not chosen:

* **Option 2,** because every release would need a step on the NAS, and a second, unsigned way to ship the agent.
* **Option 3,** because it needs write access to the engine, which is root on the NAS.
* **Option 4,** because the engine restarts a binary that fails at start forever and puts nothing back.

### Consequences

* Good, because the agent on the NAS follows the canary and the releases like every other host, with the same guard.
* Good, because nothing in the container can change the container or the engine.
* Bad, because the supervisor is new code that runs as the container's first process. A flaw in it is fixed only by a
  new image.
* Bad, because the binary lives in the state volume, outside the image. Whoever can write that volume on the NAS
  replaces the agent. Only root on the NAS can.
* Bad, because a binary in the volume that hangs also when asked for its version, with no update pending, stays until
  someone removes it. The log says so.
* Neutral: a rebuilt image with an older release leaves the newer binary in the volume in place.

### Confirmation

* `internal/agent`: the supervisor copies the image's binary only when none, one that does not say its version, or an
  older release is in place, or a hand build and the image's is another version, and never a hand build over a
  release, nor over one that does not answer in time; it starts the guard again for a pending update only; it restarts the binary after it ends, ends it for the guard's
  request, passes SIGTERM on and reaps orphans (a test that reaps only the agent's own id leaves zombies and fails). It
  runs in a process of its own in the test, since it reaps every child. An instance outside the supervisor gets no
  self-update; under it neither root nor `systemd-run` is asked for. The swap, the confirmation and the guard's
  rollback are those of every Linux agent and keep their tests.
* `internal/policy`: `check-config` accepts `agent_update` for `synology-dsm-files` and refuses it for the other
  drivers.
* `deploy/nas`: the Compose project's test checks that both containers have no capability, port or writable root, that
  only the proxy holds the socket, and that every file the driver reads is mounted read-only; the example `agent.yaml`
  passes `check-config`.
