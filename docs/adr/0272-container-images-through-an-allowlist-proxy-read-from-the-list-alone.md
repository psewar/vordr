---
status: proposed
date: 2026-12-23
decision-makers: maintainer (2026-12-23, asked for the container images of a NAS without access to its Docker socket); proposed by Claude
---

# Container images through an allowlist proxy, read from the list alone

Extends [ADR-0113](0113-report-outdated-container-images.md) to an agent that must not hold the container engine's
socket: the agent in a container on a NAS
([ADR-0271](0271-an-agent-in-a-container-on-a-nas-reads-the-device-from-its-own-files.md)).

## Context and Problem Statement

The agent reads the running containers from the engine's unix socket, with `GET` requests only. Whoever holds that
socket can still do anything with it: start a privileged container, mount the host's root. On a host where the agent
runs as root that changes nothing. In a container on a NAS it would turn the container back into root on the NAS.

The agent asks the engine three things today:

* `GET /containers/json`, the running containers;
* `GET /containers/<id>/json`, each container's inspect;
* `GET /images/<ref>/json`, each image's digests, creation time and platform.

The inspect also carries each container's environment, where many services keep their passwords. The agent does not
read it, but a proxy that allows the inspect hands it out. The list already holds what the report needs: name, image
reference, image id and labels (including the Compose project and service). The vulnerabilities inside images
([ADR-0120](0120-known-vulnerabilities-inside-container-images.md)) read files from the containers through the archive
endpoint, which reaches any file of any container.

How does the agent get the images of the NAS, without the socket and without the containers' secrets?

## Decision Drivers

* No process that talks to the network holds the socket.
* The agent can reach nothing of the engine beyond what the report needs. A bug or a compromised agent cannot read a
  container's environment or files.
* The report is the one of ADR-0113: outdated tags, rebuilt tags, built locally.
* No port of the engine opens on the NAS.

## Considered Options

1. **An allowlist proxy** in the agent's Compose project: it holds the socket, lets two exact requests through and
   refuses everything else. The agent reads the list and the images alone, without the inspect.
2. **The same proxy, with the inspect allowed.**
3. **A general socket proxy** that opens sections of the API, such as `CONTAINERS=1`.
4. **The socket mounted into the agent's container.**
5. **The engine's API over TCP with TLS**, published on the NAS.
6. **The engine's files** below its data folder, mounted read-only.

## Decision Outcome

Chosen: **option 1**.

* **Proxy.** A container of the official HAProxy image with a fixed configuration, `deploy/nas/haproxy.cfg`. It holds the socket and
  lets through only, with or without an API version prefix and without a query:
  * `GET /containers/json`;
  * `GET /images/sha256:<64 hex digits>/json`.

  Everything else, other methods (`HEAD` too) included, gets 403. The proxy sits on an internal network of the Compose project with
  the agent alone: no published port, no route out.
* **Agent.** `packages.container_engine: http://<name>:<port>` names the proxy, for the driver `synology-dsm-files`
  only, and with it `packages.containers` is allowed there. Plain HTTP, because the internal network has two members
  and no other way in. On any other host the engine stays the local socket. The inventory of such an instance holds the
  device's images alone: `detect`, `locations` and package updates are refused.
* **List alone.** With `container_engine` the agent builds its report from `/containers/json` and the image inspect by id, and
  never asks for a container's inspect or archive:
  * the image reference is the list's `Image`. Where the engine shows an id there, because the tag was moved since,
    the image is counted as skipped, as one created from an id is today, and not compared;
  * the image's digests and creation time come from the image inspect, as before;
  * Compose project and service come from the list's labels.
* **What needs more stays off** for this driver, and `check-config` refuses it: installs of images
  ([ADR-0119](0119-update-container-images-by-button.md)), which need the inspect and write access; `docker` health
  checks, which read a container's state from the inspect. The packages inside images (ADR-0120) are reported as
  unknown, not as zero.

Not chosen:

* **Option 2,** because the inspect carries the containers' environment.
* **Option 3,** because a section opens the inspect along with the list, and because it is one more image of a third
  party with the socket.
* **Option 4,** because the socket is root on the NAS.
* **Option 5,** because it opens a port of the engine on the NAS, and the engine's TLS knows no read-only client.
* **Option 6,** because the containers' configuration files hold their environment too, and their format is the
  engine's internal one.

### Consequences

* Good, because neither the agent nor the network reaches the engine beyond two requests, and no secret of a container
  passes the proxy.
* Good, because outdated and rebuilt images of the NAS show in Home Assistant as for any host.
* Bad, because the proxy container holds the socket. Its configuration is fixed, it has no port and talks only to the
  agent, but a flaw in HAProxy would reach the socket.
* Bad, because an image whose tag was moved since its container started is not compared until the container is
  recreated.
* Neutral: a proxy that is down or refuses is `engine_unreachable`; there is no socket that could be missing.
* Bad, because the NAS gets no image installs by button and no vulnerabilities inside images.

### Confirmation

* `internal/images`: against the test engine, the list-only path reports name, reference, digests and project, sends
  no request for an inspect or an archive, and counts an id in place of a reference as skipped.
* `deploy/nas`: a test reads the allowlist of `haproxy.cfg` and checks that the two requests pass, and that an inspect,
  an archive, a `POST`, a `HEAD`, a query and a path with a reference in place of an id are refused. With
  `VORDR_TEST_DOCKER=1` it runs the real proxy in the HAProxy image in front of a recorded engine and checks the same,
  and that nothing refused reaches the engine.
* `internal/policy`: `check-config` accepts `container_engine` for `synology-dsm-files` and refuses it for other
  drivers and hosts, a non-HTTP address or one with a path, image installs and `docker` health checks with it.
