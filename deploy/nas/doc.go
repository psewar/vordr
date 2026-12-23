// Package nas holds no Go code: it is the home of the files that run the agent in a container on a NAS
// (ADR-0271, ADR-0272, ADR-0273) and of their tests.
//
//   - compose.yaml: the agent and the proxy, without capabilities, published ports or a writable root; DSM's files
//     mounted read-only below /host.
//   - Dockerfile: the agent's image, with vordr-agent supervise as its first process.
//   - agent.yaml.example: the agent's configuration in that container.
//   - haproxy.cfg: the allowlist proxy in front of the container engine's socket. It lets through the list of the
//     running containers and an image's inspect by its id, nothing else.
package nas
