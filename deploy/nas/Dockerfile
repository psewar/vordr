# The agent in a container on a NAS (ADR-0271, ADR-0272, ADR-0273), from the binary of a signed release:
#
#   docker build --build-arg BINARY=vordr-agent-linux-amd64 -f deploy/nas/Dockerfile -t vordr-agent-nas <folder>
#
# where <folder> holds that binary. The image is needed once: the agent updates itself in the state volume under
# vordr-agent supervise. A new image only brings a new supervisor; a binary newer than the image's stays in place.
FROM alpine:3
ARG BINARY=vordr-agent-linux-amd64
COPY ${BINARY} /usr/local/bin/vordr-agent
RUN chmod 0755 /usr/local/bin/vordr-agent    # COPY --chmod needs BuildKit, which an older engine lacks
ENTRYPOINT ["/usr/local/bin/vordr-agent", "supervise", "--exe", "/var/lib/vordr/bin/vordr-agent", "--"]
CMD ["run", "--config", "/etc/vordr/agent.yaml"]
