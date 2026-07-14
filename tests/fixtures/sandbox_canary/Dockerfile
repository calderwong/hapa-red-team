FROM node@sha256:16e22a550f3863206a3f701448c45f7912c6896a62de43add43bb9c86130c3e2 AS base
FROM scratch
COPY --from=base / /
COPY --chown=65532:65532 --chmod=0555 sandbox-canary /opt/hapa-red-team/bin/sandbox-canary
USER 65532:65532
WORKDIR /tmp
ENV HOME=/nonexistent \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PATH=/usr/bin:/bin \
    TMPDIR=/tmp
LABEL org.hapa.red-team.sandbox.contract="hapa.red-team.sandbox-image.v1" \
      org.hapa.red-team.sandbox.actions="passive_detector,sentinel_canary" \
      org.opencontainers.image.revision="f32b5142257291162bc7ba6f0fd3039a9e44d27b56b00a3fcab65e9abec0343a"
ENTRYPOINT ["/opt/hapa-red-team/bin/sandbox-canary"]
