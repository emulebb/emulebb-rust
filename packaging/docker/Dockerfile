# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e
ARG VERSION=0.1.0
FROM ghcr.io/linuxserver/baseimage-debian:trixie@sha256:d89804a4f637b03d39e57b262d42ae362de362cdc33535cd06cb6cef135e90b3

ARG VERSION
ARG TARGETARCH
LABEL org.opencontainers.image.title="eMuleBB Rust" \
      io.emulebb.image.variant="debian" \
      org.opencontainers.image.source="https://github.com/emulebb/emulebb-rust" \
      org.opencontainers.image.version="${VERSION}"

ENV HOME=/config \
    XDG_CONFIG_HOME=/config \
    XDG_DATA_HOME=/config

# Install the same-run package with its Debian runtime dependencies resolved.
# The release SBOM records resolved versions after the base security refresh.
RUN --mount=type=bind,source=dist/emulebb-rust-v${VERSION}-linux-${TARGETARCH}.deb,target=/tmp/emulebb-rust.deb \
    apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates iproute2 jq procps /tmp/emulebb-rust.deb \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY root/ /
RUN chmod 755 /etc/s6-overlay/s6-rc.d/svc-emulebb-rust/run \
    /usr/lib/emulebb-rust/emulebb-profile-init \
    /usr/local/bin/emulebb-rust-healthcheck

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD ["/usr/local/bin/emulebb-rust-healthcheck"]
EXPOSE 20017/tcp 20019/tcp 20020/udp
VOLUME /config /data
