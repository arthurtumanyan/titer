# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The titer container image (docs/INSTALL.md "Container image"): one static binary (musl), built on
# Alpine, in an image with nothing else. Built from the top of the source tree:
#   docker build -f packaging/container/Dockerfile -t titer .        (make container)
# the base image by tag and digest (a tag a registry replaced is not used; the digest of alpine:3.24 as pulled on
# 2026-11-05)
ARG ALPINE=3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

FROM alpine:${ALPINE} AS build
RUN apk add --no-cache bash build-base linux-headers
WORKDIR /src
COPY . .
# CHECK=1 runs the unit tests in the build (make test needs python3, py3-yaml, procps-ng, util-linux)
ARG CHECK=0
# FEATURES: the feature set of the build (an ARG is in the environment of RUN, where an empty one would be the
# Makefile's FEATURES too)
ARG FEATURES=full
RUN if [ "$CHECK" = 1 ]; then apk add --no-cache coreutils procps-ng python3 py3-yaml util-linux \
      && make test FEATURES="$FEATURES"; fi \
 && make static FEATURES="$FEATURES" \
 && strip titer \
 && ./titer -V
# the image's file system: the binary (stripped: no symbol table, no debug information), titerctl, the configuration and the example configurations of the build's
# features (/etc/titer/examples), the licence and the third-party notices (/usr/share/doc/titer), the user titer
# (65532, no shell), /run/titer for the control socket
RUN mkdir -p /out/usr/sbin /out/etc/titer /out/run/titer \
 && install -m 755 titer /out/usr/sbin/titer \
 && ln -s titer /out/usr/sbin/titerctl \
 && install -m 644 packaging/container/titer.conf packaging/container/rules.conf /out/etc/titer/ \
 && make install-examples DESTDIR=/out SYSCONFDIR=/etc FEATURES="$FEATURES" \
 && make install-licences DESTDIR=/out LICENSEDIR=/usr/share/doc/titer \
 && echo 'titer:x:65532:65532:titer:/nonexistent:/sbin/nologin' > /out/etc/passwd \
 && echo 'titer:x:65532:' > /out/etc/group \
 && chown 65532:65532 /out/run/titer && chmod 750 /out/run/titer \
 && echo 'check:check' > /tmp/proxy_users && sed 's,^proxy_users .*,proxy_users /tmp/proxy_users,' \
      /out/etc/titer/titer.conf > /out/etc/titer/check.conf \
 && /out/usr/sbin/titer -t -c /out/etc/titer/check.conf && rm /out/etc/titer/check.conf

FROM scratch
COPY --from=build /out/ /
USER 65532:65532
# HTTP proxy, SOCKS5 proxy
EXPOSE 3910 1080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/sbin/titerctl", "stats"]
ENTRYPOINT ["/usr/sbin/titer"]
CMD ["-c", "/etc/titer/titer.conf"]
# the title, description and licence expression of the image (TITLE, DESCRIPTION, LICENSES)
ARG TITLE=titer
ARG DESCRIPTION="Hostname-aware traffic router that never decrypts"
ARG LICENSES="AGPL-3.0-only AND MIT"
LABEL org.opencontainers.image.title="$TITLE" \
      org.opencontainers.image.description="$DESCRIPTION" \
      org.opencontainers.image.licenses="$LICENSES" \
      org.opencontainers.image.url="https://titer.network"
