# syntax=docker/dockerfile:1

# Base images are pinned by digest and written out (no ARG) so that
# Dependabot can update them. Keep the runtime Alpine release equal to the
# one of the erlang image: the bundled runtime links against its OpenSSL.

# --- build ------------------------------------------------------------------
FROM erlang:29.2.1-alpine@sha256:4457b77a9439da412df215c6d7945cdac6bc6a1deedcaea5034e93895e2e282c AS build

ARG GLEAM_VERSION=1.19.2
# From the release's `.sha256` assets; update them with GLEAM_VERSION
# (scripts/check-versions.sh --online verifies them).
ARG GLEAM_SHA256_AMD64=2ba2afb66ca9f6dcc01a4a6e9169b6942963bad6483bec9571ddc078cfe6f41f
ARG GLEAM_SHA256_ARM64=d1d1a9d53f6b317c0563a4806873c8ccace54291ead023373728af379402d4f1
ARG VERSION=dev
ARG TARGETARCH

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
RUN apk add --no-cache curl tar \
 && case "${TARGETARCH:-amd64}" in \
      amd64) arch=x86_64; sha256="${GLEAM_SHA256_AMD64}" ;; \
      arm64) arch=aarch64; sha256="${GLEAM_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && curl -fsSL -o /tmp/gleam.tar.gz "https://github.com/gleam-lang/gleam/releases/download/v${GLEAM_VERSION}/gleam-v${GLEAM_VERSION}-${arch}-unknown-linux-musl.tar.gz" \
 && echo "${sha256}  /tmp/gleam.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/gleam.tar.gz -C /usr/local/bin \
 && rm /tmp/gleam.tar.gz \
 && gleam --version

WORKDIR /src
COPY gleam.toml manifest.toml ./
RUN gleam deps download
COPY . .
RUN scripts/bundle.sh "${VERSION}" container --with-erts \
 && mv "dist/redirect-proxy-${VERSION}-container" /opt/redirect-proxy

# --- runtime ----------------------------------------------------------------
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# Fail the build when the two stages run different Alpine releases (see the
# header): Dependabot bumps each base image on its own.
COPY --from=build /etc/alpine-release /tmp/build-alpine-release

# The pinned digest lags Alpine's security releases (OpenSSL, BusyBox):
# upgrade its packages so the image ships them, as the Trivy gate expects.
# A new PACKAGES_REFRESH value invalidates the cached layer below, which
# would otherwise keep the packages of the build that first cached it: CI
# and the release pass their run, `make docker` the day.
ARG PACKAGES_REFRESH=
RUN build="$(cut -d. -f1,2 /tmp/build-alpine-release)" \
 && runtime="$(cut -d. -f1,2 /etc/alpine-release)" \
 && if [ "${build}" != "${runtime}" ]; then \
      echo "runtime Alpine ${runtime} differs from the erlang image's Alpine ${build}: bump both FROM lines together" >&2; \
      exit 1; \
    fi \
 && rm /tmp/build-alpine-release \
 && apk upgrade --no-cache \
 && apk add --no-cache libstdc++ libgcc ncurses-libs openssl zlib lksctp-tools \
 && apk --purge del apk-tools \
 && addgroup -S -g 10001 redirect-proxy \
 && adduser -S -D -H -u 10001 -G redirect-proxy -h /var/lib/redirect-proxy redirect-proxy \
 && mkdir -p /var/lib/redirect-proxy \
 && chown redirect-proxy:redirect-proxy /var/lib/redirect-proxy

COPY --from=build /opt/redirect-proxy /opt/redirect-proxy
COPY --chmod=0755 packaging/docker/healthcheck.sh /usr/local/bin/healthcheck

ENV RP_STORAGE_DATA_DIR=/var/lib/redirect-proxy \
    RP_SERVER_LISTEN=0.0.0.0 \
    RP_SERVER_PORT=8080 \
    RP_ADMIN_LISTEN=0.0.0.0 \
    RP_ADMIN_PORT=8081 \
    LANG=C.UTF-8

USER 10001:10001
WORKDIR /var/lib/redirect-proxy
VOLUME ["/var/lib/redirect-proxy"]
EXPOSE 8080 8081

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD ["/usr/local/bin/healthcheck"]

ENTRYPOINT ["/opt/redirect-proxy/bin/redirect-proxy"]
CMD ["serve"]
