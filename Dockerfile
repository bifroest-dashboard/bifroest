# SPDX-License-Identifier: AGPL-3.0-only
#
# Bifröst – static Go binary on scratch.
# Build stage: runs natively on the build host (--platform=$BUILDPLATFORM) and cross-compiles for
# TARGETOS/TARGETARCH, so multi-arch builds need no emulation. vet, tests and govulncheck must pass
# or the build fails.
# Runtime: scratch + CA bundle only (tzdata is embedded). Non-root UID 10001, read-only rootfs friendly.

# golang:1.27.5-alpine, pinned to its multi-arch index digest; Dependabot keeps tag and digest current.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG GOVULNCHECK_VERSION=v1.11.0
WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
COPY web/ web/
COPY examples/ examples/
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
RUN go install golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION} && \
    go vet ./... && go test -count=1 ./... && govulncheck ./...
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -buildvcs=false -ldflags="-s -w -buildid= -X main.version=${VERSION}" -o /out/bifroest ./cmd/bifroest && \
    go version /out/bifroest | grep -q ": go1\." && \
    mkdir -p /out/config && chown 10001:10001 /out/config && chmod 700 /out/config && \
    printf 'bifroest:x:10001:10001::/config:/sbin/nologin\n' > /out/passwd

FROM scratch
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="Bifröst" \
      org.opencontainers.image.description="Small self-hosted start page: OIDC login, per-user dashboards, service status" \
      org.opencontainers.image.url="https://github.com/bifroest-dashboard/bifroest" \
      org.opencontainers.image.source="https://github.com/bifroest-dashboard/bifroest" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/passwd /etc/passwd
COPY --from=build /out/bifroest /bifroest
COPY --from=build --chown=10001:10001 /out/config /config
COPY LICENSE THIRD_PARTY_NOTICES.md /licenses/
USER 10001:10001
# No BIFROEST_LISTEN / BIFROEST_DATA_DIR here: their defaults are :8080 and /config anyway, and an image-level
# env value would silently override server.listen / server.data_dir from bifroest.yaml.
EXPOSE 8080
VOLUME ["/config"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=2s --retries=3 CMD ["/bifroest", "-health"]
ENTRYPOINT ["/bifroest"]
