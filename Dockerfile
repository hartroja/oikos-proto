# syntax=docker/dockerfile:1

# ==============================================================================
# Oikos Protocol Multi-Arch Pure-Go Container Build (linux/amd64 & linux/arm64)
# Build server:  docker build --target oikosd -t oikosd .
# Build relay:   docker build --target oikos-relay -t oikos-relay .
# ==============================================================================

FROM --platform=$BUILDPLATFORM golang:1.27 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=v0.2.0

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Compile native binaries for TARGETOS/TARGETARCH + browser WebAssembly PWA bundle
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
      go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/oikosd ./cmd/oikosd && \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
      go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/oikos-relay ./cmd/oikos-relay && \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
      go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/oikosctl ./cmd/oikosctl && \
    mkdir -p /pwa && \
    CGO_ENABLED=0 GOOS=js GOARCH=wasm \
      go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
      -o /pwa/oikos-web.wasm ./cmd/oikos-web && \
    GOROOT_PATH="$(go env GOROOT)" && \
    if [ -f "${GOROOT_PATH}/lib/wasm/wasm_exec.js" ]; then \
      cp "${GOROOT_PATH}/lib/wasm/wasm_exec.js" /pwa/wasm_exec.js; \
    else \
      cp "${GOROOT_PATH}/misc/wasm/wasm_exec.js" /pwa/wasm_exec.js; \
    fi && \
    cp cmd/oikos-web/pwa/index.html /pwa/index.html && \
    cp cmd/oikos-web/pwa/manifest.json /pwa/manifest.json && \
    cp cmd/oikos-web/pwa/sw.js /pwa/sw.js

# Pre-create writable directories owned by distroless nonroot (65532:65532)
RUN mkdir -p /staging/data /staging/config && chown -R 65532:65532 /staging

# ------------------------------------------------------------------------------
# Target 1: oikosd (Household Home Server — Raspberry Pi or x86_64)
# Includes bundled static PWA files in /pwa for optional local-network serving
# ------------------------------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot AS oikosd

COPY --from=builder --chown=65532:65532 /staging/data /data
COPY --from=builder --chown=65532:65532 /staging/config /config
COPY --from=builder /out/oikosd /usr/local/bin/oikosd
COPY --from=builder /out/oikosctl /usr/local/bin/oikosctl
COPY --from=builder /pwa /pwa

ENV OIKOS_POLICY=/config/policy.toml \
    OIKOS_DATA_DIR=/data \
    OIKOS_BIND=0.0.0.0:41641 \
    OIKOS_PWA_DIR=/pwa \
    OIKOS_PWA_LISTEN=

VOLUME ["/data", "/config"]
EXPOSE 41641/udp 8088/tcp

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/oikosd"]

# ------------------------------------------------------------------------------
# Target 2: oikos-relay (Self-Hosted WebSocket Relay + Bundled Static PWA)
# Serves /relay, /ping, /generate_204 AND static PWA assets at / on one port
# ------------------------------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot AS oikos-relay

COPY --from=builder /out/oikos-relay /usr/local/bin/oikos-relay
COPY --from=builder /pwa /pwa

ENV OIKOS_RELAY_LISTEN=:3340 \
    OIKOS_RELAY_PWA_DIR=/pwa

EXPOSE 3340/tcp

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/oikos-relay"]
