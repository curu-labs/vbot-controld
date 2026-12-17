# syntax=docker/dockerfile:1
# Pure-Go VBot Control Plane & Provisioner multi-target build
# Targets:
#   - controld      -> ghcr.io/curu-labs/vbot-controld
#   - provisionerd  -> ghcr.io/curu-labs/vbot-provisionerd
#   - sandboxd      -> ghcr.io/curu-labs/vbot-sandboxd

FROM --platform=$BUILDPLATFORM golang:1.26.2-alpine AS build-base
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY="${GOPROXY}"
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download
COPY . .

FROM build-base AS build-controld
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags="-s -w" -o /out/controld ./cmd/controld

FROM build-base AS build-provisionerd
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags="-s -w" -o /out/provisionerd ./cmd/provisionerd

FROM build-base AS build-sandboxd
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags="-s -w" -o /out/sandboxd ./cmd/sandboxd

FROM alpine:3.20 AS runtime-base
ARG ALPINE_MIRROR=""
RUN if [ -n "${ALPINE_MIRROR}" ]; then \
      sed -i "s|dl-cdn.alpinelinux.org|${ALPINE_MIRROR}|g" /etc/apk/repositories; \
    fi && \
    apk add --no-cache ca-certificates tzdata

FROM runtime-base AS controld
COPY --from=build-controld /out/controld /usr/local/bin/controld
EXPOSE 8787
ENTRYPOINT ["controld"]

FROM runtime-base AS provisionerd
COPY --from=build-provisionerd /out/provisionerd /usr/local/bin/provisionerd
EXPOSE 8795
ENTRYPOINT ["provisionerd"]

FROM runtime-base AS sandboxd
COPY --from=build-sandboxd /out/sandboxd /usr/local/bin/sandboxd
EXPOSE 9330
ENTRYPOINT ["sandboxd"]
