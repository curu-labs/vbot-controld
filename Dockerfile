# Pure-Go VBot Control Plane & Provisioner multi-target build
# Targets:
#   - controld      -> ghcr.io/curu-labs/vbot-controld
#   - provisionerd  -> ghcr.io/curu-labs/vbot-provisionerd
#   - sandboxd      -> static binary copied into office machine images

FROM golang:1.26-alpine AS build-base
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

FROM build-base AS build-controld
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags="-s -w" -o /out/controld ./cmd/controld

FROM build-base AS build-provisionerd
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags="-s -w" -o /out/provisionerd ./cmd/provisionerd

FROM build-base AS build-sandboxd
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath -ldflags="-s -w" -o /out/sandboxd ./cmd/sandboxd

FROM alpine:3.20 AS controld
RUN apk add --no-cache ca-certificates
COPY --from=build-controld /out/controld /usr/local/bin/controld
EXPOSE 8787
ENTRYPOINT ["controld"]

FROM docker:27-cli AS provisionerd
COPY --from=build-provisionerd /out/provisionerd /usr/local/bin/provisionerd
EXPOSE 8795
ENTRYPOINT ["provisionerd"]

FROM alpine:3.20 AS sandboxd
RUN apk add --no-cache ca-certificates
COPY --from=build-sandboxd /out/sandboxd /usr/local/bin/sandboxd
ENTRYPOINT ["sandboxd"]
