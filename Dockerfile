# syntax=docker/dockerfile:1
# Targets:
#   - controld      -> ghcr.io/curu-labs/vbot-controld
#   - provisionerd  -> ghcr.io/curu-labs/vbot-provisionerd
#   - sandbox       -> ghcr.io/curu-labs/vbot-sandbox

FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /web
COPY web/admin/package.json web/admin/package-lock.json web/admin/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY web/admin/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26.2-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download
COPY . .
# 管理后台前端产物先于 go build 就位，供 web/embed.go 的 go:embed 使用。
COPY --from=web-builder /web/dist /src/web/admin/dist
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    sh -eu -c 'for cmd in controld provisionerd sandboxd; do go build -trimpath -ldflags="-s -w" -o "/out/${cmd}" "./cmd/${cmd}"; done'

FROM alpine:3.20 AS runtime-base
RUN apk add --no-cache ca-certificates tzdata

FROM runtime-base AS controld
COPY --from=builder /out/controld /usr/local/bin/controld
EXPOSE 8787
ENTRYPOINT ["controld"]

FROM runtime-base AS provisionerd
COPY --from=builder /out/provisionerd /usr/local/bin/provisionerd
EXPOSE 8795
ENTRYPOINT ["provisionerd"]

FROM debian:bookworm-slim AS sandbox
RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates tzdata curl git jq ripgrep python3 bash \
      chromium tigervnc-standalone-server websockify novnc \
      dbus-x11 xfwm4 xfce4-session xfce4-panel xfdesktop4 xfce4-terminal thunar \
      adwaita-icon-theme fonts-wqy-zenhei && \
    rm -rf /var/lib/apt/lists/* && \
    if [ -f /usr/share/applications/chromium.desktop ]; then \
      sed -i 's|^Exec=/usr/bin/chromium |Exec=/usr/bin/chromium --no-sandbox --disable-dev-shm-usage |g' /usr/share/applications/chromium.desktop; \
    fi && \
    useradd -m -u 1000 -s /bin/bash box && \
    mkdir -p /workspace && chown box:box /workspace

ARG TARGETARCH
ARG VBOT_RUNNER_VERSION=v0.4.0
ARG VBOT_RUNNER_DOWNLOAD_BASE=https://github.com/curu-labs/agent-core/releases/download
LABEL io.curu-labs.vbot-runner.version="${VBOT_RUNNER_VERSION}"
RUN set -eu; \
    asset="vbot-runner-${VBOT_RUNNER_VERSION}-linux-${TARGETARCH}"; \
    base="${VBOT_RUNNER_DOWNLOAD_BASE}/${VBOT_RUNNER_VERSION}"; \
    curl -fsSL --retry 3 -o "/tmp/${asset}" "${base}/${asset}"; \
    curl -fsSL --retry 3 -o "/tmp/${asset}.sha256" "${base}/${asset}.sha256"; \
    (cd /tmp && sha256sum -c "${asset}.sha256"); \
    install -m 0755 "/tmp/${asset}" /usr/local/bin/vbot-runner; \
    rm -f "/tmp/${asset}" "/tmp/${asset}.sha256"

COPY --from=builder /out/sandboxd /usr/local/bin/sandboxd

COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/machine-entrypoint
#!/bin/bash
set -eu
# Kubernetes supplies Runner arguments. The Docker driver uses environment variables.
if [ "$#" -eq 0 ]; then
  set -- --connect "${VBOT_CONTROL_WS%/}/ws/runner" --runner-id "$VBOT_RUNNER_ID" --workspace /workspace --mode vm
  if [ -n "${VBOT_RUNNER_TOKEN:-}" ]; then
    set -- "$@" --token "$VBOT_RUNNER_TOKEN"
  fi
fi
# Keep device credentials out of the environment inherited by desktop processes,
# while passing the token exclusively to sandboxd. Runner starts independently
# without blocking on websockify; sandboxd probes 127.0.0.1:6080 before registering.
_vbot_tunnel_token="${VBOT_RUNNER_TOKEN:-}"
unset VBOT_RUNNER_TOKEN
Xvnc :10 -rfbport 5910 -geometry 1280x800 -SecurityTypes None -localhost yes >/tmp/xvnc.log 2>&1 &
for _ in $(seq 1 50); do
  [ -S /tmp/.X11-unix/X10 ] && break
  sleep 0.1
done
unset SESSION_MANAGER DBUS_SESSION_BUS_ADDRESS
dbus-run-session -- startxfce4 >/tmp/xfce4.log 2>&1 &
websockify --web=/usr/share/novnc 127.0.0.1:6080 127.0.0.1:5910 >/tmp/novnc.log 2>&1 &
VBOT_RUNNER_TOKEN="$_vbot_tunnel_token" sandboxd -addr 127.0.0.1:9330 -workspace /workspace -display :10 >/tmp/sandboxd.log 2>&1 &
unset _vbot_tunnel_token
exec vbot-runner "$@"
SCRIPT

USER box
WORKDIR /workspace
ENV HOME=/home/box \
    DISPLAY=:10 \
    VBOT_AUTO_CHROMIUM=1

ENTRYPOINT ["/usr/local/bin/machine-entrypoint"]
