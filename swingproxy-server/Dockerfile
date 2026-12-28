# syntax=docker/dockerfile:1
# Image SwingPRO server dari git clone, TANPA compile: `docker compose up -d --build`
# mengunduh binary rilis GitHub Actions (server-v<versi>, binary statis) dan
# mengecek checksum-nya. Versinya = `version` di Cargo.toml checkout ini, jadi
# `git pull` lalu `docker compose up -d --build` = update. Pin versi lain lewat
# SWINGPROXY_VERSION=0.2.0 di .env.

FROM debian:bookworm-slim AS fetch
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
ARG SWINGPROXY_VERSION=
ARG SWINGPROXY_REPO=andyresta/swingproxy
COPY Cargo.toml /src/Cargo.toml
RUN set -eu; \
    v="${SWINGPROXY_VERSION:-$(sed -n 's/^version *= *"\(.*\)"/\1/p' /src/Cargo.toml | head -n1 | tr -d '\r')}"; \
    a="$(uname -m)"; \
    case "$a" in x86_64|aarch64) ;; *) echo "Arsitektur $a tidak didukung (hanya x86_64, aarch64)." >&2; exit 1 ;; esac; \
    f="swingproxy-server-$a-linux.tar.gz"; \
    u="https://github.com/$SWINGPROXY_REPO/releases/download/server-v$v"; \
    cd /tmp; \
    if ! curl -fsSL --retry 3 -o "$f" "$u/$f" || ! curl -fsSL --retry 3 -o "$f.sha256" "$u/$f.sha256"; then \
      echo "Rilis server-v$v belum ada di github.com/$SWINGPROXY_REPO/releases (CI belum selesai?)." >&2; \
      echo "Tunggu rilisnya, atau pakai versi yang sudah ada: SWINGPROXY_VERSION=... di .env" >&2; \
      exit 1; \
    fi; \
    sha256sum -c "$f.sha256"; \
    tar xzf "$f" swingproxy-server; \
    test "$(./swingproxy-server --version)" = "swingproxy-server $v"; \
    install -m 0755 swingproxy-server /swingproxy-server

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin swingproxy \
 && install -d -o swingproxy -g swingproxy -m 0750 /etc/swingproxy
COPY --from=fetch /swingproxy-server /usr/local/bin/swingproxy-server
USER swingproxy
# Config (server.toml), kunci perangkat (devices.toml), password admin (admin.toml)
# dan izin komputer (approvals.toml).
VOLUME /etc/swingproxy
ENTRYPOINT ["swingproxy-server"]
CMD ["run"]
