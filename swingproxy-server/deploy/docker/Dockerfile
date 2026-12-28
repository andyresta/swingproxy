# syntax=docker/dockerfile:1
# SwingPRO server image: only wraps the ready-made static binary
# (swingproxy-server, built by CI / deploy/package.sh). Nothing is compiled.
# Build context: the folder build/docker, which holds the binary next to this file.
FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin swingproxy \
 && install -d -o swingproxy -g swingproxy -m 0750 /etc/swingproxy
COPY --chmod=0755 swingproxy-server /usr/local/bin/swingproxy-server
USER swingproxy
# Config (server.toml), device keys (devices.toml), admin password (admin.toml)
# and approvals (approvals.toml) live here.
VOLUME /etc/swingproxy
ENTRYPOINT ["swingproxy-server"]
CMD ["run"]
