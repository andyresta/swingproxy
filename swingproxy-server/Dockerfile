# syntax=docker/dockerfile:1
# SwingProxy server image. Normally used through docker-compose.yml + deploy/setup.sh.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/swingproxy-server /swingproxy-server

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin swingproxy \
 && install -d -o swingproxy -g swingproxy -m 0750 /etc/swingproxy
COPY --from=build /swingproxy-server /usr/local/bin/swingproxy-server
USER swingproxy
# Config (server.toml) and device keys (devices.toml) live here.
VOLUME /etc/swingproxy
ENTRYPOINT ["swingproxy-server"]
CMD ["run"]
