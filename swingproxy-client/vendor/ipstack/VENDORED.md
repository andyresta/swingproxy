# ipstack 1.0.1 (vendored, patched)

Copy of ipstack 1.0.1 from crates.io (Apache-2.0, see LICENSE), the TCP/IP
stack tun2proxy uses. Used through `[patch.crates-io]` in
`swingproxy-client/Cargo.toml`. Removed: scripts/, rustfmt.toml.

Changes (search for "SwingPRO patch"):

* `src/stream/tcp.rs`, `poll_shutdown`: when the remote side (the
  destination, through SwingPRO) closes while data to the app is still
  unacknowledged, the FIN waits for the ACK. ACKs only wake `write_notify`,
  so the shutdown was never polled again: the FIN was not sent and the app
  hung until the session timeout (seen as ~120-600 s waits in full VPN
  mode). The shutdown waker is now registered in `write_notify` too.
  Regression test: `swingproxy-core`, `tun_close::fin_after_unacked_data`.
* `src/stream/tcb.rs`, `src/stream/tcp.rs`: segments to the app never
  exceed the MSS from its SYN. ipstack sized them by the TUN's MTU only
  (65535 on Windows), so traffic of WSL, Docker and other VMs, which goes
  through a 1500-byte virtual adapter, was dropped there (DF set): e.g.
  `docker pull` hung after the TLS Client Hello. Without an MSS option the
  MTU decides, as before. Regression test: `swingproxy-core`,
  `tun_mss::segments_respect_the_apps_mss`.
* `build.rs`: copying wintun.dll for the examples is no longer fatal.

To update: copy the new release over this folder, check whether upstream
fixed the shutdown wake-up and the MSS (then drop those patches), keep this file.
