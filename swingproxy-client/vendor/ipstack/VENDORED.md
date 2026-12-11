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
* `build.rs`: copying wintun.dll for the examples is no longer fatal.

To update: copy the new release over this folder, check whether upstream
fixed the shutdown wake-up (then drop the patch), keep this file.
