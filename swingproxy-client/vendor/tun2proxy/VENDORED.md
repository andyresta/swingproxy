# tun2proxy 0.8.7 (vendored, patched)

Copy of tun2proxy 0.8.7 from crates.io (MIT, see LICENSE), used through
`[patch.crates-io]` in `swingproxy-client/Cargo.toml`. Files not needed to
build were removed (apple/, tests/, scripts/, build scripts).

Changes: `build.rs` (copying wintun.dll is no longer fatal), and
`src/session_hook.rs` plus two calls in `src/lib.rs`
(`session_hook::notify`), so SwingPRO's connection monitor knows which app
socket each proxy connection comes from. The bytes sent are unchanged; with
no hook set the calls do nothing.

To update: copy the new release over this folder, re-apply the patch
(search for `session_hook`), keep this file.
