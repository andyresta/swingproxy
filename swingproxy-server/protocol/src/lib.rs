//! SwingProxy wire protocol.
//!
//! One WebSocket connection (normally `wss://` on port 443, behind nginx or
//! terminated by the server itself) carries many logical streams:
//!
//! * every WebSocket *binary* message is exactly one [`frame`];
//! * the client opens TCP streams (`OPEN_TCP`) and UDP sessions (`OPEN_UDP`);
//! * TCP streams use credit based flow control (`WINDOW`) so one slow
//!   download can never make the others stall or blow up memory.
//!
//! Both the client and the server use this crate, so the two sides can never
//! disagree about the format.

pub mod addr;
pub mod frame;
pub mod hub;
pub mod mux;
pub mod speed;
pub mod ws;

pub use addr::Addr;
pub use mux::{Counters, Inbound, Mux, MuxStream, PendingTcp, PendingUdp, Role, UdpSender, UdpSession};

/// Bumped whenever the wire format changes in an incompatible way.
pub const PROTOCOL_VERSION: u32 = 1;

/// HTTP header the client uses to tell the server which protocol it speaks.
pub const VERSION_HEADER: &str = "x-swingproxy-version";

/// Which computer is connecting, so the server admin can tell PCs apart and
/// allow each one. All optional: older clients send none of them.
/// A stable random-looking id of this computer (hex, derived from the OS machine id).
pub const DEVICE_ID_HEADER: &str = "x-swingpro-device-id";
/// The computer name (ASCII; other characters become `?`).
pub const DEVICE_NAME_HEADER: &str = "x-swingpro-device-name";
/// Operating system and architecture, e.g. `windows x86_64`.
pub const DEVICE_OS_HEADER: &str = "x-swingpro-os";
/// Client app version, e.g. `0.2.9`.
pub const CLIENT_VERSION_HEADER: &str = "x-swingpro-client";

/// Set by the server on a refused handshake (HTTP 403) when this computer
/// still waits for the admin to allow it. Value: `pending`.
pub const APPROVAL_HEADER: &str = "x-swingpro-approval";
