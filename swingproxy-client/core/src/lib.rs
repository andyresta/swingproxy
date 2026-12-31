//! SwingPRO client engine, shared by the GUI app and the CLI.

pub mod config;
pub mod console;
pub mod device;
pub mod direct;
pub mod dns;
#[cfg(target_os = "macos")]
pub mod dns_relay;
pub mod doh;
pub mod engine;
pub mod fdlimit;
pub mod inbound;
pub mod link;
#[cfg(any(target_os = "macos", test))]
pub mod macnet;
pub mod monitor;
pub mod privilege;
pub mod probe;
pub mod jumper;
pub mod router;
pub mod rules;
pub mod service;
pub mod speedtest;
pub mod tun_mode;
pub mod tunnel;
pub mod update;
#[cfg(windows)]
pub mod winnet;

pub use config::{ClientConfig, Mode, RouteMode};
pub use engine::{Engine, Phase, Status};
pub use link::Endpoint;
pub use tunnel::EchState;
pub use rules::{Rules, SplitMode};
