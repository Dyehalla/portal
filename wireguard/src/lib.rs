//! Embeddable userspace WireGuard devices.
//!
//! A [`Device`] owns one virtual interface, one UDP listen port, its peer
//! registry and a configurable group of packet workers.

mod access;
mod device;
mod discovery;
mod path;
mod relay;
pub use path::PeerPath;
pub use relay_protocol::{Session as RelaySession, TUN_MTU as RELAY_TUN_MTU};
mod platform;
mod runtime;

pub use access::{AccessControl, AccessRules, PeerAccess, TransitRole};
pub use device::{
    AllowedIp, AllowedIpParseError, Device, DeviceConfig, DeviceError, DeviceStats, PeerConfig,
    PeerKey, PeerStats,
};
