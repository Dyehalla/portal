use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// JSON operations accepted by the local management API.
#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum ManagementRequest {
    Connect {
        peer_device_id: String,
    },
    VpnConnect {
        device_id: String,
    },
    VpnDisconnect,
    VpnSetExit {
        enabled: bool,
        #[serde(default)]
        uplink: Option<String>,
    },
    PeerUpsert {
        public_key: String,
        #[serde(default)]
        preshared_key: Option<SecretText>,
        #[serde(default)]
        endpoint: Option<SocketAddr>,
        #[serde(default)]
        keepalive_seconds: Option<u64>,
        #[serde(default)]
        allowed_ips: Vec<String>,
    },
    PeerRemove {
        public_key: String,
    },
    EndpointSet {
        public_key: String,
        endpoint: SocketAddr,
    },
    EndpointClear {
        public_key: String,
    },
    PeerStats {
        public_key: String,
    },
    Status,
    Health,
    Stats,
    List,
    Shutdown,
}

/// String wrapper that clears a deserialized preshared key when it is dropped.
#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub struct SecretText(pub String);

impl Drop for SecretText {
    /// Erase the preshared key bytes from the request model.
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// JSON response returned for a successful or rejected management command.
#[derive(Deserialize, Serialize)]
pub struct CommandResponse {
    pub message: String,
}
