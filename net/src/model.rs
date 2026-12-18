use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const PROTOCOL_VERSION: u32 = 3;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub name: String,
    pub is_admin: bool,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub owner_user_id: String,
    pub name: String,
    pub public_key: String,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
    pub endpoints: Vec<SocketAddr>,
    pub created_at: u64,
    #[serde(default)]
    pub online: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterUser {
    pub name: String,
}

// Credentials deliberately do not implement Debug.
#[derive(Serialize, Deserialize)]
pub struct RegisteredUser {
    pub user: User,
    pub access_token: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterDevice {
    pub name: String,
    pub public_key: String,
    #[serde(default)]
    pub endpoints: Vec<SocketAddr>,
}

#[derive(Serialize, Deserialize)]
pub struct RegisteredDevice {
    pub device: Device,
    pub access_token: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateEndpoints {
    pub endpoints: Vec<SocketAddr>,
}

#[derive(Serialize, Deserialize)]
pub struct IssuedToken {
    pub access_token: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerPermissions {
    /// Allowed TCP destination ports on the device publishing this policy.
    pub tcp: Vec<u16>,
    /// Allowed service IDs on that same destination device.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub services: BTreeSet<String>,
}

pub type Permissions = BTreeMap<String, PeerPermissions>;

pub const TERMINAL_SERVICE: &str = "terminal";
pub const FILE_SERVICE: &str = "files";
pub const EXIT_SERVICE: &str = "exit";
pub const SERVICE_TTL_SECONDS: u64 = 90;

pub type ServicePorts = BTreeMap<String, u16>;

impl PeerPermissions {
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.services.is_empty()
    }

    pub fn allows_service(&self, id: &str) -> bool {
        self.services.contains(id)
    }

    pub fn is_subset_of(&self, allowed: &Self) -> bool {
        self.tcp.iter().all(|port| allowed.tcp.contains(port))
            && self.services.is_subset(&allowed.services)
    }

    pub fn merge(&mut self, other: Self) {
        self.tcp.extend(other.tcp);
        self.tcp.sort_unstable();
        self.tcp.dedup();
        self.services.extend(other.services);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceAdvertisement {
    pub ports: ServicePorts,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishExit {
    pub ipv4: bool,
    pub ipv6: bool,
    #[serde(default)]
    pub dns: Vec<IpAddr>,
}

impl PublishExit {
    pub fn is_enabled(&self) -> bool {
        self.ipv4 || self.ipv6
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitAdvertisement {
    pub ipv4: bool,
    pub ipv6: bool,
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevicePolicy {
    pub revision: u64,
    pub permissions: Permissions,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DesiredPolicy {
    pub revision: u64,
    pub permissions: Permissions,
    pub applied_revision: u64,
}

/// Published by the destination agent only after applying its local policy.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishPolicy {
    pub base_revision: u64,
    pub permissions: Permissions,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Peer {
    pub device: Device,
    /// Presence reported by the coordinator from the peer's latest map request.
    #[serde(default)]
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<ServiceAdvertisement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<ExitAdvertisement>,
    pub policy_revision: u64,
    /// Peer -> this device; destination ports belong to this device.
    pub incoming: PeerPermissions,
    /// This device -> peer; destination ports belong to the peer.
    pub outgoing: PeerPermissions,
}

/// Discovery service owned by this coordinator. Empty endpoints use the HTTPS
/// origin's resolved IP addresses with this UDP port (including wildcard binds).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StunService {
    pub port: u16,
    #[serde(default)]
    pub endpoints: Vec<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayService {
    pub version: u8,
    pub port: u16,
    #[serde(default)]
    pub endpoints: Vec<SocketAddr>,
}

impl RelayService {
    pub fn supported(&self) -> bool {
        self.version == relay_protocol::VERSION
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkMap {
    pub protocol_version: u32,
    pub network_id: String,
    pub generation: String,
    pub revision: u64,
    pub generated_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub stun: Option<StunService>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayService>,
    pub user: User,
    pub device: Device,
    pub policy: DevicePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_policy: Option<DesiredPolicy>,
    pub peers: Vec<Peer>,
}

impl NetworkMap {
    pub fn supported_relay(&self) -> Option<&RelayService> {
        self.relay.as_ref().filter(|relay| relay.supported())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestConnection {
    pub peer_device_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RespondConnection {
    pub accept: bool,
}

/// A temporary rendezvous signal, not a WireGuard session or a new access grant.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub request_id: String,
    pub protocol_version: u32,
    pub network_id: String,
    pub generation: String,
    pub revision: u64,
    pub peer: Device,
    /// Existing permissions for the direction requester -> destination.
    pub permissions: PeerPermissions,
    pub target_policy_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_ready: Option<bool>,
    pub expires_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IncomingConnections {
    pub requests: Vec<ConnectionInfo>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_have_stable_json_order_independent_of_insertion_order() {
        let mut permissions = Permissions::new();
        permissions.insert(
            "b".into(),
            PeerPermissions {
                tcp: vec![443],
                services: Default::default(),
            },
        );
        permissions.insert(
            "a".into(),
            PeerPermissions {
                tcp: vec![80],
                services: Default::default(),
            },
        );
        assert_eq!(
            serde_json::to_string(&permissions).unwrap(),
            r#"{"a":{"tcp":[80]},"b":{"tcp":[443]}}"#
        );
    }

    #[test]
    fn tcp_permissions_do_not_grant_services() {
        let permissions: PeerPermissions = serde_json::from_str(r#"{"tcp":[443]}"#).unwrap();
        assert!(!permissions.allows_service(FILE_SERVICE));
    }
}

/// Human approval of access; separate from automatic P2P rendezvous.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestAccess {
    pub source_device_id: String,
    pub target_device_id: String,
    pub permission: PeerPermissions,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideAccess {
    pub accept: bool,
}
#[derive(Serialize, Deserialize)]
pub struct AccessRequest {
    pub id: String,
    pub source: Device,
    pub target: Device,
    pub requester_name: String,
    pub permission: PeerPermissions,
    pub status: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub policy_revision: Option<u64>,
}
