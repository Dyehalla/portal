//! Structured local API view. Credentials and private configuration stay out of it.
use portal_net::model::ServicePorts;
use serde::Serialize;
use std::{collections::BTreeSet, net::SocketAddr};

#[derive(Serialize)]
pub(crate) struct Snapshot {
    pub setup_available: bool,
    pub mode: &'static str,
    pub healthy: bool,
    pub interface: Interface,
    pub network: Option<Network>,
    pub peers: Vec<Peer>,
    pub services: ServicePorts,
    pub stats: Stats,
    pub terminal: Option<Terminal>,
    pub files: Option<FileService>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn: Option<VpnSnapshot>,
}

#[derive(Serialize)]
pub(crate) struct VpnSnapshot {
    pub role: &'static str,
    pub state: &'static str,
    pub selected_exit_device_id: Option<String>,
    pub uplink: Option<String>,
    pub dns_ready: bool,
    pub reason: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct ServiceStatus {
    pub enabled: bool,
    pub port: u16,
    pub status: &'static str,
}

#[derive(Serialize)]
pub(crate) struct FileService {
    #[serde(flatten)]
    pub service: ServiceStatus,
    pub read_only: bool,
    pub last_error: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct Terminal {
    #[serde(flatten)]
    pub service: ServiceStatus,
    pub user: String,
    pub last_exit: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct Interface {
    pub name: String,
    pub listen: SocketAddr,
    pub public_key: String,
    pub addresses: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct Network {
    pub device_id: String,
    pub device_name: String,
    pub user_id: String,
    pub user_name: String,
    pub network_id: String,
    pub revision: u64,
    pub policy_revision: u64,
    pub policy_pending: bool,
    pub coordinator_connected: bool,
    pub lease_active: bool,
    pub lease_remaining_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<&'static str>,
}

#[derive(Serialize)]
pub(crate) struct Peer {
    pub public_key: String,
    pub device_id: Option<String>,
    pub name: Option<String>,
    /// Ownership is unknown for manually configured peers.
    pub owned: Option<bool>,
    pub endpoint: Option<SocketAddr>,
    pub path: &'static str,
    pub online: Option<bool>,
    pub allowed_ips: Vec<String>,
    pub keepalive_seconds: Option<u64>,
    /// None denotes ordinary WireGuard mode, where Portal TCP ACLs do not apply.
    pub incoming_tcp: Option<Vec<u16>>,
    pub incoming_services: Option<BTreeSet<String>>,
    pub outgoing_tcp: Option<Vec<u16>>,
    pub outgoing_services: Option<BTreeSet<String>>,
    pub services: ServicePorts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit: Option<portal_net::model::ExitAdvertisement>,
    pub traffic: Option<Traffic>,
}

#[derive(Serialize)]
pub(crate) struct Traffic {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
}

#[derive(Serialize)]
pub(crate) struct Stats {
    pub received_udp_packets: u64,
    pub received_tun_packets: u64,
    pub dropped_packets: u64,
    pub timer_send_errors: u64,
    pub udp_send_errors: u64,
}
