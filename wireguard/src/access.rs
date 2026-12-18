//! Optional device-local TCP ACL and VPN transit packet filter.
//! Manual WireGuard devices do not enable it.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use crate::PeerKey;

const MAX_FLOWS: usize = 8192;
const MAX_FLOWS_PER_PEER: usize = 1024;
const MAX_TRANSIT_FLOWS: usize = 16384;
const MAX_TRANSIT_FLOWS_PER_PEER: usize = 4096;
const SYN_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const FIN_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_TRANSIT_TIMEOUT: Duration = Duration::from_secs(60);
const ICMP_TRANSIT_TIMEOUT: Duration = Duration::from_secs(30);

/// VPN transit authorization role applied to packets with an external IPv4 endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TransitRole {
    #[default]
    Disabled,
    Client {
        exit_peer: PeerKey,
    },
    ExitNode {
        allowed_clients: HashSet<PeerKey>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerAccess {
    pub addresses: Vec<IpAddr>,
    pub incoming_tcp: Vec<u16>,
    pub outgoing_tcp: Vec<u16>,
    pub outgoing_services: BTreeMap<u16, Instant>,
}

impl PeerAccess {
    fn allows_outgoing(&self, port: u16, now: Instant) -> bool {
        self.outgoing_tcp.contains(&port)
            || self
                .outgoing_services
                .get(&port)
                .is_some_and(|until| *until > now)
    }

    fn active_service_ports(&self, now: Instant) -> impl Iterator<Item = u16> + '_ {
        self.outgoing_services
            .iter()
            .filter(move |(_, until)| **until > now)
            .map(|(&port, _)| port)
    }

    fn policy_eq(&self, other: &Self, now: Instant) -> bool {
        self.addresses == other.addresses
            && self.incoming_tcp == other.incoming_tcp
            && self.outgoing_tcp == other.outgoing_tcp
            && self
                .active_service_ports(now)
                .eq(other.active_service_ports(now))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessRules {
    pub local_addresses: Vec<IpAddr>,
    pub peers: HashMap<PeerKey, PeerAccess>,
    pub transit: TransitRole,
    /// Additional IPv4 prefixes (network, prefix_len) blocked from transit (e.g. exit host LANs).
    pub blocked_transit_cidrs: Vec<(Ipv4Addr, u8)>,
}

impl AccessRules {
    fn policy_eq(&self, other: &Self, now: Instant) -> bool {
        self.local_addresses == other.local_addresses
            && self.transit == other.transit
            && self.blocked_transit_cidrs == other.blocked_transit_cidrs
            && self.peers.len() == other.peers.len()
            && self.peers.iter().all(|(key, peer)| {
                other
                    .peers
                    .get(key)
                    .is_some_and(|other_peer| peer.policy_eq(other_peer, now))
            })
    }

    fn is_virtual_ipv4(&self, ip: Ipv4Addr) -> bool {
        let addr = IpAddr::V4(ip);
        self.local_addresses.contains(&addr)
            || self.peers.values().any(|p| p.addresses.contains(&addr))
    }

    fn is_allowed_external_ipv4(&self, ip: Ipv4Addr) -> bool {
        if is_disallowed_transit_ipv4(ip) || self.is_virtual_ipv4(ip) {
            return false;
        }
        for &(net, prefix) in &self.blocked_transit_cidrs {
            if ipv4_in_cidr(ip, net, prefix) {
                return false;
            }
        }
        true
    }
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix >= 32 {
        return ip == net;
    }
    let mask = !0u32 << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn is_disallowed_transit_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 0.0.0.0/8 (unspecified / this network)
    if octets[0] == 0 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if ip.is_loopback() {
        return true;
    }
    // 169.254.0.0/16 (link-local / cloud metadata)
    if ip.is_link_local() {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    if octets[0] >= 224 {
        return true;
    }
    // RFC1918 private networks: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if ip.is_private() {
        return true;
    }
    // 100.64.0.0/10 (CGNAT / shared address space)
    if octets[0] == 100 && (octets[1] & 0xc0) == 64 {
        return true;
    }
    false
}

/// Serializes policy replacement with packet processing, including queued sends.
/// Packet workers take a shared read lock on the rules and only lock the flow
/// table when inspecting an inner IP packet, allowing full multi-worker
/// parallelism across BoringTun crypto and socket I/O.
/// The applying closure must discard pending plaintext when `changed` is true.
#[derive(Default)]
pub struct AccessControl {
    rules: RwLock<RulesState>,
    flows: Mutex<FlowState>,
}

#[derive(Default)]
struct RulesState {
    rules: AccessRules,
    deadline: Option<Instant>,
}

#[derive(Default)]
struct FlowState {
    flows: HashMap<FlowKey, Flow>,
    transit_flows: HashMap<TransitFlowKey, TransitFlow>,
    next_prune: Option<Instant>,
}

impl AccessControl {
    pub fn update<T>(
        &self,
        rules: AccessRules,
        deadline: Instant,
        apply: impl FnOnce(bool) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut state = self
            .rules
            .write()
            .map_err(|_| "access control is unavailable")?;
        let now = Instant::now();
        let expired = state.deadline.is_none_or(|d| d <= now);
        let changed = expired || !state.rules.policy_eq(&rules, now);
        // Errors leave all traffic blocked. Never restore old grants after a partial apply.
        state.deadline = None;
        let result = apply(changed)?;
        let mut flow_state = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        if expired {
            flow_state.flows.clear();
            flow_state.transit_flows.clear();
        } else {
            let local_changed = state.rules.local_addresses != rules.local_addresses;
            let old_rules = std::mem::take(&mut state.rules);
            flow_state.flows.retain(|key, flow| {
                !local_changed
                    && rules.peers.get(&key.peer).is_some_and(|peer| {
                        old_rules
                            .peers
                            .get(&key.peer)
                            .is_some_and(|old| old.addresses == peer.addresses)
                            && if flow.inbound {
                                peer.incoming_tcp.contains(&key.local_port)
                            } else {
                                peer.allows_outgoing(key.remote_port, now)
                            }
                    })
            });
            flow_state.transit_flows.retain(|key, _| {
                if local_changed {
                    return false;
                }
                match (&old_rules.transit, &rules.transit) {
                    (
                        TransitRole::Client { exit_peer: old_exit },
                        TransitRole::Client { exit_peer: new_exit },
                    ) => old_exit == new_exit && key.peer == *new_exit && rules.peers.contains_key(&key.peer),
                    (
                        TransitRole::ExitNode { .. },
                        TransitRole::ExitNode { allowed_clients },
                    ) => {
                        allowed_clients.contains(&key.peer)
                            && rules.peers.get(&key.peer).is_some_and(|peer| {
                                old_rules
                                    .peers
                                    .get(&key.peer)
                                    .is_some_and(|old| old.addresses == peer.addresses)
                                    && peer.addresses.contains(&IpAddr::V4(key.client_ip))
                            })
                            && rules.is_allowed_external_ipv4(key.external_ip)
                    }
                    _ => false,
                }
            });
        }
        state.rules = rules;
        state.deadline = Some(deadline);
        Ok(result)
    }

    pub fn block(&self) {
        let mut state = self.rules.write().unwrap_or_else(|e| e.into_inner());
        state.deadline = None;
        let mut flow_state = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        flow_state.flows.clear();
        flow_state.transit_flows.clear();
    }

    pub(crate) fn lock(&self) -> AccessGuard<'_> {
        let rules = match self.rules.read() {
            Ok(state) => state,
            Err(e) => e.into_inner(),
        };
        AccessGuard {
            rules,
            flows: &self.flows,
        }
    }
}

pub(crate) struct AccessGuard<'a> {
    rules: RwLockReadGuard<'a, RulesState>,
    flows: &'a Mutex<FlowState>,
}

impl AccessGuard<'_> {
    pub(crate) fn peer_allowed(&self, key: &PeerKey) -> bool {
        self.rules.deadline.is_some_and(|d| d > Instant::now())
            && self.rules.rules.peers.contains_key(key)
    }

    pub(crate) fn packet_allowed(&self, key: PeerKey, inbound: bool, packet: &[u8]) -> bool {
        if !self.peer_allowed(&key) {
            return false;
        }
        let Some((src_ip, dst_ip)) = parse_ip_endpoints(packet) else {
            return false;
        };
        let peer = &self.rules.rules.peers[&key];
        let is_mesh = if inbound {
            self.rules.rules.local_addresses.contains(&dst_ip)
                && peer.addresses.contains(&src_ip)
        } else {
            self.rules.rules.local_addresses.contains(&src_ip)
                && peer.addresses.contains(&dst_ip)
        };
        if !is_mesh {
            return self.transit_packet_allowed(key, inbound, packet);
        }
        let Some(tcp) = TcpPacket::parse(packet) else {
            return false;
        };
        let (local_ip, remote_ip, local_port, remote_port) = if inbound {
            (
                tcp.destination,
                tcp.source,
                tcp.destination_port,
                tcp.source_port,
            )
        } else {
            (
                tcp.source,
                tcp.destination,
                tcp.source_port,
                tcp.destination_port,
            )
        };
        if !self.rules.rules.local_addresses.contains(&local_ip)
            || !peer.addresses.contains(&remote_ip)
        {
            return false;
        }
        let now = Instant::now();
        let incoming_permitted = peer.incoming_tcp.contains(&local_port);
        let outgoing_permitted = peer.allows_outgoing(remote_port, now);
        let permitted = if inbound {
            incoming_permitted
        } else {
            outgoing_permitted
        };
        let flow_key = FlowKey {
            peer: key,
            local_ip,
            remote_ip,
            local_port,
            remote_port,
        };
        let syn = tcp.flags & 0x02 != 0;
        let ack = tcp.flags & 0x10 != 0;
        let rst = tcp.flags & 0x04 != 0;
        let fin = tcp.flags & 0x01 != 0;
        if syn && (rst || fin) {
            return false;
        }
        let mut flow_state = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        // Prune before admission; bounded even under a flood of distinct SYNs.
        if flow_state.next_prune.is_none_or(|d| d <= now) {
            flow_state.flows.retain(|_, f| f.deadline > now);
            flow_state.transit_flows.retain(|_, f| f.deadline > now);
            flow_state.next_prune = Some(now + Duration::from_secs(1));
        }
        if flow_state
            .flows
            .get(&flow_key)
            .is_some_and(|f| f.deadline <= now)
        {
            flow_state.flows.remove(&flow_key);
        }
        let flow_permitted = flow_state.flows.get(&flow_key).map(|flow| {
            if flow.inbound {
                incoming_permitted
            } else {
                outgoing_permitted
            }
        });
        if flow_permitted == Some(false) {
            flow_state.flows.remove(&flow_key);
            return false;
        }
        if let Some(flow) = flow_state.flows.get_mut(&flow_key) {
            let initiator = flow.inbound == inbound;
            let valid = match flow.stage {
                Stage::Syn => {
                    if !initiator
                        && syn
                        && ack
                        && tcp.acknowledgment == flow.initial_sequence.wrapping_add(1)
                    {
                        flow.response_sequence = tcp.sequence;
                        flow.stage = Stage::SynAck;
                        true
                    } else {
                        initiator
                            && syn
                            && !ack
                            && tcp.payload_len == 0
                            && tcp.sequence == flow.initial_sequence
                            || !initiator
                                && rst
                                && ack
                                && tcp.acknowledgment == flow.initial_sequence.wrapping_add(1)
                    }
                }
                Stage::SynAck => {
                    if initiator
                        && ack
                        && !syn
                        && tcp.acknowledgment == flow.response_sequence.wrapping_add(1)
                    {
                        flow.stage = Stage::Established;
                        true
                    } else {
                        !initiator
                            && syn
                            && ack
                            && tcp.sequence == flow.response_sequence
                            && tcp.acknowledgment == flow.initial_sequence.wrapping_add(1)
                            || initiator
                                && syn
                                && !ack
                                && tcp.payload_len == 0
                                && tcp.sequence == flow.initial_sequence
                            || rst && ack
                    }
                }
                Stage::Established => !syn && (ack || rst),
            };
            if !valid {
                return false;
            }
            if fin {
                if initiator {
                    flow.fin_initiator = true;
                } else {
                    flow.fin_responder = true;
                }
            }
            let both_closed = flow.fin_initiator && flow.fin_responder;
            if !both_closed {
                flow.deadline = now
                    + if flow.fin_initiator || flow.fin_responder {
                        FIN_TIMEOUT
                    } else if flow.stage == Stage::Established {
                        IDLE_TIMEOUT
                    } else {
                        SYN_TIMEOUT
                    };
            }
            if rst {
                flow_state.flows.remove(&flow_key);
            }
            return true;
        }
        if !syn || ack || rst || fin || tcp.payload_len != 0 {
            return false;
        }
        if !permitted {
            return false;
        }
        if flow_state.flows.len() >= MAX_FLOWS {
            flow_state.flows.retain(|_, f| f.deadline > now);
            flow_state.next_prune = Some(now + Duration::from_secs(1));
        }
        if flow_state.flows.len() >= MAX_FLOWS {
            return false;
        }
        let peer_flows = flow_state.flows.keys().filter(|k| k.peer == key).count();
        if peer_flows >= MAX_FLOWS_PER_PEER {
            return false;
        }
        flow_state.flows.insert(
            flow_key,
            Flow {
                inbound,
                stage: Stage::Syn,
                initial_sequence: tcp.sequence,
                response_sequence: 0,
                deadline: now + SYN_TIMEOUT,
                fin_initiator: false,
                fin_responder: false,
            },
        );
        true
    }

    fn transit_packet_allowed(&self, key: PeerKey, inbound: bool, packet: &[u8]) -> bool {
        let Some(ipv4) = TransitIpv4Packet::parse(packet) else {
            return false;
        };
        let peer = &self.rules.rules.peers[&key];
        // Determine whether this packet is client->internet (from_client) or internet->client (!from_client).
        let (from_client, client_ip, external_ip) = match &self.rules.rules.transit {
            TransitRole::Disabled => return false,
            TransitRole::Client { exit_peer } => {
                if key != *exit_peer {
                    return false;
                }
                if !inbound {
                    // Outbound from local client TUN -> WireGuard -> exit node.
                    if !self
                        .rules
                        .rules
                        .local_addresses
                        .contains(&IpAddr::V4(ipv4.source))
                    {
                        return false;
                    }
                    (true, ipv4.source, ipv4.destination)
                } else {
                    // Inbound from exit node -> WireGuard -> local client TUN.
                    if !self
                        .rules
                        .rules
                        .local_addresses
                        .contains(&IpAddr::V4(ipv4.destination))
                    {
                        return false;
                    }
                    (false, ipv4.destination, ipv4.source)
                }
            }
            TransitRole::ExitNode { allowed_clients } => {
                if !allowed_clients.contains(&key) {
                    return false;
                }
                if inbound {
                    // Inbound from WireGuard client -> exit TUN -> internet.
                    if !peer.addresses.contains(&IpAddr::V4(ipv4.source)) {
                        return false;
                    }
                    (true, ipv4.source, ipv4.destination)
                } else {
                    // Outbound from exit TUN (internet reply) -> WireGuard client.
                    if !peer.addresses.contains(&IpAddr::V4(ipv4.destination)) {
                        return false;
                    }
                    (false, ipv4.destination, ipv4.source)
                }
            }
        };

        if !self.rules.rules.is_allowed_external_ipv4(external_ip) {
            return false;
        }

        let now = Instant::now();
        let mut flow_state = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        if flow_state.next_prune.is_none_or(|d| d <= now) {
            flow_state.flows.retain(|_, f| f.deadline > now);
            flow_state.transit_flows.retain(|_, f| f.deadline > now);
            flow_state.next_prune = Some(now + Duration::from_secs(1));
        }

        match ipv4.transport {
            TransitTransport::IcmpError {
                orig_src,
                orig_dst,
                orig_proto,
                orig_src_port,
                orig_dst_port,
            } => {
                // ICMP errors (including PMTU Fragmentation Needed) are only allowed as replies
                // referencing an active client-initiated transit flow.
                if from_client || orig_src != client_ip {
                    return false;
                }
                let flow_key = TransitFlowKey {
                    peer: key,
                    client_ip,
                    external_ip: orig_dst,
                    protocol: orig_proto,
                    client_port: orig_src_port,
                    external_port: orig_dst_port,
                };
                flow_state
                    .transit_flows
                    .get(&flow_key)
                    .is_some_and(|flow| flow.deadline > now)
            }
            TransitTransport::Tcp {
                src_port,
                dst_port,
                flags,
            } => {
                let (client_port, external_port) = if from_client {
                    (src_port, dst_port)
                } else {
                    (dst_port, src_port)
                };
                let flow_key = TransitFlowKey {
                    peer: key,
                    client_ip,
                    external_ip,
                    protocol: 6,
                    client_port,
                    external_port,
                };
                if flow_state
                    .transit_flows
                    .get(&flow_key)
                    .is_some_and(|f| f.deadline <= now)
                {
                    flow_state.transit_flows.remove(&flow_key);
                }
                let syn = flags & 0x02 != 0;
                let ack = flags & 0x10 != 0;
                let rst = flags & 0x04 != 0;
                let fin = flags & 0x01 != 0;
                if syn && (rst || fin) {
                    return false;
                }
                if let Some(flow) = flow_state.transit_flows.get_mut(&flow_key) {
                    if !from_client && syn && !ack {
                        return false;
                    }
                    if rst {
                        flow_state.transit_flows.remove(&flow_key);
                    } else if fin {
                        flow.deadline = now + FIN_TIMEOUT;
                    } else if ack {
                        flow.deadline = now + IDLE_TIMEOUT;
                    } else {
                        flow.deadline = now + SYN_TIMEOUT;
                    }
                    return true;
                }
                if !from_client || !syn || ack || rst || fin {
                    return false;
                }
                admit_transit_flow(&mut flow_state, flow_key, now + SYN_TIMEOUT, now)
            }
            TransitTransport::Udp { src_port, dst_port } => {
                let (client_port, external_port) = if from_client {
                    (src_port, dst_port)
                } else {
                    (dst_port, src_port)
                };
                let flow_key = TransitFlowKey {
                    peer: key,
                    client_ip,
                    external_ip,
                    protocol: 17,
                    client_port,
                    external_port,
                };
                if flow_state
                    .transit_flows
                    .get(&flow_key)
                    .is_some_and(|f| f.deadline <= now)
                {
                    flow_state.transit_flows.remove(&flow_key);
                }
                if let Some(flow) = flow_state.transit_flows.get_mut(&flow_key) {
                    flow.deadline = now + UDP_TRANSIT_TIMEOUT;
                    return true;
                }
                if !from_client {
                    return false;
                }
                admit_transit_flow(&mut flow_state, flow_key, now + UDP_TRANSIT_TIMEOUT, now)
            }
            TransitTransport::IcmpEcho { is_request, id } => {
                let flow_key = TransitFlowKey {
                    peer: key,
                    client_ip,
                    external_ip,
                    protocol: 1,
                    client_port: id,
                    external_port: 0,
                };
                if flow_state
                    .transit_flows
                    .get(&flow_key)
                    .is_some_and(|f| f.deadline <= now)
                {
                    flow_state.transit_flows.remove(&flow_key);
                }
                if from_client {
                    if !is_request {
                        return false;
                    }
                    if let Some(flow) = flow_state.transit_flows.get_mut(&flow_key) {
                        flow.deadline = now + ICMP_TRANSIT_TIMEOUT;
                        return true;
                    }
                    admit_transit_flow(&mut flow_state, flow_key, now + ICMP_TRANSIT_TIMEOUT, now)
                } else {
                    if is_request {
                        return false;
                    }
                    if let Some(flow) = flow_state.transit_flows.get_mut(&flow_key) {
                        flow.deadline = now + ICMP_TRANSIT_TIMEOUT;
                        return true;
                    }
                    false
                }
            }
        }
    }
}

fn admit_transit_flow(
    flow_state: &mut FlowState,
    flow_key: TransitFlowKey,
    deadline: Instant,
    now: Instant,
) -> bool {
    if flow_state.transit_flows.len() >= MAX_TRANSIT_FLOWS {
        flow_state.transit_flows.retain(|_, f| f.deadline > now);
        flow_state.next_prune = Some(now + Duration::from_secs(1));
    }
    if flow_state.transit_flows.len() >= MAX_TRANSIT_FLOWS {
        return false;
    }
    let peer_flows = flow_state
        .transit_flows
        .keys()
        .filter(|k| k.peer == flow_key.peer)
        .count();
    if peer_flows >= MAX_TRANSIT_FLOWS_PER_PEER {
        return false;
    }
    flow_state
        .transit_flows
        .insert(flow_key, TransitFlow { deadline });
    true
}

#[derive(Hash, PartialEq, Eq)]
struct TransitFlowKey {
    peer: PeerKey,
    client_ip: Ipv4Addr,
    external_ip: Ipv4Addr,
    protocol: u8,
    client_port: u16,
    external_port: u16,
}

struct TransitFlow {
    deadline: Instant,
}

enum TransitTransport {
    Tcp {
        src_port: u16,
        dst_port: u16,
        flags: u8,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
    },
    IcmpEcho {
        is_request: bool,
        id: u16,
    },
    IcmpError {
        orig_src: Ipv4Addr,
        orig_dst: Ipv4Addr,
        orig_proto: u8,
        orig_src_port: u16,
        orig_dst_port: u16,
    },
}

struct TransitIpv4Packet {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    transport: TransitTransport,
}

impl TransitIpv4Packet {
    fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < 20 || (packet[0] >> 4) != 4 {
            return None;
        }
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes(packet[2..4].try_into().ok()?));
        if ihl < 20 || total_len != packet.len() || ihl > total_len {
            return None;
        }
        // Reject fragmented IPv4 packets (MF or non-zero fragment offset).
        let frag = u16::from_be_bytes(packet[6..8].try_into().ok()?);
        if frag & 0x3fff != 0 {
            return None;
        }
        let proto = packet[9];
        let source = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?);
        let destination = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?);
        let payload = &packet[ihl..total_len];
        let transport = match proto {
            6 => {
                if payload.len() < 20 {
                    return None;
                }
                let data_offset = usize::from(payload[12] >> 4) * 4;
                if data_offset < 20 || data_offset > payload.len() {
                    return None;
                }
                let src_port = u16::from_be_bytes(payload[0..2].try_into().ok()?);
                let dst_port = u16::from_be_bytes(payload[2..4].try_into().ok()?);
                if src_port == 0 || dst_port == 0 {
                    return None;
                }
                TransitTransport::Tcp {
                    src_port,
                    dst_port,
                    flags: payload[13],
                }
            }
            17 => {
                if payload.len() < 8 {
                    return None;
                }
                let udp_len = usize::from(u16::from_be_bytes(payload[4..6].try_into().ok()?));
                if udp_len < 8 || udp_len > payload.len() {
                    return None;
                }
                let src_port = u16::from_be_bytes(payload[0..2].try_into().ok()?);
                let dst_port = u16::from_be_bytes(payload[2..4].try_into().ok()?);
                if src_port == 0 || dst_port == 0 {
                    return None;
                }
                TransitTransport::Udp { src_port, dst_port }
            }
            1 => {
                if payload.len() < 8 {
                    return None;
                }
                let icmp_type = payload[0];
                let icmp_code = payload[1];
                match (icmp_type, icmp_code) {
                    (8, 0) => TransitTransport::IcmpEcho {
                        is_request: true,
                        id: u16::from_be_bytes(payload[4..6].try_into().ok()?),
                    },
                    (0, 0) => TransitTransport::IcmpEcho {
                        is_request: false,
                        id: u16::from_be_bytes(payload[4..6].try_into().ok()?),
                    },
                    // Destination Unreachable (including Code 4 Fragmentation Needed for PMTU),
                    // Time Exceeded (11), Parameter Problem (12).
                    (3, _) | (11, _) | (12, _) => {
                        let inner = &payload[8..];
                        if inner.len() < 20 || (inner[0] >> 4) != 4 {
                            return None;
                        }
                        let inner_ihl = usize::from(inner[0] & 0x0f) * 4;
                        if inner_ihl < 20 || inner.len() < inner_ihl + 8 {
                            return None;
                        }
                        let orig_proto = inner[9];
                        let orig_src = Ipv4Addr::from(<[u8; 4]>::try_from(&inner[12..16]).ok()?);
                        let orig_dst = Ipv4Addr::from(<[u8; 4]>::try_from(&inner[16..20]).ok()?);
                        let orig_l4 = &inner[inner_ihl..];
                        let (orig_src_port, orig_dst_port) = match orig_proto {
                            6 | 17 => (
                                u16::from_be_bytes(orig_l4[0..2].try_into().ok()?),
                                u16::from_be_bytes(orig_l4[2..4].try_into().ok()?),
                            ),
                            1 if orig_l4[0] == 8 && orig_l4[1] == 0 => {
                                (u16::from_be_bytes(orig_l4[4..6].try_into().ok()?), 0)
                            }
                            _ => return None,
                        };
                        TransitTransport::IcmpError {
                            orig_src,
                            orig_dst,
                            orig_proto,
                            orig_src_port,
                            orig_dst_port,
                        }
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some(Self {
            source,
            destination,
            transport,
        })
    }
}

fn parse_ip_endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some((
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        )),
        6 if packet.len() >= 40 => Some((
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        )),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Syn,
    SynAck,
    Established,
}
struct Flow {
    inbound: bool,
    stage: Stage,
    initial_sequence: u32,
    response_sequence: u32,
    deadline: Instant,
    fin_initiator: bool,
    fin_responder: bool,
}
#[derive(Hash, PartialEq, Eq)]
struct FlowKey {
    peer: PeerKey,
    local_ip: IpAddr,
    remote_ip: IpAddr,
    local_port: u16,
    remote_port: u16,
}

struct TcpPacket {
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    flags: u8,
    sequence: u32,
    acknowledgment: u32,
    payload_len: usize,
}

impl TcpPacket {
    fn parse(packet: &[u8]) -> Option<Self> {
        let (source, destination, offset, end) = match packet.first()? >> 4 {
            4 => {
                if packet.len() < 20 || packet[9] != 6 {
                    return None;
                }
                let offset = usize::from(packet[0] & 15) * 4;
                let end = usize::from(u16::from_be_bytes(packet[2..4].try_into().ok()?));
                // All fragments (including the first), IP options and reserved bits fail closed.
                if offset != 20 || u16::from_be_bytes(packet[6..8].try_into().ok()?) & 0xbfff != 0 {
                    return None;
                }
                (
                    IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
                    IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
                    offset,
                    end,
                )
            }
            6 => {
                // Extension headers, fragments and jumbograms are not supported in this version.
                if packet.len() < 40 || packet[6] != 6 {
                    return None;
                }
                let end = 40 + usize::from(u16::from_be_bytes(packet[4..6].try_into().ok()?));
                (
                    IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
                    IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
                    40,
                    end,
                )
            }
            _ => return None,
        };
        if end != packet.len() || offset + 20 > end {
            return None;
        }
        let tcp = &packet[offset..end];
        let header = usize::from(tcp[12] >> 4) * 4;
        if header < 20 || header > tcp.len() || tcp[12] & 0x0e != 0 {
            return None;
        }
        let source_port = u16::from_be_bytes(tcp[0..2].try_into().ok()?);
        let destination_port = u16::from_be_bytes(tcp[2..4].try_into().ok()?);
        if source_port == 0 || destination_port == 0 {
            return None;
        }
        Some(Self {
            source,
            destination,
            source_port,
            destination_port,
            flags: tcp[13],
            sequence: u32::from_be_bytes(tcp[4..8].try_into().ok()?),
            acknowledgment: u32::from_be_bytes(tcp[8..12].try_into().ok()?),
            payload_len: tcp.len() - header,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(inbound: bool, flags: u8, sequence: u32, acknowledgment: u32, ipv6: bool) -> Vec<u8> {
        let offset = if ipv6 { 40 } else { 20 };
        let mut p = vec![0; offset + 20];
        if ipv6 {
            p[0] = 0x60;
            p[4..6].copy_from_slice(&20u16.to_be_bytes());
            p[6] = 6;
            let local = "fd00::1".parse::<Ipv6Addr>().unwrap().octets();
            let remote = "fd00::2".parse::<Ipv6Addr>().unwrap().octets();
            p[8..24].copy_from_slice(if inbound { &remote } else { &local });
            p[24..40].copy_from_slice(if inbound { &local } else { &remote });
        } else {
            p[0] = 0x45;
            p[2..4].copy_from_slice(&40u16.to_be_bytes());
            p[9] = 6;
            p[12..16].copy_from_slice(if inbound {
                &[10, 77, 0, 2]
            } else {
                &[10, 77, 0, 1]
            });
            p[16..20].copy_from_slice(if inbound {
                &[10, 77, 0, 1]
            } else {
                &[10, 77, 0, 2]
            });
        }
        p[offset..offset + 2]
            .copy_from_slice(&(if inbound { 443u16 } else { 50000u16 }).to_be_bytes());
        p[offset + 2..offset + 4]
            .copy_from_slice(&(if inbound { 50000u16 } else { 443u16 }).to_be_bytes());
        p[offset + 4..offset + 8].copy_from_slice(&sequence.to_be_bytes());
        p[offset + 8..offset + 12].copy_from_slice(&acknowledgment.to_be_bytes());
        p[offset + 12] = 0x50;
        p[offset + 13] = flags;
        p
    }

    fn rules() -> AccessRules {
        AccessRules {
            local_addresses: vec!["10.77.0.1".parse().unwrap(), "fd00::1".parse().unwrap()],
            peers: HashMap::from([(
                [1; 32],
                PeerAccess {
                    addresses: vec!["10.77.0.2".parse().unwrap(), "fd00::2".parse().unwrap()],
                    incoming_tcp: vec![],
                    outgoing_tcp: vec![443],
                    outgoing_services: BTreeMap::new(),
                },
            )]),
            transit: TransitRole::Disabled,
            blocked_transit_cidrs: Vec::new(),
        }
    }

    #[test]
    fn reply_requires_observed_tcp_handshake_for_both_ip_families() {
        for ipv6 in [false, true] {
            let acl = AccessControl::default();
            acl.update(
                rules(),
                Instant::now() + Duration::from_secs(60),
                |_| Ok(()),
            )
            .unwrap();
            let guard = acl.lock();
            assert!(!guard.packet_allowed([1; 32], true, &packet(true, 0x10, 10, 11, ipv6)));
            assert!(!guard.packet_allowed([1; 32], true, &packet(true, 0x02, 10, 0, ipv6)));
            assert!(guard.packet_allowed([1; 32], false, &packet(false, 0x02, 100, 0, ipv6)));
            assert!(!guard.packet_allowed([1; 32], true, &packet(true, 0x12, 200, 999, ipv6)));
            assert!(guard.packet_allowed([1; 32], true, &packet(true, 0x12, 200, 101, ipv6)));
            assert!(guard.packet_allowed([1; 32], false, &packet(false, 0x10, 101, 201, ipv6)));
            assert!(guard.packet_allowed([1; 32], true, &packet(true, 0x18, 201, 101, ipv6)));
            assert!(guard.packet_allowed([1; 32], false, &packet(false, 0x14, 101, 201, ipv6)));
            assert!(!guard.packet_allowed([1; 32], true, &packet(true, 0x18, 201, 101, ipv6)));
        }
    }

    #[test]
    fn expired_service_grants_cannot_open_tcp_flows() {
        let key = [1; 32];
        let acl = AccessControl::default();
        let now = Instant::now();
        let mut rules = rules();
        let peer = rules.peers.get_mut(&key).unwrap();
        peer.outgoing_tcp.clear();
        peer.outgoing_services.insert(443, now);
        acl.update(rules.clone(), now + Duration::from_secs(30), |_| Ok(()))
            .unwrap();
        let syn = packet(false, 0x02, 100, 0, false);
        assert!(!acl.lock().packet_allowed(key, false, &syn));

        rules
            .peers
            .get_mut(&key)
            .unwrap()
            .outgoing_services
            .insert(443, now + Duration::from_secs(15));
        acl.update(rules.clone(), now + Duration::from_secs(30), |changed| {
            assert!(changed);
            Ok(())
        })
        .unwrap();
        assert!(acl.lock().packet_allowed(key, false, &syn));

        rules
            .peers
            .get_mut(&key)
            .unwrap()
            .outgoing_services
            .insert(443, now + Duration::from_secs(60));
        acl.update(rules, now + Duration::from_secs(90), |changed| {
            assert!(!changed);
            Ok(())
        })
        .unwrap();
        assert_eq!(acl.flows.lock().unwrap().flows.len(), 1);
    }

    #[test]
    fn malformed_fragments_protocols_and_spoofed_sources_are_blocked() {
        let acl = AccessControl::default();
        acl.update(
            rules(),
            Instant::now() + Duration::from_secs(60),
            |_| Ok(()),
        )
        .unwrap();
        let valid = packet(false, 2, 100, 0, false);
        for n in 0..valid.len() {
            assert!(!acl.lock().packet_allowed([1; 32], false, &valid[..n]));
        }
        for (offset, value) in [
            (6, 0x20),
            (7, 1),
            (9, 17),
            (12, 11),
            (16, 11),
            (32, 0x40),
            (22, 0),
            (23, 22),
        ] {
            let mut bad = valid.clone();
            bad[offset] = value;
            assert!(!acl.lock().packet_allowed([1; 32], false, &bad));
        }
        let mut ext = packet(false, 2, 100, 0, true);
        ext[6] = 44;
        assert!(!acl.lock().packet_allowed([1; 32], false, &ext));
        assert!(!acl.lock().packet_allowed([2; 32], false, &valid));
    }

    #[test]
    fn lease_renewal_preserves_flows_and_revocation_expiry_or_failed_apply_blocks_them() {
        let acl = AccessControl::default();
        let future = Instant::now() + Duration::from_secs(60);
        acl.update(rules(), future, |changed| {
            assert!(changed);
            Ok(())
        })
        .unwrap();
        assert!(
            acl.lock()
                .packet_allowed([1; 32], false, &packet(false, 2, 100, 0, false))
        );
        acl.update(rules(), future, |changed| {
            assert!(!changed);
            Ok(())
        })
        .unwrap();
        assert_eq!(acl.flows.lock().unwrap().flows.len(), 1);
        let mut revoked = rules();
        revoked
            .peers
            .get_mut(&[1; 32])
            .unwrap()
            .outgoing_tcp
            .clear();
        acl.update(revoked, future, |changed| {
            assert!(changed);
            Ok(())
        })
        .unwrap();
        assert!(acl.flows.lock().unwrap().flows.is_empty());
        assert!(
            !acl.lock()
                .packet_allowed([1; 32], false, &packet(false, 2, 100, 0, false))
        );
        acl.update(rules(), Instant::now() - Duration::from_secs(1), |_| Ok(()))
            .unwrap();
        assert!(!acl.lock().peer_allowed(&[1; 32]));
        let result: Result<(), String> =
            acl.update(rules(), future, |_| Err("route update failed".into()));
        assert!(result.is_err());
        assert!(!acl.lock().peer_allowed(&[1; 32]));
    }

    #[test]
    fn policy_replacement_waits_for_inflight_packet_processing() {
        let acl = std::sync::Arc::new(AccessControl::default());
        let guard = acl.lock();
        let (started, receiver) = std::sync::mpsc::channel();
        let other = acl.clone();
        let task = std::thread::spawn(move || {
            other
                .update(rules(), Instant::now() + Duration::from_secs(60), |_| {
                    started.send(()).unwrap();
                    Ok(())
                })
                .unwrap()
        });
        assert!(receiver.recv_timeout(Duration::from_millis(30)).is_err());
        drop(guard);
        receiver.recv_timeout(Duration::from_secs(1)).unwrap();
        task.join().unwrap();
    }

    #[test]
    fn discarding_pending_plaintext_preserves_wireguard_handshake_and_session() {
        use boringtun::noise::{Tunn, TunnResult};
        use boringtun::x25519::{PublicKey, StaticSecret};
        let secret_a = StaticSecret::from([7; 32]);
        let secret_b = StaticSecret::from([8; 32]);
        let key_a = PublicKey::from(&secret_a);
        let key_b = PublicKey::from(&secret_b);
        let mut a = Tunn::new(secret_a, key_b, None, None, 1, None);
        let mut b = Tunn::new(secret_b, key_a, None, None, 2, None);
        let mut buffer = vec![0u8; 66000];
        let init = match a.encapsulate(&packet(false, 2, 100, 0, false), &mut buffer) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected initiation: {other:?}"),
        };
        assert_eq!(a.discard_queued_packets(), 1);
        assert_eq!(a.discard_queued_packets(), 0);
        let response = match b.decapsulate(None, &init, &mut buffer) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected response: {other:?}"),
        };
        assert!(matches!(
            a.decapsulate(None, &response, &mut buffer),
            TunnResult::WriteToNetwork(_)
        ));
        assert!(matches!(
            a.decapsulate(None, &[], &mut buffer),
            TunnResult::Done
        ));
        match a.encapsulate(&packet(false, 2, 200, 0, false), &mut buffer) {
            TunnResult::WriteToNetwork(p) => assert_eq!(&p[..4], &4u32.to_le_bytes()),
            other => panic!("session should remain established: {other:?}"),
        }
    }

    fn ipv4_tcp_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p
    }

    fn ipv4_udp_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes());
        p
    }

    fn ipv4_icmp_echo(src: [u8; 4], dst: [u8; 4], icmp_type: u8, id: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[9] = 1;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20] = icmp_type;
        p[21] = 0;
        p[24..26].copy_from_slice(&id.to_be_bytes());
        p
    }

    fn ipv4_icmp_pmtu_error(
        router: [u8; 4],
        client: [u8; 4],
        orig_dst: [u8; 4],
        orig_sport: u16,
        orig_dport: u16,
    ) -> Vec<u8> {
        let mut p = vec![0u8; 56];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&56u16.to_be_bytes());
        p[9] = 1;
        p[12..16].copy_from_slice(&router);
        p[16..20].copy_from_slice(&client);
        // ICMP Type 3 (Destination Unreachable), Code 4 (Fragmentation Needed)
        p[20] = 3;
        p[21] = 4;
        // Embedded original IPv4 header (20 bytes) + first 8 bytes of TCP header
        p[28] = 0x45;
        p[30..32].copy_from_slice(&1400u16.to_be_bytes());
        p[37] = 6;
        p[40..44].copy_from_slice(&client);
        p[44..48].copy_from_slice(&orig_dst);
        p[48..50].copy_from_slice(&orig_sport.to_be_bytes());
        p[50..52].copy_from_slice(&orig_dport.to_be_bytes());
        p
    }

    #[test]
    fn client_transit_allows_tcp_udp_icmp_and_pmtu_while_blocking_unsolicited_and_private() {
        let exit_key = [1; 32];
        let acl = AccessControl::default();
        let mut r = rules();
        r.transit = TransitRole::Client {
            exit_peer: exit_key,
        };
        let future = Instant::now() + Duration::from_secs(60);
        acl.update(r.clone(), future, |_| Ok(())).unwrap();
        let guard = acl.lock();

        // Unsolicited inbound TCP/UDP/ICMP from external IP is rejected.
        assert!(!guard.packet_allowed(
            exit_key,
            true,
            &ipv4_tcp_packet([198, 51, 100, 10], [10, 77, 0, 1], 443, 51000, 0x12)
        ));
        assert!(!guard.packet_allowed(
            exit_key,
            true,
            &ipv4_udp_packet([198, 51, 100, 10], [10, 77, 0, 1], 53, 52000)
        ));
        assert!(!guard.packet_allowed(
            exit_key,
            true,
            &ipv4_icmp_echo([198, 51, 100, 10], [10, 77, 0, 1], 0, 7)
        ));

        // Private / loopback / metadata / multicast destinations are blocked.
        for blocked_dst in [
            [127, 0, 0, 1],
            [169, 254, 169, 254],
            [192, 168, 1, 1],
            [10, 0, 0, 1],
            [172, 16, 0, 1],
            [224, 0, 0, 1],
            [255, 255, 255, 255],
        ] {
            assert!(!guard.packet_allowed(
                exit_key,
                false,
                &ipv4_tcp_packet([10, 77, 0, 1], blocked_dst, 51000, 443, 0x02)
            ));
        }

        // Outbound TCP SYN -> inbound SYN-ACK + PMTU ICMP error allowed.
        assert!(guard.packet_allowed(
            exit_key,
            false,
            &ipv4_tcp_packet([10, 77, 0, 1], [198, 51, 100, 10], 51000, 443, 0x02)
        ));
        assert!(guard.packet_allowed(
            exit_key,
            true,
            &ipv4_tcp_packet([198, 51, 100, 10], [10, 77, 0, 1], 443, 51000, 0x12)
        ));
        assert!(guard.packet_allowed(
            exit_key,
            true,
            &ipv4_icmp_pmtu_error(
                [203, 0, 113, 1],
                [10, 77, 0, 1],
                [198, 51, 100, 10],
                51000,
                443
            )
        ));

        // Outbound UDP (DNS) + reply allowed.
        assert!(guard.packet_allowed(
            exit_key,
            false,
            &ipv4_udp_packet([10, 77, 0, 1], [1, 1, 1, 1], 52000, 53)
        ));
        assert!(guard.packet_allowed(
            exit_key,
            true,
            &ipv4_udp_packet([1, 1, 1, 1], [10, 77, 0, 1], 53, 52000)
        ));

        // Outbound ICMP Echo + reply allowed.
        assert!(guard.packet_allowed(
            exit_key,
            false,
            &ipv4_icmp_echo([10, 77, 0, 1], [198, 51, 100, 10], 8, 42)
        ));
        assert!(guard.packet_allowed(
            exit_key,
            true,
            &ipv4_icmp_echo([198, 51, 100, 10], [10, 77, 0, 1], 0, 42)
        ));

        // Mesh TCP ACL still works in parallel with active VPN transit.
        assert!(guard.packet_allowed(exit_key, false, &packet(false, 0x02, 100, 0, false)));
        assert!(guard.packet_allowed(exit_key, false, &packet(false, 0x02, 100, 0, true)));
        drop(guard);

        // Normal lease renewal preserves transit flows and reports changed == false.
        acl.update(r.clone(), future + Duration::from_secs(30), |changed| {
            assert!(!changed);
            Ok(())
        })
        .unwrap();
        assert!(!acl.flows.lock().unwrap().transit_flows.is_empty());

        // Disabling transit clears transit flows immediately and reports changed == true.
        r.transit = TransitRole::Disabled;
        acl.update(r, future + Duration::from_secs(60), |changed| {
            assert!(changed);
            Ok(())
        })
        .unwrap();
        assert!(acl.flows.lock().unwrap().transit_flows.is_empty());
    }

    #[test]
    fn exit_node_transit_enforces_allowed_clients_anti_spoofing_and_blocked_cidrs() {
        let client_key = [1; 32];
        let acl = AccessControl::default();
        let mut r = rules();
        r.transit = TransitRole::ExitNode {
            allowed_clients: HashSet::from([client_key]),
        };
        r.blocked_transit_cidrs = vec![("198.18.0.0".parse().unwrap(), 16)];
        let future = Instant::now() + Duration::from_secs(60);
        acl.update(r.clone(), future, |_| Ok(())).unwrap();
        let guard = acl.lock();

        // Spoofed src_ip from client is rejected.
        assert!(!guard.packet_allowed(
            client_key,
            true,
            &ipv4_tcp_packet([10, 77, 0, 99], [198, 51, 100, 10], 51000, 443, 0x02)
        ));
        // Destination in host's blocked_transit_cidrs is rejected.
        assert!(!guard.packet_allowed(
            client_key,
            true,
            &ipv4_tcp_packet([10, 77, 0, 2], [198, 18, 1, 5], 51000, 443, 0x02)
        ));
        // Valid client -> external IPv4 packet is allowed, followed by reply.
        assert!(guard.packet_allowed(
            client_key,
            true,
            &ipv4_tcp_packet([10, 77, 0, 2], [198, 51, 100, 10], 51000, 443, 0x02)
        ));
        assert!(guard.packet_allowed(
            client_key,
            false,
            &ipv4_tcp_packet([198, 51, 100, 10], [10, 77, 0, 2], 443, 51000, 0x12)
        ));
        drop(guard);

        // Revoking client removes its transit flows immediately.
        r.transit = TransitRole::ExitNode {
            allowed_clients: HashSet::new(),
        };
        acl.update(r, future, |changed| {
            assert!(changed);
            Ok(())
        })
        .unwrap();
        assert!(acl.flows.lock().unwrap().transit_flows.is_empty());
        assert!(!acl.lock().packet_allowed(
            client_key,
            true,
            &ipv4_tcp_packet([10, 77, 0, 2], [198, 51, 100, 10], 51001, 443, 0x02)
        ));
    }
}
