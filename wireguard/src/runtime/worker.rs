use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};

use crate::access::AccessGuard;
use crate::device::registry::{DeviceState, Peer, PeerRuntime};
use crate::device::{
    DeviceCounters, MAX_DATAGRAM_SIZE, PeerKey, SecretKey, TIMER_POLL_INTERVAL, allowed_source,
    lock, read_lock,
};
use crate::platform::{PacketIo, PacketSource, WorkerIo};
use boringtun::noise::rate_limiter::RateLimiter;

pub(crate) struct WorkerContext {
    pub access_control: Option<Arc<crate::AccessControl>>,
    pub worker_id: usize,
    pub io: Arc<PacketIo>,
    pub worker_io: WorkerIo,
    pub state: Arc<RwLock<DeviceState>>,
    pub stopping: Arc<AtomicBool>,
    pub stats: Arc<DeviceCounters>,
    pub rate_limiter: Arc<RateLimiter>,
    pub local_private_key: Arc<SecretKey>,
    pub local_public_key: PeerKey,
}

// Run the event loop, drain bounded batches, and let worker zero service timers.
pub(crate) fn run(context: WorkerContext) -> io::Result<()> {
    let WorkerContext {
        access_control,
        worker_id,
        io,
        mut worker_io,
        state,
        stopping,
        stats,
        rate_limiter,
        local_private_key,
        local_public_key,
    } = context;
    let local_private = StaticSecret::from(local_private_key.0);
    let local_public = PublicKey::from(local_public_key);
    let mut packet_buffer = vec![0u8; MAX_DATAGRAM_SIZE];
    let mut scratch = vec![0u8; MAX_DATAGRAM_SIZE];
    let mut last_timer_tick = Instant::now();
    let mut last_rate_limit_reset = Instant::now();

    while !stopping.load(Ordering::Acquire) {
        let timeout = (worker_id == 0).then_some(TIMER_POLL_INTERVAL);
        let event = io.wait_packet(&mut worker_io, &mut packet_buffer, timeout)?;
        if let Some(event) = event {
            process_packet(
                event,
                &packet_buffer,
                &io,
                &state,
                &stats,
                &rate_limiter,
                &local_private,
                &local_public,
                &mut scratch,
                access_control.as_deref(),
            );

            // Drain a bounded batch without another blocking epoll_wait. The
            // budget lets other workers and timer ticks make progress under load.
            for _ in 1..PACKET_BATCH_SIZE {
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                let Some(event) = io.try_packet(&mut worker_io, &mut packet_buffer)? else {
                    break;
                };
                process_packet(
                    event,
                    &packet_buffer,
                    &io,
                    &state,
                    &stats,
                    &rate_limiter,
                    &local_private,
                    &local_public,
                    &mut scratch,
                    access_control.as_deref(),
                );
            }
        }

        if worker_id == 0 && last_timer_tick.elapsed() >= TIMER_POLL_INTERVAL {
            if last_rate_limit_reset.elapsed() >= std::time::Duration::from_secs(1) {
                rate_limiter.reset_count();
                last_rate_limit_reset = Instant::now();
            }
            run_timers(
                &io,
                &state,
                &stats,
                &mut scratch,
                access_control.as_deref(),
            );
            last_timer_tick = Instant::now();
        }
    }
    Ok(())
}

const PACKET_BATCH_SIZE: usize = 64;

#[allow(clippy::too_many_arguments)]
// Dispatch one received packet and update aggregate ingress/drop counters.
fn process_packet(
    event: crate::platform::ReceivedPacket,
    packet_buffer: &[u8],
    io: &Arc<PacketIo>,
    state: &Arc<RwLock<DeviceState>>,
    stats: &DeviceCounters,
    rate_limiter: &Arc<RateLimiter>,
    local_private: &StaticSecret,
    local_public: &PublicKey,
    scratch: &mut [u8],
    access_control: Option<&crate::AccessControl>,
) {
    let access = access_control.map(crate::AccessControl::lock);
    let packet = &packet_buffer[..event.len];
    match event.source {
        PacketSource::Udp(source) => {
            stats.received_udp_packets.fetch_add(1, Ordering::Relaxed);
            if !handle_udp(
                io,
                state,
                stats,
                rate_limiter,
                local_private,
                local_public,
                source,
                packet,
                scratch,
                access.as_ref(),
            ) {
                stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
        PacketSource::Tun => {
            stats.received_tun_packets.fetch_add(1, Ordering::Relaxed);
            if !handle_tun(io, state, packet, scratch, access.as_ref()) {
                stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Transport {
    Direct(SocketAddr),
    Relay(PeerKey),
}

impl Transport {
    fn send(self, io: &PacketIo, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct(endpoint) => io.send_udp(endpoint, packet),
            Self::Relay(peer) => lock(&io.relay).send(io, &peer, packet),
        }
    }

    fn selected(io: &PacketIo, peer: &Peer, runtime: &PeerRuntime, now: Instant) -> Option<Self> {
        let relay = lock(&io.relay);
        if !relay.configured() {
            return runtime.endpoint.map(Self::Direct);
        }
        match runtime.path.selected(now, true, relay.ready(now)) {
            crate::PeerPath::Direct(endpoint) => Some(Self::Direct(endpoint)),
            crate::PeerPath::Relayed(_) => Some(Self::Relay(peer.public_key)),
            crate::PeerPath::Probing | crate::PeerPath::Offline => None,
        }
    }
}

// Validate and classify an inbound datagram, then pass it to the selected tunnel.
#[allow(clippy::too_many_arguments)]
fn handle_udp(
    io: &Arc<PacketIo>,
    state: &Arc<RwLock<DeviceState>>,
    stats: &DeviceCounters,
    rate_limiter: &Arc<RateLimiter>,
    local_private: &StaticSecret,
    local_public: &PublicKey,
    source: SocketAddr,
    datagram: &[u8],
    scratch: &mut [u8],
    access: Option<&AccessGuard<'_>>,
) -> bool {
    if lock(&io.discovery).receive(source, datagram) {
        return true;
    }
    let (transport, datagram) = if relay_protocol::is_relay(datagram) {
        let Some((peer, packet)) = lock(&io.relay).receive(io, source, datagram, Instant::now())
        else {
            // Control frames terminate here.
            return true;
        };
        if access.as_ref().is_some_and(|a| !a.peer_allowed(&peer)) {
            return false;
        }
        (Transport::Relay(peer), packet)
    } else {
        (Transport::Direct(source), datagram)
    };
    let parsed = match Tunn::parse_packet(datagram) {
        Ok(packet) => packet,
        Err(_) => return false,
    };
    let prepared = match rate_limiter.prepare_packet(Some(source.ip()), parsed, scratch) {
        Ok(packet) => packet,
        Err(TunnResult::WriteToNetwork(cookie)) => {
            return transport.send(io, cookie).is_ok();
        }
        Err(_) => return false,
    };

    let peer_and_kind = match prepared.packet() {
        Packet::HandshakeInit(init) => {
            let peer_key = match parse_handshake_anon(local_private, local_public, init) {
                Ok(half) => half.peer_static_public,
                Err(_) => return false,
            };
            let peer = read_lock(state).peers.get(&peer_key).cloned();
            let Some(peer) = peer else {
                return false;
            };
            Some((peer, PacketKind::Initiation))
        }
        Packet::HandshakeResponse(response) => {
            lookup_indexed_peer(state, response.receiver_idx, PacketKind::Handshake)
        }
        Packet::PacketCookieReply(reply) => {
            lookup_indexed_peer(state, reply.receiver_idx, PacketKind::Cookie)
        }
        Packet::PacketData(data) => lookup_indexed_peer(state, data.receiver_idx, PacketKind::Data),
    };
    let Some((peer, packet_kind)) = peer_and_kind else {
        return false;
    };
    if matches!(transport, Transport::Relay(key) if key != peer.public_key)
        || access
            .as_ref()
            .is_some_and(|a| !a.peer_allowed(&peer.public_key))
    {
        return false;
    }

    let data_index = match prepared.packet() {
        Packet::PacketData(data) => Some(data.receiver_idx),
        _ => None,
    };
    let (result, flush_endpoint) = {
        let mut runtime = lock(&peer.runtime);
        let result = runtime.tunnel.handle_prepared_packet(prepared, scratch);
        let accepted = !matches!(&result, TunnResult::Err(_));
        let flush_queue = accepted && matches!(&result, TunnResult::WriteToNetwork(_));
        let now = Instant::now();
        if accepted && packet_kind != PacketKind::Cookie {
            let confirming = matches!(packet_kind, PacketKind::Handshake | PacketKind::Data);
            match transport {
                Transport::Direct(source) => {
                    let relay = lock(&io.relay);
                    if packet_kind == PacketKind::Initiation
                        && let TunnResult::WriteToNetwork(response) = &result
                        && let Some(bytes) = response.get(4..8).and_then(|b| b.try_into().ok())
                    {
                        let index = u32::from_le_bytes(bytes);
                        runtime.path.direct_response(source, index, now);
                    }
                    if confirming
                        && (packet_kind == PacketKind::Handshake
                            || !relay
                                .ready(now)
                                .is_some_and(|(_, since)| runtime.path.relay_fresh(now, since))
                            || runtime.path.direct_ack(source, data_index, now)
                            || runtime.path.direct_fresh(now, relay.configured()))
                    {
                        runtime.path.received(source, now);
                    }
                    runtime.endpoint = Some(source);
                }
                Transport::Relay(_) if confirming => runtime.path.relay_received(now),
                Transport::Relay(_) => {}
            }
            if confirming || matches!(transport, Transport::Direct(_)) {
                runtime.pending_handshake = false;
            }
        }
        let endpoint = if flush_queue {
            Transport::selected(io, &peer, &runtime, now)
        } else {
            None
        };
        (result, endpoint)
    };
    let mut io_success = true;
    match result {
        TunnResult::WriteToNetwork(packet) => {
            if transport.send(io, packet).is_err() {
                io_success = false;
            }
        }
        TunnResult::WriteToTunnelV4(packet, source_ip) => {
            if !write_inner_packet(
                io,
                state,
                stats,
                &peer,
                packet,
                IpAddr::V4(source_ip),
                access,
            ) {
                io_success = false;
            }
        }
        TunnResult::WriteToTunnelV6(packet, source_ip) => {
            if !write_inner_packet(
                io,
                state,
                stats,
                &peer,
                packet,
                IpAddr::V6(source_ip),
                access,
            ) {
                io_success = false;
            }
        }
        TunnResult::Done => {}
        TunnResult::Err(_) => return false,
    }

    if let Some(endpoint) = flush_endpoint {
        loop {
            if access
                .as_ref()
                .is_some_and(|a| !a.peer_allowed(&peer.public_key))
            {
                break;
            }
            let queued = {
                let mut runtime = lock(&peer.runtime);
                runtime.tunnel.decapsulate(None, &[], scratch)
            };
            match queued {
                TunnResult::WriteToNetwork(packet) => {
                    if endpoint.send(io, packet).is_err() {
                        io_success = false;
                    }
                }
                TunnResult::WriteToTunnelV4(packet, source_ip) => {
                    if !write_inner_packet(
                        io,
                        state,
                        stats,
                        &peer,
                        packet,
                        IpAddr::V4(source_ip),
                        access,
                    ) {
                        io_success = false;
                    }
                }
                TunnResult::WriteToTunnelV6(packet, source_ip) => {
                    if !write_inner_packet(
                        io,
                        state,
                        stats,
                        &peer,
                        packet,
                        IpAddr::V6(source_ip),
                        access,
                    ) {
                        io_success = false;
                    }
                }
                TunnResult::Done | TunnResult::Err(_) => break,
            }
        }
    }
    io_success
}

// Enforce the peer's AllowedIPs source ownership before writing decrypted data to TUN.
fn write_inner_packet(
    io: &PacketIo,
    state: &RwLock<DeviceState>,
    stats: &DeviceCounters,
    peer: &Arc<Peer>,
    packet: &[u8],
    source_ip: IpAddr,
    access: Option<&AccessGuard<'_>>,
) -> bool {
    if !allowed_source(state, peer, source_ip)
        || access.is_some_and(|a| !a.packet_allowed(peer.public_key, true, packet))
    {
        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
        return true;
    }

    if io.write_tun(packet).is_ok() {
        peer.count_rx(packet.len());
        true
    } else {
        false
    }
}

// Resolve a response, cookie, or data packet by its receiver index.
fn lookup_indexed_peer(
    state: &Arc<RwLock<DeviceState>>,
    receiver_index: u32,
    packet_kind: PacketKind,
) -> Option<(Arc<Peer>, PacketKind)> {
    read_lock(state)
        .by_receiver_index(receiver_index)
        .map(|peer| (peer, packet_kind))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PacketKind {
    Handshake,
    Initiation,
    Cookie,
    Data,
}

// Route an outbound TUN packet and ask BoringTun to encapsulate or queue it.
fn handle_tun(
    io: &Arc<PacketIo>,
    state: &Arc<RwLock<DeviceState>>,
    packet: &[u8],
    scratch: &mut [u8],
    access: Option<&AccessGuard<'_>>,
) -> bool {
    let Some(destination) = Tunn::dst_address(packet) else {
        return false;
    };
    let peer = read_lock(state).by_route(destination);
    let Some(peer) = peer else {
        return false;
    };
    if access.is_some_and(|a| !a.packet_allowed(peer.public_key, false, packet)) {
        return false;
    }

    let (endpoint, output) = {
        let mut runtime = lock(&peer.runtime);
        let endpoint = Transport::selected(io, &peer, &runtime, Instant::now());
        let output = runtime.tunnel.encapsulate(packet, scratch);
        let packet_queued_for_handshake = matches!(&output, TunnResult::Done)
            || matches!(&output, TunnResult::WriteToNetwork(datagram) if is_handshake_initiation(datagram));
        if endpoint.is_none() && packet_queued_for_handshake {
            runtime.pending_handshake = true;
        }
        (endpoint, output)
    };
    match output {
        TunnResult::WriteToNetwork(datagram) => {
            let handshake_is_queued = endpoint.is_none() && is_handshake_initiation(datagram);
            if endpoint.is_some() || handshake_is_queued {
                peer.count_tx(packet.len());
            }
            if let Some(endpoint) = endpoint {
                if endpoint.send(io, datagram).is_err() {
                    return false;
                }
            } else if is_handshake_initiation(datagram) {
                // BoringTun queued the inner packet while producing the initiation.
            } else {
                return false;
            }
        }
        // With no established session, BoringTun queues the inner packet. It
        // returns Done when a handshake is already in progress and emits the
        // initiation only once.
        TunnResult::Done => peer.count_tx(packet.len()),
        TunnResult::Err(_) => return false,
        TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => return false,
    }
    true
}

// Identify handshake-initiation packets by their little-endian message type.
fn is_handshake_initiation(datagram: &[u8]) -> bool {
    datagram.len() >= 4 && u32::from_le_bytes(datagram[..4].try_into().unwrap()) == 1
}

// Advance tunnel timers for peers with endpoints and account for failed sends.
fn run_timers(
    io: &Arc<PacketIo>,
    state: &Arc<RwLock<DeviceState>>,
    stats: &DeviceCounters,
    scratch: &mut [u8],
    access_control: Option<&crate::AccessControl>,
) {
    {
        let mut relay = lock(&io.relay);
        relay.tick(io, Instant::now());
    }
    let peers = read_lock(state).peers.values().cloned().collect::<Vec<_>>();
    for peer in peers {
        let access = access_control.map(crate::AccessControl::lock);
        if access
            .as_ref()
            .is_some_and(|a| !a.peer_allowed(&peer.public_key))
        {
            continue;
        }
        let mut runtime = lock(&peer.runtime);
        let now = Instant::now();
        let (relay_mode, registration) = {
            let relay = lock(&io.relay);
            (relay.configured(), relay.ready(now))
        };
        let direct = if relay_mode {
            runtime.path.probes_with_relay(now)
        } else {
            runtime.path.probes(now)
        };
        // One initiation at a time so a fresh relay probe cannot replace the
        // direct initiation whose response would switch the selected path.
        let probe_relay = direct.is_empty()
            && registration.is_some_and(|(_, since)| runtime.path.relay_probe(now, since));
        if (!direct.is_empty() || probe_relay)
            && let TunnResult::WriteToNetwork(packet) =
                runtime.tunnel.format_handshake_initiation(scratch, true)
        {
            for endpoint in direct {
                if io.send_udp(endpoint, packet).is_err() {
                    stats.udp_send_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            if probe_relay && Transport::Relay(peer.public_key).send(io, packet).is_err() {
                stats.udp_send_errors.fetch_add(1, Ordering::Relaxed);
            }
            continue;
        }
        let path = Transport::selected(io, &peer, &runtime, now);
        if path.is_none() && !relay_mode {
            continue;
        }
        if let TunnResult::WriteToNetwork(packet) = runtime.tunnel.update_timers(scratch)
            && let Some(endpoint) = path
            && endpoint.send(io, packet).is_err()
        {
            stats.timer_send_errors.fetch_add(1, Ordering::Relaxed);
            stats.udp_send_errors.fetch_add(1, Ordering::Relaxed);
            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
        }
    }
}
