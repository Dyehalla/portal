mod config;
pub(crate) mod registry;

pub use config::{AllowedIp, AllowedIpParseError, PeerKey};

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::platform::PacketIo;
use crate::runtime::worker::{self, WorkerContext};
use registry::{DeviceState, Peer, PeerRuntime};

const DEFAULT_WORKERS: usize = 4;
const MAX_WORKERS: usize = 256;
const DEFAULT_HANDSHAKE_RATE_LIMIT: u64 = 100;
const MAX_PEER_INDEX: u32 = 0x00ff_ffff;
pub(crate) const MAX_DATAGRAM_SIZE: usize = 66_000;
pub(crate) const TIMER_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Runtime configuration for one WireGuard interface.
pub struct DeviceConfig {
    /// Optional TCP policy gate; absent for ordinary manually configured WireGuard.
    pub access_control: Option<Arc<crate::AccessControl>>,
    /// The device's WireGuard private key.
    pub private_key: PeerKey,
    /// Primary UDP address to bind. Port zero lets the OS select a port.
    /// With `dual_stack`, the other family also gets a wildcard socket on this port.
    pub listen: SocketAddr,
    /// Bind a wildcard socket for the other IP family on the same port. Defaults to true.
    pub dual_stack: bool,
    /// Name of the TUN interface to open or create.
    pub tun_name: String,
    /// Number of packet workers. Zero is invalid.
    pub workers: usize,
    /// Handshakes per second allowed before cookies are required. Zero is invalid.
    pub handshake_rate_limit: u64,
    /// Optional Linux socket firewall mark (`SO_MARK`) applied to UDP sockets.
    pub fwmark: Option<u32>,
}

impl DeviceConfig {
    /// Construct a configuration using the available parallelism as its worker count.
    pub fn new(private_key: PeerKey, listen: SocketAddr, tun_name: impl Into<String>) -> Self {
        Self {
            access_control: None,
            private_key,
            listen,
            dual_stack: true,
            tun_name: tun_name.into(),
            workers: std::thread::available_parallelism()
                .map_or(DEFAULT_WORKERS, |count| count.get().min(MAX_WORKERS)),
            handshake_rate_limit: DEFAULT_HANDSHAKE_RATE_LIMIT,
            fwmark: None,
        }
    }
}

/// Configuration for a peer. `allowed_ips` provides both outbound routing and
/// inbound source validation. On an existing peer, `endpoint: None` preserves
/// its endpoint; call `clear_peer_endpoint` to remove it.
pub struct PeerConfig {
    pub public_key: PeerKey,
    pub preshared_key: Option<PeerKey>,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: Option<Duration>,
    pub allowed_ips: Vec<AllowedIp>,
}

impl Drop for PeerConfig {
    fn drop(&mut self) {
        if let Some(key) = &mut self.preshared_key {
            key.zeroize();
        }
    }
}

/// Aggregate device counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeviceStats {
    pub received_udp_packets: u64,
    pub received_tun_packets: u64,
    pub dropped_packets: u64,
    /// Timer-generated UDP sends that failed.
    pub timer_send_errors: u64,
    /// UDP sends outside the packet-forwarding path that failed.
    pub udp_send_errors: u64,
}

/// Per-peer inner-IP counters. `tx` counts packets accepted by BoringTun for
/// transmission; it does not mean the remote peer acknowledged delivery.
/// `rx` counts authenticated packets successfully written to TUN.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerStats {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
}

/// Errors returned by device lifecycle and peer management operations.
#[derive(Debug)]
pub enum DeviceError {
    InvalidWorkerCount,
    InvalidHandshakeRateLimit,
    InvalidKeepalive,
    TooManyPeers,
    PeerNotFound,
    ShuttingDown,
    Io(io::Error),
    WorkerPanicked,
    WorkerFailed(String),
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWorkerCount => f.write_str("worker count must be greater than zero"),
            Self::InvalidHandshakeRateLimit => {
                f.write_str("handshake rate limit must be greater than zero")
            }
            Self::InvalidKeepalive => f.write_str("persistent keepalive must fit in u16 seconds"),
            Self::TooManyPeers => f.write_str("device has exhausted its peer index space"),
            Self::PeerNotFound => f.write_str("peer was not found"),
            Self::ShuttingDown => f.write_str("device is shutting down"),
            Self::Io(error) => write!(f, "device I/O error: {error}"),
            Self::WorkerPanicked => f.write_str("a device worker panicked"),
            Self::WorkerFailed(message) => write!(f, "a device worker failed: {message}"),
        }
    }
}

impl std::error::Error for DeviceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for DeviceError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

pub(crate) struct SecretKey(pub(crate) PeerKey);

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Owns one WireGuard interface and starts its packet workers at construction.
pub struct Device {
    state: Arc<RwLock<DeviceState>>,
    io: Option<Arc<PacketIo>>,
    stopping: Arc<AtomicBool>,
    workers: Vec<JoinHandle<io::Result<()>>>,
    worker_failure: Arc<Mutex<Option<WorkerFailure>>>,
    stats: Arc<DeviceCounters>,
    device_private_key: Arc<SecretKey>,
    device_public_key: PeerKey,
    rate_limiter: Arc<RateLimiter>,
    management: Mutex<()>,
    listen_addr: SocketAddr,
}

#[derive(Default)]
pub(crate) struct DeviceCounters {
    pub(crate) received_udp_packets: AtomicU64,
    pub(crate) received_tun_packets: AtomicU64,
    pub(crate) dropped_packets: AtomicU64,
    pub(crate) timer_send_errors: AtomicU64,
    pub(crate) udp_send_errors: AtomicU64,
}

#[derive(Clone)]
enum WorkerFailure {
    Io(String),
    Panicked,
}

impl Device {
    /// Create the interface, bind UDP and start the configured workers.
    pub fn new(config: DeviceConfig) -> Result<Self, DeviceError> {
        Self::with_io(config, |config| {
            PacketIo::open(
                config.listen,
                &config.tun_name,
                config.dual_stack,
                config.fwmark,
            )
        })
    }

    fn with_io(
        mut config: DeviceConfig,
        open: impl FnOnce(&DeviceConfig) -> io::Result<PacketIo>,
    ) -> Result<Self, DeviceError> {
        if config.workers == 0 || config.workers > MAX_WORKERS {
            return Err(DeviceError::InvalidWorkerCount);
        }
        if config.handshake_rate_limit == 0 {
            return Err(DeviceError::InvalidHandshakeRateLimit);
        }

        let private_key = Arc::new(SecretKey(config.private_key));
        config.private_key.zeroize();
        let private = StaticSecret::from(private_key.0);
        let public = PublicKey::from(&private);
        let public_key = *public.as_bytes();
        drop(private);

        let io = Arc::new(open(&config)?);
        let listen_addr = io.local_addr()?;
        let rate_limiter = Arc::new(RateLimiter::new(&public, config.handshake_rate_limit));
        let state = Arc::new(RwLock::new(DeviceState::default()));
        let stopping = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(DeviceCounters::default());
        let worker_failure = Arc::new(Mutex::new(None));
        let mut workers = Vec::with_capacity(config.workers);
        let mut worker_ios = Vec::with_capacity(config.workers);
        for _ in 0..config.workers {
            worker_ios.push(io.create_worker()?);
        }

        for (worker_id, worker_io) in worker_ios.into_iter().enumerate() {
            let context = WorkerContext {
                access_control: config.access_control.clone(),
                worker_id,
                io: Arc::clone(&io),
                worker_io,
                state: Arc::clone(&state),
                stopping: Arc::clone(&stopping),
                stats: Arc::clone(&stats),
                rate_limiter: Arc::clone(&rate_limiter),
                local_private_key: Arc::clone(&private_key),
                local_public_key: public_key,
            };
            let failure = Arc::clone(&worker_failure);
            let thread_stopping = Arc::clone(&stopping);
            let thread_io = Arc::clone(&io);
            match thread::Builder::new()
                .name(format!("portal-device-{worker_id}"))
                .spawn(
                    move || match catch_unwind(AssertUnwindSafe(|| worker::run(context))) {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(error)) => {
                            *lock(&failure) = Some(WorkerFailure::Io(error.to_string()));
                            thread_stopping.store(true, Ordering::Release);
                            thread_io.wake_all();
                            Err(error)
                        }
                        Err(_) => {
                            *lock(&failure) = Some(WorkerFailure::Panicked);
                            thread_stopping.store(true, Ordering::Release);
                            thread_io.wake_all();
                            Err(io::Error::other("device worker panicked"))
                        }
                    },
                ) {
                Ok(thread) => workers.push(thread),
                Err(error) => {
                    stopping.store(true, Ordering::Release);
                    io.wake_all();
                    for thread in workers.drain(..) {
                        let _ = thread.join();
                    }
                    return Err(DeviceError::Io(error));
                }
            }
        }

        Ok(Self {
            state,
            io: Some(io),
            stopping,
            workers,
            worker_failure,
            stats,
            device_private_key: private_key,
            device_public_key: public_key,
            rate_limiter,
            management: Mutex::new(()),
            listen_addr,
        })
    }

    /// Return the UDP address selected for the device.
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Return the device's WireGuard public key.
    pub fn public_key(&self) -> PeerKey {
        self.device_public_key
    }

    /// Add a peer or atomically replace its routes and configuration.
    pub fn upsert_peer(&self, mut config: PeerConfig) -> Result<(), DeviceError> {
        self.ensure_running()?;
        let _management = lock(&self.management);
        self.ensure_running()?;
        let keepalive = match config.persistent_keepalive {
            Some(value)
                if value.as_secs() > 0
                    && value.as_secs() <= u16::MAX as u64
                    && value.subsec_nanos() == 0 =>
            {
                Some(value.as_secs() as u16)
            }
            Some(_) => return Err(DeviceError::InvalidKeepalive),
            None => None,
        };
        let key = config.public_key;
        let requested_endpoint = config.endpoint;
        let existing = read_lock(&self.state).peers.get(&key).cloned();
        let allowed_ips = std::mem::take(&mut config.allowed_ips);
        if let Some(existing) = existing {
            let (replace_tunnel, old_endpoint) = {
                let runtime = lock(&existing.runtime);
                (
                    runtime.preshared_key != config.preshared_key || runtime.keepalive != keepalive,
                    runtime.endpoint,
                )
            };
            if replace_tunnel {
                let replacement =
                    self.build_peer(&config, keepalive, requested_endpoint.or(old_endpoint))?;
                {
                    let mut old_runtime = lock(&existing.runtime);
                    let mut new_runtime = lock(&replacement.runtime);
                    new_runtime.path = std::mem::take(&mut old_runtime.path);
                }
                write_lock(&self.state).replace_peer(&existing, replacement, allowed_ips);
            } else {
                let mut state = write_lock(&self.state);
                state.replace_routes(&existing, allowed_ips);
                if let Some(endpoint) = requested_endpoint {
                    let mut runtime = lock(&existing.runtime);
                    runtime.endpoint = Some(endpoint);
                    drop(state);
                    self.send_pending_handshake(&mut runtime, endpoint);
                }
            }
        } else {
            let peer = self.build_peer(&config, keepalive, requested_endpoint)?;
            write_lock(&self.state).insert(peer, allowed_ips);
        }
        Ok(())
    }

    fn build_peer(
        &self,
        config: &PeerConfig,
        keepalive: Option<u16>,
        endpoint: Option<SocketAddr>,
    ) -> Result<Arc<Peer>, DeviceError> {
        let index = self.reserve_peer_index()?;
        let key = config.public_key;
        Ok(Arc::new(Peer::new(
            key,
            index,
            PeerRuntime {
                path: crate::path::DirectPath::default(),
                tunnel: self.make_tunnel(key, config.preshared_key, keepalive, index),
                endpoint,
                preshared_key: config.preshared_key,
                keepalive,
                pending_handshake: false,
            },
        )))
    }

    /// Update the bounded candidate set. Only authenticated WireGuard replies verify a path.
    pub fn set_peer_candidates(
        &self,
        key: &PeerKey,
        candidates: Vec<SocketAddr>,
    ) -> Result<(), DeviceError> {
        validate_endpoints(&candidates, false, "invalid endpoint candidates")?;
        let _management = lock(&self.management);
        let peer = self.peer(key)?;
        lock(&peer.runtime)
            .path
            .configure(candidates, std::time::Instant::now());
        Ok(())
    }

    /// Wake an offline peer's next bounded probe round after a rendezvous signal.
    pub fn request_peer_probe(&self, key: &PeerKey) -> Result<(), DeviceError> {
        let peer = self.peer(key)?;
        lock(&peer.runtime)
            .path
            .request_probe(std::time::Instant::now());
        Ok(())
    }

    pub fn peer_path(&self, key: &PeerKey) -> Result<crate::PeerPath, DeviceError> {
        let peer = self.peer(key)?;
        let runtime = lock(&peer.runtime);
        let io = self.io.as_ref().expect("running device owns its backend");
        let relay = lock(&io.relay);
        let now = std::time::Instant::now();
        Ok(runtime
            .path
            .selected(now, relay.configured(), relay.ready(now)))
    }

    /// Set the lifetime of relay transport from the applied map.
    pub fn configure_relay(
        &self,
        deadline: Option<std::time::Instant>,
        reset: bool,
    ) -> Result<(), DeviceError> {
        self.ensure_running()?;
        let io = self.io.as_ref().expect("running device owns its backend");
        let mut relay = lock(&io.relay);
        if relay.configured() != deadline.is_some() {
            io.relay_dont_fragment(deadline.is_some())?;
        }
        relay.configure(deadline, reset);
        Ok(())
    }

    pub fn install_relay_session(
        &self,
        session: crate::RelaySession,
        endpoints: Vec<SocketAddr>,
        deadline: std::time::Instant,
    ) -> Result<(), DeviceError> {
        self.ensure_running()?;
        validate_endpoints(&endpoints, true, "invalid relay endpoints")?;
        let io = self.io.as_ref().expect("running device owns its backend");
        lock(&io.relay).install(session, endpoints, deadline);
        Ok(())
    }

    pub fn wants_relay_session(&self, deadline: std::time::Instant) -> bool {
        self.io
            .as_ref()
            .is_some_and(|io| lock(&io.relay).wants_session(deadline, std::time::Instant::now()))
    }

    pub fn relay_status(&self) -> Option<&'static str> {
        lock(&self.io.as_ref()?.relay).status(std::time::Instant::now())
    }

    /// Start STUN transactions without opening or replacing any transport socket.
    pub fn discover_endpoints(&self, servers: &[SocketAddr]) -> Result<(), DeviceError> {
        self.ensure_running()?;
        validate_endpoints(servers, false, "invalid STUN servers")?;
        let io = self.io.as_ref().expect("running backend");
        let requests = lock(&io.discovery).start(servers)?;
        for (server, packet) in requests {
            if io.send_udp(server, &packet).is_err() {
                self.stats.udp_send_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    /// Retry outstanding STUN transactions; answered or expired requests are excluded.
    pub fn retry_discovery(&self) -> Result<(), DeviceError> {
        self.ensure_running()?;
        let io = self.io.as_ref().expect("running backend");
        let requests = lock(&io.discovery).retransmit();
        for (server, packet) in requests {
            if io.send_udp(server, &packet).is_err() {
                self.stats.udp_send_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    pub fn discovered_endpoints(&self) -> Result<Vec<SocketAddr>, DeviceError> {
        self.ensure_running()?;
        Ok(lock(&self.io.as_ref().expect("running backend").discovery).results())
    }

    /// Remove a peer and all of its route and receiver-index entries.
    pub fn remove_peer(&self, public_key: &PeerKey) -> Result<(), DeviceError> {
        self.ensure_running()?;
        let _management = lock(&self.management);
        self.ensure_running()?;
        let removed = write_lock(&self.state).remove(public_key);
        removed.map(|_| ()).ok_or(DeviceError::PeerNotFound)
    }

    /// Set or replace a peer's current UDP endpoint. A pending handshake is
    /// sent best-effort; failures are reported by `DeviceStats::udp_send_errors`.
    pub fn set_peer_endpoint(
        &self,
        public_key: &PeerKey,
        endpoint: SocketAddr,
    ) -> Result<(), DeviceError> {
        self.ensure_running()?;
        let _management = lock(&self.management);
        self.ensure_running()?;
        let peer = self.peer(public_key)?;
        let mut runtime = lock(&peer.runtime);
        runtime.endpoint = Some(endpoint);
        self.send_pending_handshake(&mut runtime, endpoint);
        Ok(())
    }

    // Call with management locked so the peer stays current through the send.
    fn send_pending_handshake(&self, runtime: &mut PeerRuntime, endpoint: SocketAddr) {
        if !runtime.pending_handshake {
            return;
        }
        let mut buffer = [0u8; 256];
        if let Some(packet) = prepare_pending_handshake(runtime, &mut buffer) {
            let result = self
                .io
                .as_ref()
                .expect("running device owns its backend")
                .send_udp(endpoint, packet);
            if result.is_ok() {
                runtime.pending_handshake = false;
            } else {
                self.stats.udp_send_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Discard pending plaintext without replacing the peer's cryptographic session.
    pub fn discard_peer_queue(&self, public_key: &PeerKey) -> Result<usize, DeviceError> {
        let peer = self.peer(public_key)?;
        let mut runtime = lock(&peer.runtime);
        runtime.pending_handshake = false;
        Ok(runtime.tunnel.discard_queued_packets())
    }

    /// Clear a peer's current UDP endpoint.
    pub fn clear_peer_endpoint(&self, public_key: &PeerKey) -> Result<(), DeviceError> {
        self.ensure_running()?;
        let _management = lock(&self.management);
        self.ensure_running()?;
        let peer = self.peer(public_key)?;
        lock(&peer.runtime).endpoint = None;
        Ok(())
    }

    /// Read aggregate packet counters.
    pub fn stats(&self) -> DeviceStats {
        DeviceStats {
            received_udp_packets: self.stats.received_udp_packets.load(Ordering::Relaxed),
            received_tun_packets: self.stats.received_tun_packets.load(Ordering::Relaxed),
            dropped_packets: self.stats.dropped_packets.load(Ordering::Relaxed),
            timer_send_errors: self.stats.timer_send_errors.load(Ordering::Relaxed),
            udp_send_errors: self.stats.udp_send_errors.load(Ordering::Relaxed),
        }
    }

    /// Read packet counters for one peer.
    pub fn peer_stats(&self, public_key: &PeerKey) -> Result<PeerStats, DeviceError> {
        Ok(self.peer(public_key)?.stats())
    }

    /// Return an error if a worker has failed or the device is shutting down.
    pub fn health(&self) -> Result<(), DeviceError> {
        self.ensure_running()
    }

    /// Wake and join all packet workers. Repeated calls are harmless.
    pub fn shutdown(&mut self) -> Result<(), DeviceError> {
        if !self.stopping.swap(true, Ordering::AcqRel)
            && let Some(io) = self.io.as_ref()
        {
            io.wake_all();
        }
        let mut first_error = None;
        for thread in self.workers.drain(..) {
            match thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    first_error.get_or_insert(DeviceError::Io(error));
                }
                Err(_) => {
                    first_error.get_or_insert(DeviceError::WorkerPanicked);
                }
            }
        }
        if let Some(io) = self.io.take() {
            lock(&io.relay).configure(None, true);
        }
        match lock(&self.worker_failure).clone() {
            Some(WorkerFailure::Io(message)) => Err(DeviceError::WorkerFailed(message)),
            Some(WorkerFailure::Panicked) => Err(DeviceError::WorkerPanicked),
            None => first_error.map_or(Ok(()), Err),
        }
    }

    // Prefer a worker failure over the generic stopped state in API errors.
    fn ensure_running(&self) -> Result<(), DeviceError> {
        match lock(&self.worker_failure).clone() {
            Some(WorkerFailure::Io(message)) => return Err(DeviceError::WorkerFailed(message)),
            Some(WorkerFailure::Panicked) => return Err(DeviceError::WorkerPanicked),
            None => {}
        }
        if self.stopping.load(Ordering::Acquire) {
            Err(DeviceError::ShuttingDown)
        } else {
            Ok(())
        }
    }

    // Look up and clone a peer without holding the registry lock afterward.
    fn peer(&self, public_key: &PeerKey) -> Result<Arc<Peer>, DeviceError> {
        self.ensure_running()?;
        read_lock(&self.state)
            .peers
            .get(public_key)
            .cloned()
            .ok_or(DeviceError::PeerNotFound)
    }

    // Build one BoringTun tunnel using the device identity and shared limiter.
    fn make_tunnel(
        &self,
        peer_key: PeerKey,
        preshared_key: Option<PeerKey>,
        keepalive: Option<u16>,
        index: u32,
    ) -> Tunn {
        Tunn::new(
            StaticSecret::from(self.device_private_key.0),
            PublicKey::from(peer_key),
            preshared_key,
            keepalive,
            index,
            Some(Arc::clone(&self.rate_limiter)),
        )
    }

    // Reserve the next 24-bit index used in BoringTun receiver identifiers.
    fn reserve_peer_index(&self) -> Result<u32, DeviceError> {
        let mut state = write_lock(&self.state);
        if state.next_peer_index > MAX_PEER_INDEX {
            return Err(DeviceError::TooManyPeers);
        }
        let index = state.next_peer_index;
        state.next_peer_index += 1;
        Ok(index)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn validate_endpoints(
    endpoints: &[SocketAddr],
    require_non_empty: bool,
    message: &'static str,
) -> Result<(), DeviceError> {
    if (require_non_empty && endpoints.is_empty())
        || endpoints.len() > 8
        || endpoints.iter().any(|e| {
            e.port() == 0
                || e.ip().is_unspecified()
                || e.ip().is_multicast()
                || e.ip() == std::net::Ipv4Addr::BROADCAST
        })
    {
        return Err(DeviceError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            message,
        )));
    }
    Ok(())
}

// Recover poisoned locks so one panic does not make device cleanup impossible.
pub(crate) fn read_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// Acquire the write side while recovering from a previous panic.
pub(crate) fn write_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// Acquire a mutex while recovering from a previous panic.
pub(crate) fn lock<T>(lock: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// Accept decrypted source addresses only when this peer owns the winning route.
pub(crate) fn allowed_source(
    state: &RwLock<DeviceState>,
    peer: &Arc<Peer>,
    source: IpAddr,
) -> bool {
    read_lock(state)
        .by_route(source)
        .is_some_and(|route_peer| Arc::ptr_eq(&route_peer, peer))
}

// Format a replacement initiation for packets queued before an endpoint existed.
fn prepare_pending_handshake<'a>(
    runtime: &mut PeerRuntime,
    buffer: &'a mut [u8],
) -> Option<&'a [u8]> {
    match runtime.tunnel.format_handshake_initiation(buffer, true) {
        TunnResult::WriteToNetwork(packet) => Some(packet),
        _ => None,
    }
}

#[cfg(test)]
mod p2p_tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;
    use std::time::Instant;

    fn device(key: PeerKey) -> (Device, UnixDatagram) {
        let (io, tun) = PacketIo::test_backend();
        let mut config = DeviceConfig::new(key, "127.0.0.1:0".parse().unwrap(), "test");
        config.workers = 2;
        (Device::with_io(config, |_| Ok(io)).unwrap(), tun)
    }
    fn peer(device: &Device, key: PeerKey, address: &str) {
        device
            .upsert_peer(PeerConfig {
                public_key: key,
                preshared_key: None,
                endpoint: None,
                persistent_keepalive: Some(Duration::from_secs(25)),
                allowed_ips: vec![address.parse().unwrap()],
            })
            .unwrap();
    }
    fn wait_direct(device: &Device, key: &PeerKey, endpoint: SocketAddr) {
        let until = Instant::now() + Duration::from_secs(8);
        loop {
            device.health().unwrap();
            let path = device.peer_path(key).unwrap();
            if path == crate::PeerPath::Direct(endpoint) {
                break;
            }
            assert!(
                Instant::now() < until,
                "path was {path:?}, expected {endpoint}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    #[test]
    fn wireguard_falls_back_to_relay_and_recovers_direct_without_replacing_peer() {
        use relay_protocol::{Frame, Kind, MAX_DATAGRAM, NONCE, Sender, Session};
        use std::{io::ErrorKind, net::UdpSocket};

        let (a, tun_a) = device([7; 32]);
        let (b, tun_b) = device([8; 32]);
        let a_key = a.public_key();
        let b_key = b.public_key();
        peer(&a, b_key, "10.0.0.2/32");
        peer(&b, a_key, "10.0.0.1/32");
        let peer_a = a.peer(&b_key).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut counters = [Sender::default(), Sender::default()];
        let mut registered = [false; 2];
        let devices = [&a, &b];
        let keys = [a_key, b_key];
        for (i, device) in devices.into_iter().enumerate() {
            device.configure_relay(Some(deadline), true).unwrap();
            device
                .install_relay_session(
                    Session {
                        id: [i as u8; 16],
                        uplink: [1 + i as u8; 32],
                        downlink: [3 + i as u8; 32],
                        valid_for_ms: 60_000,
                        generation: "test".into(),
                    },
                    vec![relay],
                    deadline,
                )
                .unwrap();
        }

        let mut pump_relay = || {
            let mut input = [0; MAX_DATAGRAM];
            let mut output = [0; MAX_DATAGRAM];
            let (len, source) = match socket.recv_from(&mut input) {
                Ok(packet) => packet,
                Err(error)
                    if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                {
                    return;
                }
                Err(error) => panic!("relay test socket failed: {error}"),
            };
            let frame = Frame::parse(&input[..len]).unwrap();
            let from = usize::from(frame.session[0]);
            assert_eq!(source, devices[from].listen_addr());
            assert!(frame.authenticate(&[1 + from as u8; 32]));
            let reply = |to: usize,
                         kind,
                         body: &[&[u8]],
                         counters: &mut [Sender; 2],
                         out: &mut [u8; MAX_DATAGRAM]| {
                let packet = counters[to]
                    .frame(&[3 + to as u8; 32], [to as u8; 16], kind, body, out)
                    .unwrap();
                socket.send_to(packet, devices[to].listen_addr()).unwrap();
            };
            match frame.kind {
                Kind::Register => reply(
                    from,
                    Kind::Challenge,
                    &[&[42; NONCE]],
                    &mut counters,
                    &mut output,
                ),
                Kind::Confirm => {
                    assert_eq!(&frame.body[..NONCE], &[42; NONCE]);
                    registered[from] = true;
                    reply(
                        from,
                        Kind::Registered,
                        &[frame.body],
                        &mut counters,
                        &mut output,
                    );
                }
                Kind::Keepalive => {
                    reply(from, Kind::Alive, &[frame.body], &mut counters, &mut output)
                }
                Kind::Data if registered[1 - from] => {
                    let (target, packet) = frame.data().unwrap();
                    assert_eq!(target, keys[1 - from]);
                    reply(
                        1 - from,
                        Kind::Data,
                        &[&keys[from], packet],
                        &mut counters,
                        &mut output,
                    );
                }
                Kind::Data => {}
                _ => panic!("unexpected relay frame from device"),
            }
        };

        let paths = || (a.peer_path(&b_key).unwrap(), b.peer_path(&a_key).unwrap());
        let mut wait_path = |expected| {
            let until = Instant::now() + Duration::from_secs(12);
            loop {
                let (left, right) = paths();
                if left.as_str() == expected && right.as_str() == expected {
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "expected {expected}, got {left:?} / {right:?}"
                );
                pump_relay();
            }
        };
        wait_path("relayed");

        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        tun_a.send(&packet).unwrap();
        tun_b.set_nonblocking(true).unwrap();
        let mut received = [0; 100];
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(len) = tun_b.recv(&mut received) {
                assert_eq!(&received[..len], &packet);
                break;
            }
            assert!(Instant::now() < until, "no data through relay");
            pump_relay();
        }

        a.set_peer_candidates(&b_key, vec![b.listen_addr()])
            .unwrap();
        b.set_peer_candidates(&a_key, vec![a.listen_addr()])
            .unwrap();
        wait_direct(&a, &b_key, b.listen_addr());
        wait_direct(&b, &a_key, a.listen_addr());
        assert!(Arc::ptr_eq(&peer_a, &a.peer(&b_key).unwrap()));
        tun_a.send(&packet).unwrap();
        tun_b.set_nonblocking(false).unwrap();
        tun_b
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let len = tun_b.recv(&mut received).unwrap();
        assert_eq!(&received[..len], &packet);
    }

    #[test]
    fn shared_socket_stun_candidate_fanout_data_and_endpoint_recovery() {
        use std::net::UdpSocket;
        let (mut a, tun_a) = device([7; 32]);
        let (mut b, tun_b) = device([8; 32]);
        peer(&a, b.public_key(), "10.0.0.2/32");
        peer(&b, a.public_key(), "10.0.0.1/32");
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        a.discover_endpoints(&[server.local_addr().unwrap()])
            .unwrap();
        let mut request = [0; 100];
        let (len, source) = server.recv_from(&mut request).unwrap();
        assert_eq!(len, 20);
        assert_eq!(
            source,
            a.listen_addr(),
            "STUN must use the WireGuard source port"
        );
        let mut response = request[..20].to_vec();
        response[0..4].copy_from_slice(&[1, 1, 0, 12]);
        response.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
        response.extend_from_slice(&(source.port() ^ 0x2112).to_be_bytes());
        response.extend_from_slice(&[127 ^ 0x21, 0x12, 0xa4, 1 ^ 0x42]);
        server.send_to(&response, source).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while a.discovered_endpoints().unwrap().is_empty() {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(a.discovered_endpoints().unwrap(), [source]);
        assert_eq!(a.peer_path(&b.public_key()).unwrap(), crate::PeerPath::Offline);
        // A forged transport packet with a real receiver index cannot verify or redirect a path.
        let mut forged = vec![0; 32];
        forged[..4].copy_from_slice(&4u32.to_le_bytes());
        let index = read_lock(&a.state).peers[&b.public_key()].index << 8;
        forged[4..8].copy_from_slice(&index.to_le_bytes());
        server.send_to(&forged, source).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(a.peer_path(&b.public_key()).unwrap(), crate::PeerPath::Offline);
        assert!(a.peer_path(&b.public_key()).unwrap().endpoint().is_none());
        // An unreachable first candidate must not prevent the second from working.
        let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.set_peer_candidates(
            &b.public_key(),
            vec![blackhole.local_addr().unwrap(), b.listen_addr()],
        )
        .unwrap();
        b.set_peer_candidates(&a.public_key(), vec![a.listen_addr()])
            .unwrap();
        wait_direct(&a, &b.public_key(), b.listen_addr());
        wait_direct(&b, &a.public_key(), a.listen_addr());
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        tun_a.send(&packet).unwrap();
        tun_b
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut received = [0; 100];
        let len = tun_b.recv(&mut received).unwrap();
        assert_eq!(&received[..len], &packet);
        let key_b = b.public_key();
        b.shutdown().unwrap();
        let (mut replacement, _tun) = device([8; 32]);
        peer(&replacement, a.public_key(), "10.0.0.1/32");
        a.set_peer_candidates(&key_b, vec![replacement.listen_addr()])
            .unwrap();
        wait_direct(&a, &key_b, replacement.listen_addr());
        wait_direct(&replacement, &a.public_key(), a.listen_addr());
        replacement.shutdown().unwrap();
        a.shutdown().unwrap();
    }
}
