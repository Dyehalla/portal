use crate::{
    error::{Error, Result},
    models::{EXIT_SERVICE, Permissions, RelayService, ServicePorts},
};
use rand::{RngCore, rngs::OsRng};
use relay_protocol::{
    CHALLENGE_TTL, Frame, Key, Kind, MAX_DATAGRAM, NONCE, OVERLAP, REGISTRATION_TTL, ReplayWindow,
    SESSION_TTL, Sender, Session, SessionId, VERSION,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

const MAX_DEVICES: usize = 4096;
const MAX_SOURCES: usize = 8192;
const GLOBAL_RATE: Rate = Rate(24_000, 24 * 1024 * 1024);
const DEVICE_RATE: Rate = Rate(3_000, 3 * 1024 * 1024);
const SOURCE_RATE: Rate = Rate(6_000, 6 * 1024 * 1024);

pub(crate) struct Server {
    socket: UdpSocket,
    state: Shared,
    pub descriptor: RelayService,
}

impl Server {
    pub async fn bind(addr: SocketAddr, endpoints: Vec<SocketAddr>) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr).await?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let mut options = vec![(libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)];
            if addr.is_ipv6() {
                options.push((libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER));
            }
            let value = libc::IP_PMTUDISC_DO;
            // Also set the IPv4 option on dual-stack listeners for mapped IPv4 peers.
            for (level, option) in options {
                if unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        level,
                        option,
                        (&value as *const i32).cast(),
                        std::mem::size_of_val(&value) as _,
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(Self {
            descriptor: RelayService {
                version: VERSION,
                port: socket.local_addr()?.port(),
                endpoints,
            },
            socket,
            state: Shared::default(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn shared(&self) -> Shared {
        self.state.clone()
    }

    pub async fn run(self) {
        let mut input = [0; MAX_DATAGRAM + 1];
        let mut output = [0; MAX_DATAGRAM];
        let mut cleanup = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                packet = self.socket.recv_from(&mut input) => {
                    let (len, source) = match packet {
                        Ok(packet) => packet,
                        Err(error) if matches!(error.raw_os_error(), Some(libc::ECONNREFUSED | libc::EMSGSIZE | libc::EHOSTUNREACH | libc::ENETUNREACH)) => continue,
                        Err(error) => {
                            eprintln!("portal-coordinator: relay UDP listener failed: {error}");
                            return;
                        }
                    };
                    let mut state = self.state.lock();
                    if let Some((destination, bytes)) = state.receive(
                        source, &input[..len], &mut output, Instant::now(),
                    ) {
                        if !state.global.take(GLOBAL_RATE, bytes.len(), Instant::now()) {
                            state.counters.rate_limited += 1;
                        } else if self.socket.try_send_to(bytes, destination).is_err() {
                            state.counters.send_failed += 1;
                        }
                    }
                }
                _ = cleanup.tick() => self.state.lock().cleanup(Instant::now()),
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let mut state = self.state.lock();
        state.running = false;
        state.sessions.clear();
        state.devices.clear();
        state.services.clear();
        state.exits.clear();
        state.sources.clear();
        state.active.clear();
    }
}

#[derive(Clone, Default)]
pub(crate) struct Shared(Arc<Mutex<State>>);

impl Shared {
    pub fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub fn health(&self) -> serde_json::Value {
        let state = self.lock();
        serde_json::json!({
            "status": if state.available() { "ok" } else { "failed" },
            "sessions": state.sessions.len(),
            "policy_revision": state.policy.as_ref().map(|p| p.revision),
            "drops": state.counters,
        })
    }
}

pub(crate) struct PolicyDevice {
    pub token_hash: Key,
    pub permissions: Permissions,
}

pub(crate) struct Policy {
    pub revision: u64,
    pub generation: String,
    pub devices: HashMap<String, PolicyDevice>,
}

struct Lease {
    public_key: String,
    token_hash: Key,
    deadline: Instant,
    rate: Budget,
    downlink_rate: Budget,
    pending: Option<SessionId>,
    retired: Option<SessionId>,
    issue_after: Instant,
}

struct Binding {
    address: SocketAddr,
    registration_until: Instant,
}

struct Challenge {
    address: SocketAddr,
    nonce: [u8; NONCE],
    until: Instant,
}

struct Registration {
    secrets: Session,
    peer: Key,
    deadline: Instant,
    binding: Option<Binding>,
    challenge: Option<Challenge>,
    replay: ReplayWindow,
    sender: Sender,
}

impl Registration {
    fn address(&self, now: Instant) -> Option<SocketAddr> {
        let binding = self.binding.as_ref()?;
        (self.deadline > now && binding.registration_until > now).then_some(binding.address)
    }

    fn send<'a>(
        &mut self,
        kind: Kind,
        body: &[&[u8]],
        out: &'a mut [u8; MAX_DATAGRAM],
    ) -> Option<&'a [u8]> {
        self.sender
            .frame(&self.secrets.downlink, self.secrets.id, kind, body, out)
    }
}

#[derive(Default, Serialize)]
struct Counters {
    malformed: u64,
    rate_limited: u64,
    unknown_session: u64,
    invalid_mac: u64,
    replay: u64,
    unregistered: u64,
    forbidden: u64,
    send_failed: u64,
}

pub(crate) struct State {
    running: bool,
    pub policy: Option<Policy>,
    services: HashMap<String, (Instant, ServicePorts)>,
    exits: HashMap<String, Instant>,
    devices: HashMap<Key, Lease>,
    sessions: HashMap<SessionId, Registration>,
    active: HashMap<Key, SessionId>,
    sources: HashMap<IpAddr, Budget>,
    global: Budget,
    counters: Counters,
}

impl Default for State {
    fn default() -> Self {
        Self {
            running: true,
            policy: None,
            services: HashMap::new(),
            exits: HashMap::new(),
            devices: HashMap::new(),
            sessions: HashMap::new(),
            active: HashMap::new(),
            sources: HashMap::new(),
            global: Budget::new(GLOBAL_RATE, Instant::now()),
            counters: Counters::default(),
        }
    }
}

impl State {
    pub fn update_policy(&mut self, policy: Option<Policy>) {
        if let (Some(old), Some(new)) = (&self.policy, &policy)
            && old.generation != new.generation
        {
            self.devices.clear();
        }
        self.policy = policy;
        self.cleanup(Instant::now());
    }

    pub fn lease(
        &mut self,
        key: Key,
        public_key: String,
        token_hash: Key,
        deadline: Instant,
    ) -> bool {
        if !self.running
            || !self
                .policy
                .as_ref()
                .and_then(|p| p.devices.get(&public_key))
                .is_some_and(|device| device.token_hash == token_hash)
        {
            return false;
        }
        if let Some(device) = self.devices.get_mut(&key)
            && device.token_hash == token_hash
        {
            device.deadline = device.deadline.max(deadline);
            return true;
        }
        if self.devices.len() < MAX_DEVICES {
            let now = Instant::now();
            self.devices.insert(
                key,
                Lease {
                    public_key,
                    token_hash,
                    deadline,
                    rate: Budget::new(DEVICE_RATE, now),
                    downlink_rate: Budget::new(DEVICE_RATE, now),
                    pending: None,
                    retired: None,
                    issue_after: now,
                },
            );
            return true;
        }
        false
    }

    pub fn advertise(&mut self, key: String, services: ServicePorts, expires: Instant) {
        if !self.running {
            return;
        }
        if services.is_empty() {
            self.services.remove(&key);
        } else {
            self.services.insert(key, (expires, services));
        }
    }

    pub fn advertise_exit(&mut self, key: String, enabled: bool, expires: Instant) {
        if !self.running {
            return;
        }
        if !enabled {
            self.exits.remove(&key);
        } else {
            self.exits.insert(key, expires);
        }
    }

    pub fn issue(&mut self, key: Key, token_hash: Key) -> Result<Session> {
        let now = Instant::now();
        let policy = self
            .policy
            .as_ref()
            .filter(|_| self.running)
            .ok_or_else(Error::busy)?;
        let lease = self
            .devices
            .get_mut(&key)
            .filter(|lease| lease.deadline > now && lease.token_hash == token_hash)
            .ok_or_else(|| Error::conflict("an active network map lease is required"))?;
        if now < lease.issue_after {
            return Err(Error::busy());
        }
        lease.issue_after = now + Duration::from_secs(2);
        let deadline = lease.deadline.min(now + Duration::from_secs(SESSION_TTL));
        let valid_for_ms = deadline.duration_since(now).as_millis() as u64;
        let mut id = random();
        while self.sessions.contains_key(&id) {
            id = random();
        }
        let reply = Session {
            id,
            uplink: random(),
            downlink: random(),
            valid_for_ms,
            generation: policy.generation.clone(),
        };
        let secrets = Session {
            id,
            uplink: reply.uplink,
            downlink: reply.downlink,
            valid_for_ms,
            generation: reply.generation.clone(),
        };
        if let Some(previous) = lease.pending.replace(id) {
            self.sessions.remove(&previous);
        }
        if let Some(previous) = lease.retired.take() {
            self.sessions.remove(&previous);
        }
        self.sessions.insert(
            id,
            Registration {
                secrets,
                peer: key,
                deadline,
                binding: None,
                challenge: None,
                replay: ReplayWindow::default(),
                sender: Sender::default(),
            },
        );
        Ok(reply)
    }

    pub fn available(&self) -> bool {
        self.running && self.policy.is_some()
    }

    pub fn ready(&self, key: &Key, now: Instant) -> bool {
        self.available()
            && self
                .active
                .get(key)
                .and_then(|id| self.sessions.get(id))
                .and_then(|session| session.address(now))
                .is_some()
    }

    fn cleanup(&mut self, now: Instant) {
        let policy = self.policy.as_ref();
        self.devices.retain(|_, lease| {
            lease.deadline > now
                && policy.is_some_and(|policy| {
                    policy
                        .devices
                        .get(&lease.public_key)
                        .is_some_and(|device| device.token_hash == lease.token_hash)
                })
        });
        self.sessions.retain(|_, session| {
            session.deadline > now && self.devices.contains_key(&session.peer)
        });
        self.active.retain(|_, id| self.sessions.contains_key(id));
        self.services.retain(|_, (expires, _)| *expires > now);
        self.exits.retain(|_, expires| *expires > now);
        self.sources
            .retain(|_, budget| now.duration_since(budget.updated) < Duration::from_secs(3));
    }

    fn receive<'a>(
        &mut self,
        source: SocketAddr,
        bytes: &[u8],
        out: &'a mut [u8; MAX_DATAGRAM],
        now: Instant,
    ) -> Option<(SocketAddr, &'a [u8])> {
        let Some(frame) = Frame::parse(bytes) else {
            self.counters.malformed += 1;
            return None;
        };
        if !matches!(
            frame.kind,
            Kind::Register | Kind::Confirm | Kind::Keepalive | Kind::Data
        ) {
            self.counters.malformed += 1;
            return None;
        }
        if !self.allow_source(source.ip(), bytes.len(), now)
            || !self.global.take(GLOBAL_RATE, bytes.len(), now)
        {
            self.counters.rate_limited += 1;
            return None;
        }
        let Some(session) = self
            .sessions
            .get_mut(&frame.session)
            .filter(|s| s.deadline > now)
        else {
            self.counters.unknown_session += 1;
            return None;
        };
        if !frame.authenticate(&session.secrets.uplink) {
            self.counters.invalid_mac += 1;
            return None;
        }
        let peer = session.peer;
        let lease = self.devices.get_mut(&peer)?;
        if !lease.rate.take(DEVICE_RATE, bytes.len(), now) {
            self.counters.rate_limited += 1;
            return None;
        }
        let confirmed = session.address(now) == Some(source);
        let valid_source = match frame.kind {
            Kind::Data => confirmed,
            Kind::Confirm => session.challenge.as_ref().is_some_and(|challenge| {
                challenge.address == source
                    && challenge.until > now
                    && frame.body[..NONCE] == challenge.nonce
            }),
            _ => true,
        };
        if !valid_source {
            self.counters.unregistered += 1;
            return None;
        }
        if !session.replay.accept(frame.counter) {
            self.counters.replay += 1;
            return None;
        }

        match frame.kind {
            Kind::Register | Kind::Keepalive if frame.kind == Kind::Register || !confirmed => {
                let nonce = if let Some(challenge) = &session.challenge
                    && challenge.until > now
                {
                    if challenge.address != source {
                        return None;
                    }
                    challenge.nonce
                } else {
                    let nonce = random();
                    session.challenge = Some(Challenge {
                        address: source,
                        nonce,
                        until: now + Duration::from_secs(CHALLENGE_TTL),
                    });
                    nonce
                };
                Some((source, session.send(Kind::Challenge, &[&nonce], out)?))
            }
            Kind::Keepalive => {
                session.binding.as_mut()?.registration_until =
                    now + Duration::from_secs(REGISTRATION_TTL);
                Some((source, session.send(Kind::Alive, &[frame.body], out)?))
            }
            Kind::Confirm => {
                session.challenge = None;
                session.binding = Some(Binding {
                    address: source,
                    registration_until: now + Duration::from_secs(REGISTRATION_TTL),
                });
                if lease.pending == Some(frame.session) {
                    lease.pending = None;
                    lease.retired = self.active.insert(peer, frame.session);
                }
                let response = session.send(Kind::Registered, &[frame.body], out)?;
                if let Some(old) = lease.retired.and_then(|id| self.sessions.get_mut(&id)) {
                    old.deadline = old.deadline.min(now + Duration::from_secs(OVERLAP));
                }
                Some((source, response))
            }
            Kind::Data => {
                let (target, packet) = frame.data()?;
                if !self.permitted(&peer, &target, now) {
                    self.counters.forbidden += 1;
                    return None;
                }
                let Some(destination) = self
                    .active
                    .get(&target)
                    .and_then(|id| self.sessions.get_mut(id))
                else {
                    self.counters.unregistered += 1;
                    return None;
                };
                let Some(address) = destination.address(now) else {
                    self.counters.unregistered += 1;
                    return None;
                };
                if !self
                    .devices
                    .get_mut(&target)?
                    .downlink_rate
                    .take(DEVICE_RATE, bytes.len(), now)
                {
                    self.counters.rate_limited += 1;
                    return None;
                }
                Some((
                    address,
                    destination.send(Kind::Data, &[&peer, packet], out)?,
                ))
            }
            _ => {
                self.counters.unregistered += 1;
                None
            }
        }
    }

    fn allow_source(&mut self, ip: IpAddr, len: usize, now: Instant) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
            },
            other => other,
        };
        let full = self.sources.len() >= MAX_SOURCES;
        match self.sources.entry(ip) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.get_mut().take(SOURCE_RATE, len, now)
            }
            std::collections::hash_map::Entry::Vacant(entry) if !full => entry
                .insert(Budget::new(SOURCE_RATE, now))
                .take(SOURCE_RATE, len, now),
            _ => false,
        }
    }

    fn permitted(&self, source: &Key, target: &Key, now: Instant) -> bool {
        let Some(source) = self
            .devices
            .get(source)
            .filter(|lease| lease.deadline > now)
        else {
            return false;
        };
        let Some(target) = self
            .devices
            .get(target)
            .filter(|lease| lease.deadline > now)
        else {
            return false;
        };
        self.allowed_direction(&source.public_key, &target.public_key, now)
            || self.allowed_direction(&target.public_key, &source.public_key, now)
    }

    fn allowed_direction(&self, source: &str, target: &str, now: Instant) -> bool {
        let Some(grant) = self
            .policy
            .as_ref()
            .and_then(|policy| policy.devices.get(target))
            .and_then(|device| device.permissions.get(source))
        else {
            return false;
        };
        !grant.tcp.is_empty()
            || self.services.get(target).is_some_and(|(expiry, ports)| {
                *expiry > now && ports.keys().any(|id| grant.allows_service(id))
            })
            || (grant.allows_service(EXIT_SERVICE)
                && self.exits.get(target).is_some_and(|expiry| *expiry > now))
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut value = [0; N];
    OsRng.fill_bytes(&mut value);
    value
}

#[derive(Clone, Copy)]
struct Rate(u32, u32);

struct Budget {
    packets: f64,
    bytes: f64,
    updated: Instant,
}

impl Budget {
    fn new(rate: Rate, now: Instant) -> Self {
        Self {
            packets: rate.0 as f64,
            bytes: rate.1 as f64,
            updated: now,
        }
    }

    fn take(&mut self, rate: Rate, len: usize, now: Instant) -> bool {
        let elapsed = now.duration_since(self.updated).as_secs_f64();
        self.updated = now;
        self.packets = (self.packets + elapsed * rate.0 as f64).min(rate.0 as f64);
        self.bytes = (self.bytes + elapsed * rate.1 as f64).min(rate.1 as f64);
        if self.packets < 1.0 || self.bytes < len as f64 {
            return false;
        }
        self.packets -= 1.0;
        self.bytes -= len as f64;
        true
    }
}
