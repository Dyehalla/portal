use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};

use rand::{RngCore, rngs::OsRng};
use relay_protocol::{
    Frame, Key, Kind, MAX_DATAGRAM, NONCE, OVERLAP, PROBE_BODY, REGISTRATION_TTL, ReplayWindow,
    Sender, Session,
};

use crate::platform::PacketIo;

const KEEPALIVE: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(2);
const RENEW: Duration = Duration::from_secs(20);

#[derive(Default)]
pub(crate) struct Relay {
    deadline: Option<Instant>,
    active: Option<ClientSession>,
    pending: Option<ClientSession>,
    retired: Option<ClientSession>,
    ready_since: Option<Instant>,
}

struct ClientSession {
    secrets: Session,
    deadline: Instant,
    register_until: Instant,
    endpoints: Vec<SocketAddr>,
    endpoint_index: usize,
    retry_endpoint_at: Instant,
    next_send: Instant,
    requested: [u8; NONCE],
    challenge: Option<([u8; NONCE], Instant)>,
    registration_until: Option<Instant>,
    mtu_issue: bool,
    sender: Sender,
    replay: ReplayWindow,
}

impl ClientSession {
    fn endpoint(&self) -> SocketAddr {
        self.endpoints[self.endpoint_index]
    }

    fn ready(&self, now: Instant) -> bool {
        self.deadline > now && self.registration_until.is_some_and(|until| until > now)
    }

    fn send(&mut self, io: &PacketIo, kind: Kind, body: &[&[u8]]) -> io::Result<()> {
        let mut out = [0; MAX_DATAGRAM];
        let packet = self
            .sender
            .frame(&self.secrets.uplink, self.secrets.id, kind, body, &mut out)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid relay datagram size or counter",
                )
            })?;
        io.send_udp(self.endpoint(), packet)
    }

    fn tick(&mut self, io: &PacketIo, now: Instant) {
        if self.ready(now) {
            self.retry_endpoint_at = now + Duration::from_secs(6);
        } else if now >= self.retry_endpoint_at {
            self.endpoint_index = (self.endpoint_index + 1) % self.endpoints.len();
            self.retry_endpoint_at = now + Duration::from_secs(6);
        }
        if self.challenge.is_some_and(|(_, until)| until <= now) {
            self.mtu_issue = true;
            self.challenge = None;
        }
        if now >= self.next_send {
            let ready = self.ready(now);
            self.next_send = now + if ready { KEEPALIVE } else { RETRY };
            OsRng.fill_bytes(&mut self.requested);
            let requested = self.requested;
            // Keepalive can also discover a changed NAT binding at the relay.
            let kind = if ready {
                Kind::Keepalive
            } else {
                Kind::Register
            };
            let _ = self.send(io, kind, &[&requested]);
        }
    }

    fn receive<'a>(
        &mut self,
        io: &PacketIo,
        source: SocketAddr,
        frame: Frame<'a>,
        now: Instant,
    ) -> Option<(Key, &'a [u8])> {
        if self.deadline <= now
            || self.endpoint() != source
            || !matches!(
                frame.kind,
                Kind::Challenge | Kind::Registered | Kind::Alive | Kind::Data
            )
            || !frame.authenticate(&self.secrets.downlink)
            || !self.replay.accept(frame.counter)
        {
            return None;
        }
        match frame.kind {
            Kind::Challenge => {
                let nonce = frame.body.try_into().unwrap();
                // Preserve the time of the first unanswered full-size probe.
                if self.challenge.is_none_or(|(old, _)| old != nonce) {
                    self.challenge = Some((nonce, now + RETRY));
                }
                let mut probe = [0; PROBE_BODY];
                probe[..NONCE].copy_from_slice(&nonce);
                if self.send(io, Kind::Confirm, &[&probe]).is_err() {
                    self.mtu_issue = true;
                }
            }
            Kind::Registered
                if self
                    .challenge
                    .is_some_and(|(nonce, _)| frame.body[..NONCE] == nonce) =>
            {
                self.challenge = None;
                self.mtu_issue = false;
                self.registration_until = Some(now + Duration::from_secs(REGISTRATION_TTL - 2));
                self.next_send = now + KEEPALIVE;
            }
            Kind::Alive if self.ready(now) && frame.body == self.requested => {
                self.registration_until = Some(now + Duration::from_secs(REGISTRATION_TTL - 2));
            }
            Kind::Data if self.ready(now) => return frame.data(),
            _ => {}
        }
        None
    }
}

impl Relay {
    pub fn configure(&mut self, deadline: Option<Instant>, reset: bool) {
        if reset || deadline.is_none() {
            *self = Self::default();
        }
        self.deadline = deadline;
    }

    pub fn configured(&self) -> bool {
        self.deadline.is_some()
    }

    pub fn install(&mut self, secrets: Session, mut endpoints: Vec<SocketAddr>, deadline: Instant) {
        let now = Instant::now();
        if !self.configured()
            || endpoints.is_empty()
            || deadline <= now
            || [&self.active, &self.pending, &self.retired]
                .into_iter()
                .flatten()
                .any(|session| session.secrets.id == secrets.id)
        {
            return;
        }
        if let Some(active) = &self.active
            && let Some(index) = endpoints
                .iter()
                .position(|endpoint| *endpoint == active.endpoint())
        {
            endpoints.swap(0, index);
        }
        self.pending = Some(ClientSession {
            secrets,
            deadline,
            register_until: now + Duration::from_secs((endpoints.len() as u64 * 6).max(12)),
            endpoints,
            endpoint_index: 0,
            retry_endpoint_at: now + Duration::from_secs(6),
            next_send: now,
            requested: [0; NONCE],
            challenge: None,
            registration_until: None,
            mtu_issue: false,
            sender: Sender::default(),
            replay: ReplayWindow::default(),
        });
    }

    pub fn wants_session(&self, map_deadline: Instant, now: Instant) -> bool {
        self.configured()
            && map_deadline.saturating_duration_since(now) >= Duration::from_secs(3)
            && !self
                .pending
                .as_ref()
                .is_some_and(|session| session.deadline > now)
            && self.active.as_ref().is_none_or(|session| {
                session.deadline <= now
                    || session
                        .registration_until
                        .is_some_and(|until| now >= until + RETRY)
                    || session.deadline <= now + RENEW
                        && map_deadline > session.deadline + Duration::from_secs(2)
            })
    }

    pub fn ready(&self, now: Instant) -> Option<(SocketAddr, Instant)> {
        self.deadline.filter(|deadline| *deadline > now)?;
        let session = self.active.as_ref().filter(|s| s.ready(now))?;
        Some((session.endpoint(), self.ready_since?))
    }

    pub fn status(&self, now: Instant) -> Option<&'static str> {
        if !self.configured() {
            return None;
        }
        if self.ready(now).is_some() {
            return Some("registered");
        }
        if self
            .pending
            .iter()
            .chain(self.active.iter())
            .any(|s| s.mtu_issue)
        {
            return Some("mtu_probe_failed");
        }
        Some("registering")
    }

    pub fn tick(&mut self, io: &PacketIo, now: Instant) {
        if self.deadline.is_some_and(|deadline| deadline <= now) {
            self.configure(self.deadline, true);
            return;
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|session| session.register_until <= now)
        {
            self.pending = None;
        }
        for slot in [&mut self.active, &mut self.pending, &mut self.retired] {
            if slot.as_ref().is_some_and(|session| session.deadline <= now) {
                *slot = None;
            }
        }
        if self.ready(now).is_none() {
            self.ready_since = None;
        }
        if let Some(session) = &mut self.active {
            session.tick(io, now);
        }
        if let Some(session) = &mut self.pending {
            session.tick(io, now);
        }
    }

    pub fn receive<'a>(
        &mut self,
        io: &PacketIo,
        source: SocketAddr,
        packet: &'a [u8],
        now: Instant,
    ) -> Option<(Key, &'a [u8])> {
        self.deadline.filter(|deadline| *deadline > now)?;
        let frame = Frame::parse(packet)?;
        let was_ready = self.ready(now).is_some();
        let data = if let Some(session) = self
            .pending
            .as_mut()
            .filter(|s| s.secrets.id == frame.session)
        {
            session.receive(io, source, frame, now);
            if session.ready(now) {
                let new = self.pending.take();
                self.retired = std::mem::replace(&mut self.active, new);
                if let Some(old) = &mut self.retired {
                    old.deadline = old.deadline.min(now + Duration::from_secs(OVERLAP));
                }
            }
            None
        } else {
            [&mut self.active, &mut self.retired]
                .into_iter()
                .find_map(|slot| slot.as_mut().filter(|s| s.secrets.id == frame.session))?
                .receive(io, source, frame, now)
        };
        if !was_ready && self.active.as_ref().is_some_and(|s| s.ready(now)) {
            self.ready_since = Some(now);
        }
        data
    }

    pub fn send(&mut self, io: &PacketIo, peer: &Key, packet: &[u8]) -> io::Result<()> {
        let now = Instant::now();
        self.active
            .as_mut()
            .filter(|s| s.ready(now) && self.deadline.is_some_and(|deadline| deadline > now))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "relay registration unavailable",
                )
            })?
            .send(io, Kind::Data, &[peer, packet])
    }
}
