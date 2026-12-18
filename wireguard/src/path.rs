//! Bounded direct-path probing. Authentication is supplied by WireGuard itself.
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const FRESH: Duration = Duration::from_secs(90);
const ROUND: Duration = Duration::from_secs(15);
const RELAY_FRESH: Duration = Duration::from_secs(15);
const CHECK_DIRECT: Duration = Duration::from_secs(8);
const CHECK_RELAY: Duration = Duration::from_secs(5);
const BACKOFF: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerPath {
    Direct(SocketAddr),
    Relayed(SocketAddr),
    Probing,
    Offline,
}

impl PeerPath {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct(_) => "direct",
            Self::Relayed(_) => "relayed",
            Self::Probing => "probing",
            Self::Offline => "offline",
        }
    }

    pub fn endpoint(self) -> Option<SocketAddr> {
        match self {
            Self::Direct(endpoint) | Self::Relayed(endpoint) => Some(endpoint),
            Self::Probing | Self::Offline => None,
        }
    }

    pub fn is_connected(self) -> bool {
        matches!(self, Self::Direct(_) | Self::Relayed(_))
    }
}

#[derive(Default)]
pub(crate) struct DirectPath {
    candidates: Vec<SocketAddr>,
    verified: Option<(SocketAddr, Instant)>,
    round: Option<Instant>,
    next: Option<Instant>,
    direct_checked: Option<Instant>,
    direct_attempted: bool,
    direct_probe_sent: Option<Instant>,
    direct_response: Option<(SocketAddr, u32, Instant)>,
    relay_verified: Option<Instant>,
    relay_next: Option<Instant>,
}

impl DirectPath {
    pub fn configure(&mut self, candidates: Vec<SocketAddr>, now: Instant) {
        if candidates != self.candidates {
            self.candidates = candidates;
            self.round = None;
            self.next = Some(now);
            self.direct_attempted = false;
        }
    }

    pub fn request_probe(&mut self, now: Instant) {
        if !matches!(self.snapshot(now), PeerPath::Direct(_)) && self.round.is_none() {
            self.next = Some(now);
        }
    }

    pub fn received(&mut self, source: SocketAddr, now: Instant) {
        self.verified = Some((source, now));
        self.round = None;
        self.next = Some(now + FRESH);
        self.direct_attempted = true;
    }

    pub fn direct_fresh(&self, now: Instant, using_relay: bool) -> bool {
        let freshness = if using_relay { RELAY_FRESH } else { FRESH };
        self.verified
            .is_some_and(|(_, last)| now.duration_since(last) < freshness)
    }

    pub fn direct_response(&mut self, source: SocketAddr, index: u32, now: Instant) {
        self.direct_response = Some((source, index, now + Duration::from_secs(5)));
    }

    pub fn direct_ack(&self, source: SocketAddr, index: Option<u32>, now: Instant) -> bool {
        self.direct_response
            .is_some_and(|(address, response_index, until)| {
                now < until && source == address && index == Some(response_index)
            })
    }

    pub fn relay_received(&mut self, now: Instant) {
        self.relay_verified = Some(now);
    }

    pub fn relay_fresh(&self, now: Instant, registration: Instant) -> bool {
        self.relay_verified
            .is_some_and(|last| last >= registration && now.duration_since(last) < RELAY_FRESH)
    }

    pub fn relay_probe(&mut self, now: Instant, registration: Instant) -> bool {
        let direct_round_done = self.direct_attempted && self.round.is_none()
            || self.verified.is_some()
            || self.candidates.is_empty();
        if self.direct_fresh(now, true)
            || !direct_round_done
            || self
                .direct_probe_sent
                .is_some_and(|sent| now.duration_since(sent) < Duration::from_secs(2))
            || self.relay_next.is_some_and(|next| next > now)
            || self
                .relay_verified
                .is_some_and(|last| last >= registration && now.duration_since(last) < CHECK_RELAY)
        {
            return false;
        }
        self.relay_next = Some(now + CHECK_RELAY);
        true
    }

    pub fn probes_with_relay(&mut self, now: Instant) -> Vec<SocketAddr> {
        if let Some((verified, last)) = self.verified
            && now.duration_since(last) >= CHECK_DIRECT
            && self
                .direct_checked
                .is_none_or(|sent| now.duration_since(sent) >= CHECK_DIRECT)
            && (self.direct_fresh(now, true) || self.next.is_some_and(|next| next > now + BACKOFF))
        {
            self.direct_checked = Some(now);
            self.next = Some(now + CHECK_DIRECT);
            self.direct_probe_sent = Some(now);
            return vec![verified];
        }
        let probes = self.probe_candidates(now, true);
        if !probes.is_empty() {
            self.direct_probe_sent = Some(now);
        }
        probes
    }

    pub fn selected(
        &self,
        now: Instant,
        configured: bool,
        relay: Option<(SocketAddr, Instant)>,
    ) -> PeerPath {
        if configured {
            if self.direct_fresh(now, true)
                && let Some((endpoint, _)) = self.verified
            {
                return PeerPath::Direct(endpoint);
            }
            if let Some((endpoint, registration)) = relay
                && self.relay_fresh(now, registration)
            {
                return PeerPath::Relayed(endpoint);
            }
            return if self.round.is_some() || relay.is_some() {
                PeerPath::Probing
            } else {
                PeerPath::Offline
            };
        }
        self.snapshot(now)
    }

    pub fn snapshot(&self, now: Instant) -> PeerPath {
        if let Some((endpoint, time)) = self.verified
            && now.duration_since(time) < FRESH
        {
            return PeerPath::Direct(endpoint);
        }
        if self.round.is_some() {
            PeerPath::Probing
        } else {
            PeerPath::Offline
        }
    }

    pub fn probes(&mut self, now: Instant) -> Vec<SocketAddr> {
        self.probe_candidates(now, false)
    }

    fn probe_candidates(&mut self, now: Instant, use_verified: bool) -> Vec<SocketAddr> {
        if self.candidates.is_empty() && !(use_verified && self.verified.is_some())
            || self.next.is_some_and(|next| now < next)
        {
            return Vec::new();
        }
        if self
            .round
            .is_some_and(|start| now.duration_since(start) >= ROUND)
        {
            self.round = None;
            self.next = Some(now + BACKOFF);
            return Vec::new();
        }
        self.round.get_or_insert(now);
        self.direct_attempted = true;
        self.next = Some(now + Duration::from_secs(5));
        let mut candidates = self.candidates.clone();
        if let Some((endpoint, _)) = self.verified
            && !candidates.contains(&endpoint)
        {
            candidates.push(endpoint);
        }
        candidates
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_round_backoff_confirmation_roaming_and_expiry() {
        let now = Instant::now();
        let a = "127.0.0.1:1".parse().unwrap();
        let b = "127.0.0.1:2".parse().unwrap();
        let mut path = DirectPath::default();
        path.configure(vec![a, b], now);
        assert_eq!(path.probes(now), [a, b]);
        assert_eq!(path.snapshot(now), PeerPath::Probing);
        assert!(path.probes(now + Duration::from_secs(1)).is_empty());
        assert!(path.probes(now + ROUND).is_empty());
        assert_eq!(path.snapshot(now + ROUND), PeerPath::Offline);
        assert!(
            path.probes(now + ROUND + BACKOFF - Duration::from_secs(1))
                .is_empty()
        );
        assert_eq!(path.probes(now + ROUND + BACKOFF), [a, b]);
        path.received(b, now + ROUND + BACKOFF);
        assert_eq!(path.snapshot(now + ROUND + BACKOFF), PeerPath::Direct(b));
        assert!(path.probes(now + ROUND + BACKOFF).is_empty());
        assert_eq!(path.snapshot(now + ROUND + BACKOFF + FRESH), PeerPath::Offline);
        assert_eq!(path.probes(now + ROUND + BACKOFF + FRESH), [a, b]);
    }
}
