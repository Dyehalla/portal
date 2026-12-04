//! Portal UDP relay framing. Counters and keys are independent in each direction.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

pub const VERSION: u8 = 1;
pub const MAX_DATAGRAM: usize = 1441;
pub const TUN_MTU: u32 = 1300;
pub const REGISTRATION_TTL: u64 = 20;
pub const CHALLENGE_TTL: u64 = 4;
pub const OVERLAP: u64 = 10;
pub const SESSION_TTL: u64 = 120;

const MAGIC: &[u8; 4] = b"PRLY";
const HEADER: usize = 30;
const TAG: usize = 32;
// Confirm and Registered carry the challenge nonce and padding so registration
// verifies the maximum UDP payload in both directions without amplification.
pub const PROBE_BODY: usize = MAX_DATAGRAM - HEADER - TAG;
pub const NONCE: usize = 16;

pub type SessionId = [u8; 16];
pub type Key = [u8; 32];

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub uplink: Key,
    pub downlink: Key,
    pub valid_for_ms: u64,
    pub generation: String,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.uplink.zeroize();
        self.downlink.zeroize();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Register = 1,
    Challenge = 2,
    Confirm = 3,
    Registered = 4,
    Keepalive = 5,
    Alive = 6,
    Data = 7,
}

impl Kind {
    fn valid_size(self, size: usize) -> bool {
        match self {
            Self::Register | Self::Challenge | Self::Keepalive | Self::Alive => size == NONCE,
            Self::Confirm | Self::Registered => size == PROBE_BODY,
            Self::Data => size >= 32 + 32,
        }
    }
}

pub fn is_relay(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

pub struct Frame<'a> {
    pub kind: Kind,
    pub session: SessionId,
    pub counter: u64,
    pub body: &'a [u8],
    bytes: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if !(HEADER + TAG..=MAX_DATAGRAM).contains(&bytes.len())
            || !is_relay(bytes)
            || bytes[4] != VERSION
        {
            return None;
        }
        let kind = match bytes[5] {
            1 => Kind::Register,
            2 => Kind::Challenge,
            3 => Kind::Confirm,
            4 => Kind::Registered,
            5 => Kind::Keepalive,
            6 => Kind::Alive,
            7 => Kind::Data,
            _ => return None,
        };
        let body = &bytes[HEADER..bytes.len() - TAG];
        kind.valid_size(body.len()).then(|| Self {
            kind,
            session: bytes[6..22].try_into().unwrap(),
            counter: u64::from_be_bytes(bytes[22..HEADER].try_into().unwrap()),
            body,
            bytes,
        })
    }

    pub fn data(&self) -> Option<(Key, &'a [u8])> {
        (self.kind == Kind::Data).then(|| (self.body[..32].try_into().unwrap(), &self.body[32..]))
    }

    pub fn authenticate(&self, key: &Key) -> bool {
        let (signed, tag) = self.bytes.split_at(self.bytes.len() - TAG);
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("fixed HMAC key size");
        mac.update(signed);
        mac.verify_slice(tag).is_ok()
    }
}

#[derive(Default)]
pub struct Sender(u64);

impl Sender {
    pub fn frame<'a>(
        &mut self,
        key: &Key,
        session: SessionId,
        kind: Kind,
        body: &[&[u8]],
        out: &'a mut [u8; MAX_DATAGRAM],
    ) -> Option<&'a [u8]> {
        let size = body.iter().map(|part| part.len()).sum::<usize>();
        if size > PROBE_BODY || !kind.valid_size(size) {
            return None;
        }
        self.0 = self.0.checked_add(1)?;
        out[..4].copy_from_slice(MAGIC);
        out[4] = VERSION;
        out[5] = kind as u8;
        out[6..22].copy_from_slice(&session);
        out[22..HEADER].copy_from_slice(&self.0.to_be_bytes());
        let mut end = HEADER;
        for part in body {
            out[end..end + part.len()].copy_from_slice(part);
            end += part.len();
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("fixed HMAC key size");
        mac.update(&out[..end]);
        out[end..end + TAG].copy_from_slice(&mac.finalize().into_bytes());
        Some(&out[..end + TAG])
    }
}

/// A 128-packet window. Only call after verifying the frame's MAC.
#[derive(Default)]
pub struct ReplayWindow {
    highest: u64,
    seen: u128,
}

impl ReplayWindow {
    pub fn accept(&mut self, counter: u64) -> bool {
        if counter == 0 {
            return false;
        }
        if counter > self.highest {
            let advance = counter - self.highest;
            self.seen = if advance >= 128 {
                0
            } else {
                self.seen << advance
            };
            self.highest = counter;
        }
        let age = self.highest - counter;
        if age >= 128 || self.seen & (1 << age) != 0 {
            return false;
        }
        self.seen |= 1 << age;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_wire_vector() {
        let mut out = [0; MAX_DATAGRAM];
        let bytes = Sender::default()
            .frame(
                &[0x33; 32],
                [0x11; 16],
                Kind::Register,
                &[&[0x22; 16]],
                &mut out,
            )
            .unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            concat!(
                "50524c590101111111111111111111111111111111110000000000000001",
                "22222222222222222222222222222222",
                "827c77324ffcf5be6a60cc949304e50bf9e20b71f7923c5059ca4f25987f5966"
            )
        );
        let frame = Frame::parse(bytes).unwrap();
        assert!(frame.authenticate(&[0x33; 32]));
        assert!(!frame.authenticate(&[0x34; 32]));
        assert!(Frame::parse(&bytes[..bytes.len() - 1]).is_none());
    }

    #[test]
    fn limits_and_reordering() {
        let mut window = ReplayWindow::default();
        for (counter, valid) in [
            (0, false),
            (1, true),
            (130, true),
            (129, true),
            (129, false),
            (2, false),
            (3, true),
        ] {
            assert_eq!(window.accept(counter), valid);
        }
        let mut out = [0; MAX_DATAGRAM];
        let mut sender = Sender::default();
        for kind in [Kind::Confirm, Kind::Registered] {
            let frame = sender
                .frame(&[0; 32], [0; 16], kind, &[&[0; PROBE_BODY]], &mut out)
                .unwrap();
            assert_eq!(frame.len(), MAX_DATAGRAM);
            assert!(Frame::parse(frame).unwrap().kind == kind);
            assert!(
                sender
                    .frame(&[0; 32], [0; 16], kind, &[&[0; NONCE]], &mut out)
                    .is_none()
            );
        }
        assert!(
            sender
                .frame(
                    &[0; 32],
                    [0; 16],
                    Kind::Data,
                    &[&[0; PROBE_BODY + 1]],
                    &mut out
                )
                .is_none()
        );
    }
}
