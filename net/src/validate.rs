use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[derive(Debug)]
pub enum PublicKeyError {
    Encoding,
    Coordinate,
}

pub fn public_key(value: &str) -> Result<[u8; 32], PublicKeyError> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PublicKeyError::Encoding);
    }
    let mut key = [0; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)
            .map_err(|_| PublicKeyError::Encoding)?;
    }
    let mut modulus = [0xff; 32];
    modulus[0] = 0xed;
    modulus[31] = 0x7f;
    if key.iter().rev().cmp(modulus.iter().rev()) != std::cmp::Ordering::Less
        || x25519_dalek::x25519([9; 32], key) == [0; 32]
    {
        return Err(PublicKeyError::Coordinate);
    }
    Ok(key)
}

pub fn key_hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn validate_tcp_ports(ports: &[u16]) -> Result<(), &'static str> {
    if ports.len() > 1024 || ports.contains(&0) {
        return Err("invalid TCP permissions");
    }
    Ok(())
}

pub fn validate_service_ids<'a>(
    ids: impl ExactSizeIterator<Item = &'a str>,
) -> Result<(), &'static str> {
    if ids.len() > 32
        || ids.into_iter().any(|id| {
            id.is_empty()
                || id.len() > 32
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
    {
        return Err("invalid service IDs");
    }
    Ok(())
}

pub fn validate_endpoints(endpoints: &[SocketAddr]) -> Result<(), &'static str> {
    if endpoints.len() > 8
        || endpoints.iter().any(|e| {
            e.port() == 0
                || e.ip().is_unspecified()
                || e.ip().is_multicast()
                || e.ip() == Ipv4Addr::BROADCAST
        })
    {
        return Err("invalid endpoint candidates");
    }
    Ok(())
}
pub fn validate_service_ports(ports: &crate::model::ServicePorts) -> Result<(), &'static str> {
    if ports.values().any(|port| *port == 0)
        || validate_service_ids(ports.keys().map(String::as_str)).is_err()
    {
        return Err("invalid service inventory");
    }
    Ok(())
}

pub fn validate_exit_dns(dns: &[IpAddr]) -> Result<(), &'static str> {
    if dns.len() > 4
        || dns.iter().any(|ip| {
            ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.is_link_local())
        })
    {
        return Err("invalid exit DNS addresses");
    }
    Ok(())
}
