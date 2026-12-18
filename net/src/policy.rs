use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{model::*, validate};
use portal::{AccessRules, PeerAccess, PeerKey};

pub use crate::validate::key_hex;

pub fn public_key(value: &str) -> Result<PeerKey, String> {
    validate::public_key(value).map_err(|error| match error {
        validate::PublicKeyError::Encoding => "invalid WireGuard public key".into(),
        validate::PublicKeyError::Coordinate => {
            "public key must be canonical and contributory".into()
        }
    })
}

pub fn validate_endpoints(endpoints: &[SocketAddr]) -> Result<(), String> {
    validate::validate_endpoints(endpoints).map_err(str::to_owned)
}

pub fn normalize_permissions(permissions: Permissions) -> Result<Permissions, String> {
    if permissions.len() > 256 {
        return Err("policy exceeds 256 peers".into());
    }
    let mut result = Permissions::new();
    let mut seen = HashSet::new();
    for (key, mut ports) in permissions {
        let key = key_hex(&public_key(&key)?);
        if !seen.insert(key.clone()) {
            return Err("duplicate normalized policy key".into());
        }
        validate_ports(&ports)?;
        ports.tcp.sort_unstable();
        ports.tcp.dedup();
        if !ports.is_empty() {
            result.insert(key, ports);
        }
    }
    Ok(result)
}

fn validate_ports(ports: &PeerPermissions) -> Result<(), String> {
    validate::validate_tcp_ports(&ports.tcp)?;
    validate::validate_service_ids(ports.services.iter().map(String::as_str))?;
    Ok(())
}

pub fn unix_now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| "system clock is before Unix epoch".into())
}

pub fn lease_deadline(map: &NetworkMap, request_started: Instant) -> Result<Instant, String> {
    let now = unix_now()?;
    let duration = map
        .expires_at
        .checked_sub(map.generated_at)
        .filter(|d| (30..=3600).contains(d))
        .ok_or("invalid network map lease")?;
    if map.generated_at > now.saturating_add(30) || map.expires_at <= now {
        return Err("network map expired or system clock is incorrect".into());
    }
    // Long polling generates the map after waiting. Start its monotonic lease
    // on receipt; counting the polling interval twice would expire short leases.
    if request_started.elapsed() > Duration::from_secs(35) {
        return Err("network map request exceeded its time budget".into());
    }
    let deadline = Instant::now() + Duration::from_secs(duration.min(map.expires_at - now));
    if deadline <= Instant::now() {
        return Err("network map lease was consumed by the request".into());
    }
    Ok(deadline)
}

pub use crate::validate::validate_service_ports;

pub fn coordinator_time(map: &NetworkMap, received_at: Instant) -> Result<u64, String> {
    let elapsed = received_at.elapsed().as_secs();
    Ok(map.generated_at.saturating_add(elapsed))
}

pub fn compile(
    map: &NetworkMap,
    local: &Permissions,
    expected_key: PeerKey,
    previous: Option<&NetworkMap>,
) -> Result<AccessRules, String> {
    compile_with_service_ports(
        map,
        local,
        expected_key,
        previous,
        &ServicePorts::new(),
        Instant::now(),
    )
    .map(|compiled| compiled.rules)
}

pub struct CompiledMap {
    pub rules: AccessRules,
    /// Validated keys in the same order as the peers in the network map.
    pub peer_keys: Vec<PeerKey>,
}

pub fn compile_with_service_ports(
    map: &NetworkMap,
    local: &Permissions,
    expected_key: PeerKey,
    previous: Option<&NetworkMap>,
    local_services: &ServicePorts,
    map_received_at: Instant,
) -> Result<CompiledMap, String> {
    if map.protocol_version != PROTOCOL_VERSION
        || map.network_id.is_empty()
        || map.generation.is_empty()
        || map.peers.len() > 4096
    {
        return Err("unsupported or oversized network map".into());
    }
    if public_key(&map.device.public_key)? != expected_key
        || map.device.owner_user_id != map.user.id
    {
        return Err("network map belongs to another device or owner".into());
    }
    if let Some(old) = previous
        && (map.network_id != old.network_id
            || map.device.id != old.device.id
            || map.user.id != old.user.id
            || map.device.ipv4 != old.device.ipv4
            || map.device.ipv6 != old.device.ipv6
            || map.generation == old.generation
                && (map.revision < old.revision
                    || map.generated_at < old.generated_at
                    || map.policy.revision < old.policy.revision))
    {
        return Err("network map identity changed or revision went backwards".into());
    }
    if let Some(stun) = &map.stun {
        if stun.port == 0 {
            return Err("invalid coordinator STUN port".into());
        }
        validate_endpoints(&stun.endpoints)?;
    }
    if let Some(relay) = map.supported_relay() {
        if relay.port == 0 {
            return Err("invalid coordinator relay port".into());
        }
        validate_endpoints(&relay.endpoints)?;
    }
    validate_device(&map.device)?;
    if normalize_permissions(map.policy.permissions.clone())? != map.policy.permissions {
        return Err("noncanonical published policy".into());
    }
    let mut ids = HashSet::from([map.device.id.clone()]);
    let mut peer_keys = Vec::with_capacity(map.peers.len());
    let mut addresses = HashSet::from([IpAddr::V4(map.device.ipv4), IpAddr::V6(map.device.ipv6)]);
    let mut rules = AccessRules {
        local_addresses: vec![map.device.ipv4.into(), map.device.ipv6.into()],
        ..Default::default()
    };
    let now = Instant::now();
    let coordinator_now = coordinator_time(map, map_received_at)?;
    for peer in &map.peers {
        validate_device(&peer.device)?;
        let key = public_key(&peer.device.public_key)?;
        if !ids.insert(peer.device.id.clone())
            || key == expected_key
            || rules.peers.contains_key(&key)
            || !addresses.insert(peer.device.ipv4.into())
            || !addresses.insert(peer.device.ipv6.into())
        {
            return Err("duplicate device, key or virtual address".into());
        }
        peer_keys.push(key);
        let key_text = key_hex(&key);
        validate_ports(&peer.incoming)?;
        validate_ports(&peer.outgoing)?;
        let confirmed = map
            .policy
            .permissions
            .get(&key_text)
            .cloned()
            .unwrap_or_default();
        if peer.incoming != confirmed {
            return Err("map incoming grants disagree with device policy".into());
        }
        let local_ports = local.get(&key_text).cloned().unwrap_or_default();
        let mut incoming_tcp = confirmed
            .tcp
            .iter()
            .copied()
            .filter(|p| local_ports.tcp.contains(p))
            .collect::<Vec<_>>();
        for (id, &port) in local_services {
            if confirmed.allows_service(id)
                && local_ports.allows_service(id)
                && !incoming_tcp.contains(&port)
            {
                incoming_tcp.push(port);
            }
        }
        let mut outgoing_services = BTreeMap::new();
        if let Some(services) = &peer.services {
            validate_service_ports(&services.ports)?;
            if services.expires_at > map.generated_at.saturating_add(SERVICE_TTL_SECONDS) {
                return Err("invalid service advertisement expiry".into());
            }
            if services.expires_at > coordinator_now {
                let until = now + Duration::from_secs(services.expires_at - coordinator_now);
                for (id, &port) in &services.ports {
                    if peer.outgoing.allows_service(id) && !peer.outgoing.tcp.contains(&port) {
                        outgoing_services.insert(port, until);
                    }
                }
            }
        }
        if let Some(exit) = &peer.exit {
            validate::validate_exit_dns(&exit.dns).map_err(str::to_owned)?;
            if exit.expires_at > map.generated_at.saturating_add(SERVICE_TTL_SECONDS) {
                return Err("invalid exit advertisement expiry".into());
            }
        }
        rules.peers.insert(
            key,
            PeerAccess {
                addresses: vec![peer.device.ipv4.into(), peer.device.ipv6.into()],
                incoming_tcp,
                outgoing_tcp: peer.outgoing.tcp.clone(),
                outgoing_services,
            },
        );
    }
    Ok(CompiledMap { rules, peer_keys })
}

fn validate_device(device: &Device) -> Result<(), String> {
    if device.id.is_empty()
        || device.owner_user_id.is_empty()
        || !device.ipv4.is_private()
        || device.ipv4.is_broadcast()
        || (device.ipv6.segments()[0] & 0xfe00) != 0xfc00
    {
        return Err("invalid device identity or virtual addresses".into());
    }
    validate_endpoints(&device.endpoints)
}

pub fn validate_signal(
    signal: &ConnectionInfo,
    map: &NetworkMap,
    local: &Permissions,
    incoming: bool,
) -> Result<PeerKey, String> {
    validate_signal_at(signal, map, local, incoming, unix_now()?)
}

/// Validate expiry against the coordinator clock projected from a live map.
/// The caller must retain the map receipt Instant across local policy edits.
pub fn validate_signal_at(
    signal: &ConnectionInfo,
    map: &NetworkMap,
    local: &Permissions,
    incoming: bool,
    coordinator_now: u64,
) -> Result<PeerKey, String> {
    if signal.protocol_version != PROTOCOL_VERSION
        || signal.network_id != map.network_id
        || signal.generation != map.generation
        || signal.expires_at <= coordinator_now
        || signal.expires_at > coordinator_now.saturating_add(15)
        || signal.revision > map.revision
    {
        return Err("stale or unknown P2P signal".into());
    }
    let peer = map
        .peers
        .iter()
        .find(|p| p.device.id == signal.peer.id)
        .ok_or("P2P peer is absent from the current map")?;
    let key = public_key(&peer.device.public_key)?;
    if signal.peer.public_key != peer.device.public_key
        || signal.peer.ipv4 != peer.device.ipv4
        || signal.peer.ipv6 != peer.device.ipv6
        || signal.peer.owner_user_id != peer.device.owner_user_id
    {
        return Err("P2P signal changes a peer identity".into());
    }
    validate_endpoints(&signal.peer.endpoints)?;
    if signal.peer.endpoints.is_empty()
        && !(signal.relay_ready == Some(true) && map.supported_relay().is_some())
    {
        return Err("P2P signal has no usable transport".into());
    }
    let allowed = if incoming {
        local.get(&key_hex(&key)).cloned().unwrap_or_default()
    } else {
        peer.outgoing.clone()
    };
    if signal.permissions.is_empty()
        || !signal.permissions.is_subset_of(&allowed)
        || incoming
            && (signal.target_policy_revision != map.policy.revision
                || !signal.permissions.is_subset_of(&peer.incoming))
        || !incoming && signal.target_policy_revision != peer.policy_revision
    {
        return Err("P2P signal is not authorized by the applied policy".into());
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> String {
        key_hex(&x25519_dalek::x25519(
            [seed; 32],
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ))
    }

    fn map() -> NetworkMap {
        let own = Device {
            id: "a".into(),
            owner_user_id: "owner".into(),
            name: "a".into(),
            public_key: key(7),
            ipv4: "10.77.0.1".parse().unwrap(),
            ipv6: "fd00::1".parse().unwrap(),
            endpoints: vec!["192.0.2.1:51820".parse().unwrap()],
            created_at: 1,
            online: true,
        };
        let mut remote = own.clone();
        remote.id = "b".into();
        remote.public_key = key(8);
        remote.ipv4 = "10.77.0.2".parse().unwrap();
        remote.ipv6 = "fd00::2".parse().unwrap();
        let ports = PeerPermissions {
            tcp: vec![443],
            services: Default::default(),
        };
        NetworkMap {
            protocol_version: PROTOCOL_VERSION,
            network_id: "network".into(),
            generation: "generation".into(),
            revision: 5,
            generated_at: unix_now().unwrap(),
            expires_at: unix_now().unwrap() + 30,
            stun: None,
            relay: None,
            user: User {
                id: "owner".into(),
                name: "owner".into(),
                is_admin: false,
                created_at: 1,
            },
            device: own,
            policy: DevicePolicy {
                revision: 2,
                permissions: Permissions::from([(key(8), ports.clone())]),
            },
            desired_policy: None,
            peers: vec![Peer {
                device: remote,
                online: true,
                services: None,
                exit: None,
                policy_revision: 3,
                incoming: ports,
                outgoing: PeerPermissions::default(),
            }],
        }
    }

    #[test]
    fn discovery_descriptor_is_validated_before_map_application() {
        let mut map = map();
        let own = public_key(&map.device.public_key).unwrap();
        map.stun = Some(StunService {
            port: 3478,
            endpoints: vec![],
        });
        assert!(compile(&map, &Permissions::new(), own, None).is_ok());
        map.stun.as_mut().unwrap().port = 0;
        assert!(compile(&map, &Permissions::new(), own, None).is_err());
        map.stun = Some(StunService {
            port: 3478,
            endpoints: vec!["0.0.0.0:3478".parse().unwrap()],
        });
        assert!(compile(&map, &Permissions::new(), own, None).is_err());
    }

    #[test]
    fn relay_descriptor_preserves_compatibility_and_validates_supported_version() {
        let mut map = map();
        let own = public_key(&map.device.public_key).unwrap();
        let old_json = serde_json::to_value(&map).unwrap();
        assert!(old_json.get("relay").is_none());
        assert!(
            serde_json::from_value::<NetworkMap>(old_json)
                .unwrap()
                .relay
                .is_none()
        );
        map.relay = Some(RelayService {
            version: u8::MAX,
            port: 0,
            endpoints: vec![],
        });
        assert!(map.supported_relay().is_none());
        assert!(compile(&map, &map.policy.permissions, own, None).is_ok());
        map.relay.as_mut().unwrap().version = relay_protocol::VERSION;
        assert!(compile(&map, &map.policy.permissions, own, None).is_err());
        map.relay.as_mut().unwrap().port = 3479;
        assert!(compile(&map, &map.policy.permissions, own, None).is_ok());
    }

    #[test]
    fn local_policy_and_confirmed_binding_are_both_required_without_owner_bypass() {
        let map = map();
        let own = public_key(&key(7)).unwrap();
        let remote = public_key(&key(8)).unwrap();
        let rules = compile(&map, &Permissions::new(), own, None).unwrap();
        assert!(rules.peers[&remote].incoming_tcp.is_empty());
        assert!(rules.peers[&remote].outgoing_tcp.is_empty());
        let rules = compile(&map, &map.policy.permissions, own, None).unwrap();
        assert_eq!(rules.peers[&remote].incoming_tcp, [443]);
        assert!(rules.peers[&remote].outgoing_tcp.is_empty());
        let unknown = Permissions::from([(
            key(9),
            PeerPermissions {
                tcp: vec![443],
                services: Default::default(),
            },
        )]);
        assert_eq!(compile(&map, &unknown, own, None).unwrap().peers.len(), 1);
    }

    #[test]
    fn terminal_permission_is_compiled_to_the_dedicated_port() {
        let mut map = map();
        let own = public_key(&map.device.public_key).unwrap();
        let remote = public_key(&map.peers[0].device.public_key).unwrap();
        map.policy
            .permissions
            .get_mut(&key_hex(&remote))
            .unwrap()
            .services
            .insert(TERMINAL_SERVICE.into());
        map.peers[0]
            .incoming
            .services
            .insert(TERMINAL_SERVICE.into());
        let local = Permissions::from([(
            key_hex(&remote),
            PeerPermissions {
                tcp: vec![],
                services: [TERMINAL_SERVICE.into()].into(),
            },
        )]);
        let rules = compile_with_service_ports(
            &map,
            &local,
            own,
            None,
            &[(TERMINAL_SERVICE.into(), 2222)].into(),
            Instant::now(),
        )
        .unwrap()
        .rules;
        assert!(rules.peers[&remote].incoming_tcp.contains(&2222));
    }

    #[test]
    fn file_permission_is_compiled_independently_from_terminal_and_tcp() {
        let mut map = map();
        let own = public_key(&map.device.public_key).unwrap();
        let remote = public_key(&map.peers[0].device.public_key).unwrap();
        map.policy
            .permissions
            .get_mut(&key_hex(&remote))
            .unwrap()
            .services
            .insert(FILE_SERVICE.into());
        map.peers[0].incoming.services.insert(FILE_SERVICE.into());
        let local = Permissions::from([(
            key_hex(&remote),
            PeerPermissions {
                tcp: vec![],
                services: [FILE_SERVICE.into()].into(),
            },
        )]);
        let rules = compile_with_service_ports(
            &map,
            &local,
            own,
            None,
            &[(TERMINAL_SERVICE.into(), 2222), (FILE_SERVICE.into(), 2223)].into(),
            Instant::now(),
        )
        .unwrap()
        .rules;
        assert_eq!(rules.peers[&remote].incoming_tcp, [2223]);
    }

    #[test]
    fn client_uses_only_advertised_remote_ports_with_service_grants() {
        let mut map = map();
        let own = public_key(&map.device.public_key).unwrap();
        let remote = public_key(&map.peers[0].device.public_key).unwrap();
        map.peers[0].outgoing.services.insert("logs".into());
        let local = &map.policy.permissions;
        let rules = compile(&map, local, own, None).unwrap();
        assert!(rules.peers[&remote].outgoing_services.is_empty());
        assert_eq!(rules.peers[&remote].incoming_tcp, [443]);

        map.peers[0].services = Some(ServiceAdvertisement {
            ports: ServicePorts::from([("logs".into(), 9222), (FILE_SERVICE.into(), 9223)]),
            expires_at: map.generated_at + SERVICE_TTL_SECONDS,
        });
        let rules = compile_with_service_ports(
            &map,
            local,
            own,
            None,
            &[(TERMINAL_SERVICE.into(), 2224), (FILE_SERVICE.into(), 2225)].into(),
            Instant::now(),
        )
        .unwrap()
        .rules;
        assert!(rules.peers[&remote].outgoing_tcp.is_empty());
        assert_eq!(
            rules.peers[&remote]
                .outgoing_services
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            [9222]
        );

        map.peers[0].services.as_mut().unwrap().expires_at = map.generated_at;
        let rules = compile(&map, local, own, None).unwrap();
        assert!(rules.peers[&remote].outgoing_services.is_empty());
    }

    #[test]
    fn forged_bindings_collisions_policy_and_replays_are_rejected_before_apply() {
        let map = map();
        let own = public_key(&key(7)).unwrap();
        for kind in 0..8 {
            let mut bad = map.clone();
            match kind {
                0 => bad.device.public_key = key(8),
                1 => bad.peers[0].device.ipv4 = bad.device.ipv4,
                2 => bad.peers.push(bad.peers[0].clone()),
                3 => bad.peers[0].incoming.tcp.push(22),
                4 => bad.network_id = "other".into(),
                5 => bad.revision = 1,
                6 => bad.user.id = "other-owner".into(),
                _ => bad.peers[0].outgoing.tcp.push(0),
            }
            assert!(
                compile(&bad, &bad.policy.permissions, own, Some(&map)).is_err(),
                "case {kind}"
            );
        }
    }

    #[test]
    fn short_leases_renew_after_long_poll_and_signals_cannot_expand_applied_grants() {
        let map = map();
        let deadline = lease_deadline(&map, Instant::now() - Duration::from_secs(15)).unwrap();
        assert!(deadline > Instant::now() + Duration::from_secs(28));
        let mut expired = map.clone();
        expired.generated_at -= 31;
        expired.expires_at -= 31;
        assert!(lease_deadline(&expired, Instant::now()).is_err());
        let mut signal = ConnectionInfo {
            request_id: "request".into(),
            protocol_version: PROTOCOL_VERSION,
            network_id: map.network_id.clone(),
            generation: map.generation.clone(),
            revision: map.revision,
            peer: map.peers[0].device.clone(),
            permissions: PeerPermissions {
                tcp: vec![443],
                services: Default::default(),
            },
            target_policy_revision: map.policy.revision,
            relay_ready: None,
            expires_at: unix_now().unwrap() + 10,
        };
        assert!(validate_signal(&signal, &map, &map.policy.permissions, true).is_ok());
        // A valid signal must survive a 21-second host clock difference while
        // its ten-second server-side lifetime and future bound remain enforced.
        for skew in [-21i64, 21] {
            let server_now = (unix_now().unwrap() as i64 + skew) as u64;
            let mut remote_signal = signal.clone();
            remote_signal.expires_at = server_now + 10;
            assert!(
                validate_signal_at(
                    &remote_signal,
                    &map,
                    &map.policy.permissions,
                    true,
                    server_now
                )
                .is_ok()
            );
            assert!(
                validate_signal_at(
                    &remote_signal,
                    &map,
                    &map.policy.permissions,
                    true,
                    server_now + 10
                )
                .is_err()
            );
            remote_signal.expires_at = server_now + 16;
            assert!(
                validate_signal_at(
                    &remote_signal,
                    &map,
                    &map.policy.permissions,
                    true,
                    server_now
                )
                .is_err()
            );
        }
        assert!(validate_signal(&signal, &map, &Permissions::new(), true).is_err());
        signal.permissions.tcp.push(22);
        assert!(validate_signal(&signal, &map, &map.policy.permissions, true).is_err());
        signal.permissions.tcp.pop();
        signal.peer.ipv4 = "10.77.0.3".parse().unwrap();
        assert!(validate_signal(&signal, &map, &map.policy.permissions, true).is_err());
    }

    #[test]
    fn exit_advertisement_validates_dns_and_ttl() {
        let mut map = map();
        let own = public_key(&map.device.public_key).unwrap();
        map.peers[0].exit = Some(ExitAdvertisement {
            ipv4: true,
            ipv6: false,
            dns: vec!["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()],
            expires_at: map.generated_at + SERVICE_TTL_SECONDS,
        });
        assert!(compile(&map, &map.policy.permissions, own, None).is_ok());

        // Loopback or link-local DNS must be rejected.
        map.peers[0].exit.as_mut().unwrap().dns = vec!["127.0.0.1".parse().unwrap()];
        assert!(compile(&map, &map.policy.permissions, own, None).is_err());
        map.peers[0].exit.as_mut().unwrap().dns = vec!["169.254.169.254".parse().unwrap()];
        assert!(compile(&map, &map.policy.permissions, own, None).is_err());

        // Excessive expiry beyond SERVICE_TTL_SECONDS must be rejected.
        map.peers[0].exit.as_mut().unwrap().dns = vec!["1.1.1.1".parse().unwrap()];
        map.peers[0].exit.as_mut().unwrap().expires_at = map.generated_at + SERVICE_TTL_SECONDS + 1;
        assert!(compile(&map, &map.policy.permissions, own, None).is_err());
    }
}
