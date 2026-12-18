use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Instant;

use portal::{PeerKey, TransitRole};
use portal_net::model::{EXIT_SERVICE, NetworkMap, Permissions, PublishExit};
use portal_net::policy;

use crate::platform::linux::exit_gateway::ExitGateway;
use crate::platform::linux::vpn_client::{VPN_STATE_FILE, VpnClientStack, VpnPersistedState};
use crate::snapshot::VpnSnapshot;

const DEFAULT_EXIT_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
];

pub(crate) struct VpnManager {
    tun_name: String,
    state_path: PathBuf,
    mode: VpnMode,
}

enum VpnMode {
    None,
    Client {
        selected_exit_device_id: String,
        stack: VpnClientStack,
        dns_ready: bool,
        reason: Option<String>,
        active: bool,
    },
    Exit {
        uplink: String,
        gateway: ExitGateway,
        dns: Vec<IpAddr>,
    },
}

pub(crate) struct ReconciledTransit {
    pub transit: TransitRole,
    pub blocked_cidrs: Vec<(Ipv4Addr, u8)>,
    pub default_route_peer: Option<PeerKey>,
}

impl VpnManager {
    pub(crate) fn new(tun_name: impl Into<String>) -> Self {
        Self::with_state_path(tun_name, PathBuf::from(VPN_STATE_FILE))
    }

    pub(crate) fn with_state_path(tun_name: impl Into<String>, state_path: PathBuf) -> Self {
        Self {
            tun_name: tun_name.into(),
            state_path,
            mode: VpnMode::None,
        }
    }

    /// Restore a previously active VPN client selection from `/run/portal-vpn.state`
    /// after an unexpected restart, keeping the kill-switch active while waiting for a lease/path.
    pub(crate) fn restore_from_state(&mut self) {
        let Ok(Some(saved)) = VpnPersistedState::load(&self.state_path) else {
            return;
        };
        if saved.role == "client"
            && let Some(exit_id) = saved.selected_exit_device_id
        {
            let mut stack = VpnClientStack::new(self.tun_name.clone());
            let reason = match stack.enable_kill_switch() {
                Ok(()) => Some("waiting for network lease and exit node path".into()),
                Err(err) => Some(format!("failed to restore kill-switch: {err}")),
            };
            self.mode = VpnMode::Client {
                selected_exit_device_id: exit_id,
                stack,
                dns_ready: false,
                reason,
                active: false,
            };
            self.persist_state();
        }
    }

    /// Enable or disable exit node mode. Mutually exclusive with VPN client mode.
    pub(crate) fn set_exit(&mut self, enabled: bool, uplink: Option<String>) -> Result<String, String> {
        if !enabled {
            match &mut self.mode {
                VpnMode::Exit { gateway, .. } => {
                    gateway.disable()?;
                    self.mode = VpnMode::None;
                    VpnPersistedState::remove(&self.state_path);
                    return Ok("exit node disabled".into());
                }
                VpnMode::None => return Ok("exit node already disabled".into()),
                VpnMode::Client { .. } => {
                    return Err("VPN client is active; disconnect VPN before changing exit mode".into());
                }
            }
        }

        if matches!(self.mode, VpnMode::Client { .. }) {
            return Err(
                "cannot enable exit node while VPN client is active (disconnect VPN first)".into(),
            );
        }
        let uplink = match uplink.map(|u| u.trim().to_owned()).filter(|u| !u.is_empty()) {
            Some(u) => u,
            None => ExitGateway::detect_default_uplink(&self.tun_name)?,
        };

        if let VpnMode::Exit {
            uplink: current, ..
        } = &self.mode
            && current == &uplink
        {
            return Ok(format!("exit node already enabled on {uplink}"));
        }

        // Preflight check before touching nftables or advertising readiness.
        let preflight = ExitGateway::preflight(&uplink)?;
        if let VpnMode::Exit { gateway, .. } = &mut self.mode {
            let _ = gateway.disable();
            self.mode = VpnMode::None;
        }
        let gateway = ExitGateway::enable(&self.tun_name, preflight)?;
        let dns = DEFAULT_EXIT_DNS.to_vec();
        self.mode = VpnMode::Exit {
            uplink: uplink.clone(),
            gateway,
            dns,
        };
        self.persist_state();
        Ok(format!("exit node enabled on {uplink}"))
    }

    /// Begin full-tunnel IPv4 VPN client mode toward `device_id`.
    /// Activation order: Kill-switch -> Policy routing -> (DNS & WireGuard 0.0.0.0/0 in reconcile).
    pub(crate) fn connect_client(
        &mut self,
        device_id: String,
        client_virtual_ipv4: Ipv4Addr,
    ) -> Result<String, String> {
        if matches!(self.mode, VpnMode::Exit { .. }) {
            return Err(
                "cannot connect VPN client while exit node is active (disable exit node first)"
                    .into(),
            );
        }
        if device_id.trim().is_empty() {
            return Err("exit device_id must not be empty".into());
        }

        // Reuse existing stack if switching exit nodes while kill-switch is already up.
        let mut stack = match std::mem::replace(&mut self.mode, VpnMode::None) {
            VpnMode::Client { mut stack, .. } => {
                let _ = stack.disable_dns();
                stack
            }
            _ => VpnClientStack::new(self.tun_name.clone()),
        };

        // Step 1: Kill-switch first (fail closed).
        if let Err(err) = stack.enable_kill_switch() {
            return Err(format!("could not enable VPN kill-switch: {err}"));
        }

        // Step 2: Policy routing.
        if let Err(err) = stack.enable_policy_routing(client_virtual_ipv4) {
            // Keep kill-switch active on partial failure? On initial connect failure before
            // user traffic switched, roll back cleanly if policy routing fails to install.
            let _ = stack.disable_all();
            VpnPersistedState::remove(&self.state_path);
            return Err(format!("could not configure VPN policy routing: {err}"));
        }

        self.mode = VpnMode::Client {
            selected_exit_device_id: device_id.clone(),
            stack,
            dns_ready: false,
            reason: Some("connecting to exit node".into()),
            active: false,
        };
        self.persist_state();
        Ok(format!("VPN connecting via exit node {device_id}"))
    }

    /// Tear down VPN client host stack (DNS -> Policy routing -> Kill-switch).
    /// Caller MUST remove WireGuard `0.0.0.0/0` and set `TransitRole::Disabled` BEFORE calling this.
    pub(crate) fn begin_disconnect_client(&mut self) -> Option<VpnClientStack> {
        match std::mem::replace(&mut self.mode, VpnMode::None) {
            VpnMode::Client { stack, .. } => Some(stack),
            other => {
                self.mode = other;
                None
            }
        }
    }

    pub(crate) fn finish_disconnect_client(&mut self, mut stack: VpnClientStack) -> Result<String, String> {
        let result = stack.disable_all();
        VpnPersistedState::remove(&self.state_path);
        result?;
        Ok("VPN disconnected".into())
    }

    /// Reconcile transit rules, exit nftables set, and client DNS/status against the latest network map.
    pub(crate) fn reconcile(
        &mut self,
        map: &NetworkMap,
        local: &Permissions,
        peer_keys: &[PeerKey],
        deadline: Instant,
        map_received_at: Instant,
        path_connected: impl Fn(&PeerKey) -> bool,
    ) -> ReconciledTransit {
        let now = Instant::now();
        let lease_active = deadline > now;
        let lease_remaining = deadline.saturating_duration_since(now).as_secs();
        let coordinator_now = policy::coordinator_time(map, map_received_at).unwrap_or(map.generated_at);

        match &mut self.mode {
            VpnMode::None => ReconciledTransit {
                transit: TransitRole::Disabled,
                blocked_cidrs: Vec::new(),
                default_route_peer: None,
            },
            VpnMode::Exit { gateway, .. } => {
                let mut allowed_keys = HashSet::new();
                let mut allowed_ips = HashSet::new();
                if lease_active {
                    for (peer, &key) in map.peers.iter().zip(peer_keys) {
                        let key_text = policy::key_hex(&key);
                        let locally_allowed = local
                            .get(&key_text)
                            .is_some_and(|perm| perm.allows_service(EXIT_SERVICE));
                        if peer.incoming.allows_service(EXIT_SERVICE) && locally_allowed {
                            allowed_keys.insert(key);
                            allowed_ips.insert(peer.device.ipv4);
                        }
                    }
                }
                if let Err(err) = gateway.sync_clients(&allowed_ips, lease_remaining) {
                    eprintln!("portal: exit gateway sync failed: {err}");
                }
                ReconciledTransit {
                    transit: TransitRole::ExitNode {
                        allowed_clients: allowed_keys,
                    },
                    blocked_cidrs: gateway.local_subnets().to_vec(),
                    default_route_peer: None,
                }
            }
            VpnMode::Client {
                selected_exit_device_id,
                stack,
                dns_ready,
                reason,
                active,
            } => {
                if !lease_active {
                    *active = false;
                    *reason = Some("network lease expired (kill-switch active)".into());
                    return ReconciledTransit {
                        transit: TransitRole::Disabled,
                        blocked_cidrs: Vec::new(),
                        default_route_peer: None,
                    };
                }

                // Ensure policy routing is active (e.g. after crash-recovery restore).
                if !stack.policy_routing_active() {
                    if let Err(err) = stack.enable_policy_routing(map.device.ipv4) {
                        *active = false;
                        *reason = Some(format!("policy routing error: {err}"));
                        return ReconciledTransit {
                            transit: TransitRole::Disabled,
                            blocked_cidrs: Vec::new(),
                            default_route_peer: None,
                        };
                    }
                }

                let found = map
                    .peers
                    .iter()
                    .zip(peer_keys)
                    .find(|(peer, _)| peer.device.id == *selected_exit_device_id);
                let Some((peer, &exit_key)) = found else {
                    *active = false;
                    *reason = Some("exit node is no longer in network map (kill-switch active)".into());
                    return ReconciledTransit {
                        transit: TransitRole::Disabled,
                        blocked_cidrs: Vec::new(),
                        default_route_peer: None,
                    };
                };

                if !peer.outgoing.allows_service(EXIT_SERVICE) {
                    *active = false;
                    *reason = Some("exit permission revoked (kill-switch active)".into());
                    return ReconciledTransit {
                        transit: TransitRole::Disabled,
                        blocked_cidrs: Vec::new(),
                        default_route_peer: None,
                    };
                }

                let Some(exit_adv) = peer.exit.as_ref().filter(|adv| {
                    adv.ipv4 && adv.expires_at > coordinator_now
                }) else {
                    *active = false;
                    *reason = Some("exit node is not ready (kill-switch active)".into());
                    return ReconciledTransit {
                        transit: TransitRole::Disabled,
                        blocked_cidrs: Vec::new(),
                        default_route_peer: None,
                    };
                };

                let dns_servers = if exit_adv.dns.is_empty() {
                    DEFAULT_EXIT_DNS.as_slice()
                } else {
                    exit_adv.dns.as_slice()
                };
                match stack.configure_dns(dns_servers) {
                    Ok(()) => {
                        *dns_ready = true;
                    }
                    Err(err) => {
                        *dns_ready = false;
                        *active = false;
                        *reason = Some(format!("DNS configuration failed (kill-switch active): {err}"));
                        return ReconciledTransit {
                            transit: TransitRole::Disabled,
                            blocked_cidrs: Vec::new(),
                            default_route_peer: None,
                        };
                    }
                }

                let connected = path_connected(&exit_key);
                *active = connected;
                *reason = if connected {
                    None
                } else {
                    Some("waiting for WireGuard path to exit node".into())
                };
                ReconciledTransit {
                    transit: TransitRole::Client {
                        exit_peer: exit_key,
                    },
                    blocked_cidrs: Vec::new(),
                    default_route_peer: Some(exit_key),
                }
            }
        }
    }

    /// Update client active/connecting status on periodic tick when path state changes.
    pub(crate) fn refresh_client_path(&mut self, lease_active: bool, path_connected: bool) {
        if let VpnMode::Client {
            dns_ready,
            reason,
            active,
            ..
        } = &mut self.mode
        {
            if !lease_active {
                *active = false;
                *reason = Some("network lease expired (kill-switch active)".into());
            } else if *dns_ready {
                *active = path_connected;
                if path_connected {
                    *reason = None;
                } else if reason.is_none() {
                    *reason = Some("waiting for WireGuard path to exit node".into());
                }
            }
        }
    }

    pub(crate) fn selected_exit_device_id(&self) -> Option<&str> {
        match &self.mode {
            VpnMode::Client {
                selected_exit_device_id,
                ..
            } => Some(selected_exit_device_id.as_str()),
            _ => None,
        }
    }

    /// Return the current exit readiness payload to publish to the coordinator.
    pub(crate) fn exit_advertisement(&self, lease_active: bool, shutting_down: bool) -> PublishExit {
        if !lease_active || shutting_down {
            return PublishExit::default();
        }
        match &self.mode {
            VpnMode::Exit { dns, .. } => PublishExit {
                ipv4: true,
                ipv6: false,
                dns: dns.clone(),
            },
            _ => PublishExit::default(),
        }
    }

    pub(crate) fn snapshot(&self) -> VpnSnapshot {
        match &self.mode {
            VpnMode::None => VpnSnapshot {
                role: "none",
                state: "disabled",
                selected_exit_device_id: None,
                uplink: None,
                dns_ready: false,
                reason: None,
            },
            VpnMode::Exit { uplink, .. } => VpnSnapshot {
                role: "exit",
                state: "active",
                selected_exit_device_id: None,
                uplink: Some(uplink.clone()),
                dns_ready: true,
                reason: None,
            },
            VpnMode::Client {
                selected_exit_device_id,
                stack,
                dns_ready,
                reason,
                active,
            } => {
                let state = if *active && *dns_ready {
                    "active"
                } else if !*dns_ready
                    || reason
                        .as_deref()
                        .is_some_and(|r| r.contains("kill-switch") || r.contains("revoked") || r.contains("failed"))
                {
                    "blocked"
                } else if stack.kill_switch_active() {
                    "connecting"
                } else {
                    "blocked"
                };
                VpnSnapshot {
                    role: "client",
                    state,
                    selected_exit_device_id: Some(selected_exit_device_id.clone()),
                    uplink: None,
                    dns_ready: *dns_ready,
                    reason: reason.clone(),
                }
            }
        }
    }

    /// Clean up exit node rules on graceful shutdown.
    /// Per plan: on client mode, kill-switch stays active until explicit disconnect (`portal vpn down` or `portal vpn reset`).
    pub(crate) fn cleanup_on_shutdown(&mut self) {
        if let VpnMode::Exit { gateway, .. } = &mut self.mode {
            let _ = gateway.disable();
            self.mode = VpnMode::None;
            VpnPersistedState::remove(&self.state_path);
        }
    }

    fn persist_state(&self) {
        let state = match &self.mode {
            VpnMode::None => {
                VpnPersistedState::remove(&self.state_path);
                return;
            }
            VpnMode::Client {
                selected_exit_device_id,
                stack,
                ..
            } => VpnPersistedState {
                role: "client".into(),
                tun_name: self.tun_name.clone(),
                selected_exit_device_id: Some(selected_exit_device_id.clone()),
                uplink: None,
                kill_switch_configured: stack.kill_switch_active(),
                policy_routing_configured: stack.policy_routing_active(),
                dns_configured: stack.dns_active(),
                exit_nft_configured: false,
            },
            VpnMode::Exit { uplink, .. } => VpnPersistedState {
                role: "exit".into(),
                tun_name: self.tun_name.clone(),
                selected_exit_device_id: None,
                uplink: Some(uplink.clone()),
                kill_switch_configured: false,
                policy_routing_configured: false,
                dns_configured: false,
                exit_nft_configured: true,
            },
        };
        if let Err(err) = state.save(Path::new(&self.state_path)) {
            eprintln!("portal: could not save VPN state {}: {err}", self.state_path.display());
        }
    }
}
