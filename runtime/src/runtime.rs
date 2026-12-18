use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::api::LocalApi;
use crate::file_service::FileServiceSupervisor;
use crate::managed::{Agent, ManagedState, Prepared};
use crate::management::ManagementRequest;
use crate::platform::linux::vpn_client::PORTAL_FWMARK;
use crate::platform::{HostPlatform, LinuxPlatform};
use crate::services::Services;
use crate::terminal::TerminalSupervisor;
use crate::vpn::VpnManager;
use crate::{InterfaceAddress, RuntimeConfig, SecretKey};
use portal::{AccessControl, AllowedIp, Device, DeviceConfig, PeerConfig, PeerKey};
use portal_net::{
    model::{NetworkMap, Permissions, PublishExit, ServicePorts},
    policy,
};
use zeroize::Zeroize;

const LOOP_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone)]
struct PeerRecord {
    endpoint: Option<SocketAddr>,
    keepalive: Option<Duration>,
    allowed_ips: Vec<AllowedIp>,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct RuntimeSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    terminal_user: Option<String>,
}

enum SettingsStore {
    ConfigFile(PathBuf),
    StateFile(PathBuf),
}

impl SettingsStore {
    fn load_state(path: &std::path::Path) -> Result<RuntimeSettings, String> {
        if !path.try_exists().map_err(|error| error.to_string())? {
            return Ok(RuntimeSettings::default());
        }
        let bytes = crate::private_file::read(path, 64 * 1024)?;
        serde_json::from_slice(&bytes)
            .map_err(|error| format!("invalid saved runtime settings: {error}"))
    }

    fn save_terminal_user(&self, user: &str) -> Result<(), String> {
        match self {
            Self::ConfigFile(path) => crate::FileConfig::save_terminal_user(path, user),
            Self::StateFile(path) => {
                let mut settings = Self::load_state(path).unwrap_or_default();
                settings.terminal_user = Some(user.to_owned());
                let bytes = serde_json::to_vec(&settings).map_err(|error| error.to_string())?;
                crate::private_file::write(path, &bytes, false)
            }
        }
    }

    fn save_file_root(&self, root: &std::path::Path) -> Result<(), String> {
        match self {
            Self::ConfigFile(path) => crate::FileConfig::save_file_root(path, root),
            Self::StateFile(path) => {
                let mut settings = Self::load_state(path).unwrap_or_default();
                settings.file_root = Some(root.to_path_buf());
                let bytes = serde_json::to_vec(&settings).map_err(|error| error.to_string())?;
                crate::private_file::write(path, &bytes, false)
            }
        }
    }
}

pub(crate) struct Runtime {
    pub(crate) managed: Option<ManagedState>,
    access_control: Option<Arc<AccessControl>>,
    web_setup: bool,
    pub(crate) dual_stack: bool,
    device: Option<Device>,
    tun_name: String,
    mtu: u32,
    addresses: Vec<InterfaceAddress>,
    link_up: bool,
    auto_routes: bool,
    peers: HashMap<PeerKey, PeerRecord>,
    routes: HashMap<AllowedIp, bool>,
    pub(crate) shutdown_requested: bool,
    platform: Arc<dyn HostPlatform>,
    services: Services,
    running_services: ServicePorts,
    settings: Option<SettingsStore>,
    vpn: VpnManager,
    last_map_file: Option<PathBuf>,
}

/// Create the WireGuard device, configure its host interface, serve the local API, and clean up.
pub(crate) fn run_device(options: RuntimeConfig) -> Result<(), String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(run_device_async(options))
}

async fn run_device_async(mut options: RuntimeConfig) -> Result<(), String> {
    let platform: Arc<dyn HostPlatform> = Arc::new(LinuxPlatform);
    platform.install_signal_handlers();
    platform.ensure_interface_absent(&options.tun_name)?;

    let prepared = if let Some(config) = options.coordinator.take() {
        let key = boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(
            options.private_key.0,
        ))
        .to_bytes();
        Some(Prepared::load(config, key).await?)
    } else {
        None
    };
    if let Some(prepared) = &prepared {
        options.addresses = vec![
            InterfaceAddress {
                address: prepared.map.device.ipv4.into(),
                prefix_len: 32,
            },
            InterfaceAddress {
                address: prepared.map.device.ipv6.into(),
                prefix_len: 128,
            },
        ];
    }
    let access_control = (prepared.is_some() || options.web_profile_file.is_some())
        .then(|| Arc::new(AccessControl::default()));

    let mut device_config = DeviceConfig::new(
        options.private_key.0,
        options.listen,
        options.tun_name.clone(),
    );
    device_config.dual_stack = options.dual_stack;
    device_config.access_control = access_control.clone();
    if access_control.is_some() && unsafe { libc::geteuid() == 0 } {
        device_config.fwmark = Some(PORTAL_FWMARK);
    }
    if let Some(workers) = options.workers {
        device_config.workers = workers;
    }
    if let Some(rate_limit) = options.handshake_rate_limit {
        device_config.handshake_rate_limit = rate_limit;
    }
    let device = match Device::new(device_config) {
        Ok(device) => device,
        Err(error) => return Err(error.to_string()),
    };
    options.private_key.0.zeroize();

    let mut configured_addresses = Vec::new();
    let mut link_up = false;
    let setup_result = (|| {
        platform.set_mtu(&options.tun_name, options.mtu)?;
        for address in &options.addresses {
            platform.add_interface_address(&options.tun_name, *address)?;
            configured_addresses.push(*address);
        }
        platform.set_interface_up(&options.tun_name)?;
        link_up = true;
        Ok::<(), String>(())
    })();

    if let Err(error) = setup_result {
        let _ = platform.cleanup_interface(&options.tun_name, &configured_addresses, link_up);
        let mut device = device;
        let _ = device.shutdown();
        return Err(error);
    }

    let tun_name = options.tun_name.clone();
    let settings = if let Some(path) = options.config_file {
        Some(SettingsStore::ConfigFile(path))
    } else if let Some(profile) = &options.web_profile_file {
        let state_path = profile.with_extension("settings.json");
        match SettingsStore::load_state(&state_path) {
            Ok(saved) => {
                if let Some(root) = saved.file_root
                    && root.is_absolute()
                    && root.parent().is_some()
                {
                    options.files.root_dir = root;
                }
                if let Some(user) = saved.terminal_user
                    && crate::terminal::valid_user_name(&user)
                    && user != "root"
                {
                    options.terminal.user = user;
                }
            }
            Err(error) => eprintln!("portal: settings: {error}"),
        }
        Some(SettingsStore::StateFile(state_path))
    } else {
        None
    };
    let services = if access_control.is_some() {
        Services::built_in(options.terminal, options.files)
    } else {
        Services::default()
    };
    let mut vpn = VpnManager::new(options.tun_name.clone());
    if access_control.is_some() {
        vpn.restore_from_state();
    }
    let runtime = Runtime {
        managed: None,
        web_setup: options.web_profile_file.is_some(),
        access_control: access_control.clone(),
        dual_stack: options.dual_stack,
        device: Some(device),
        tun_name: options.tun_name,
        mtu: options.mtu,
        addresses: configured_addresses,
        link_up,
        auto_routes: options.auto_routes,
        peers: HashMap::new(),
        routes: HashMap::new(),
        shutdown_requested: false,
        platform: Arc::clone(&platform),
        services,
        running_services: ServicePorts::new(),
        settings,
        vpn,
        last_map_file: None,
    };
    let listen_address = runtime
        .device
        .as_ref()
        .expect("device was just created")
        .listen_addr();
    let public_key = encode_hex(
        &runtime
            .device
            .as_ref()
            .expect("device was just created")
            .public_key(),
    );
    let runtime = Arc::new(Mutex::new(runtime));
    let agent = if let Some(prepared) = prepared {
        match Agent::attach(
            prepared,
            runtime.clone(),
            access_control.clone().expect("managed access control"),
        ) {
            Ok(agent) => Some(agent),
            Err(error) => {
                if let Ok(mut runtime) = runtime.lock() {
                    let _ = runtime.cleanup();
                }
                return Err(error);
            }
        }
    } else {
        None
    };
    let api = match LocalApi::start(
        options.api_listen,
        options.api_token_file.clone(),
        Arc::clone(&runtime),
        agent.clone(),
        options.web_profile_file.clone(),
    ) {
        Ok(api) => api,
        Err(error) => {
            let cleanup = runtime
                .lock()
                .map_err(|_| "runtime state is unavailable during cleanup".to_owned())
                .and_then(|mut runtime| runtime.cleanup());
            return match cleanup {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(format!("{error}; cleanup failed: {cleanup_error}")),
            };
        }
    };
    let mut agent_task = agent.map(Agent::spawn);

    println!(
        "READY tun={} listen={} public_key={} api={} token_file={}",
        tun_name,
        listen_address,
        public_key,
        api.local_addr(),
        options.api_token_file.display()
    );

    let mut serve_result = Ok(());
    loop {
        if platform.stop_requested() {
            break;
        }
        {
            let mut runtime = match runtime.lock() {
                Ok(runtime) => runtime,
                Err(_) => {
                    serve_result = Err("runtime state became unavailable".into());
                    break;
                }
            };
            if let Some(device) = runtime.device.as_ref()
                && let Err(error) = device.health()
            {
                serve_result = Err(format!("WireGuard device failed: {error}"));
                break;
            }
            if runtime.shutdown_requested {
                break;
            }
            if let Err(error) = runtime.reconcile_services() {
                serve_result = Err(error);
                break;
            }
        }
        if api.has_exited() {
            serve_result = Err("local HTTP API exited unexpectedly".into());
            break;
        }
        if agent_task.as_ref().is_some_and(|t| t.is_finished()) {
            let task = agent_task.take().expect("agent task present");
            let _ = task.await;
        }
        tokio::time::sleep(LOOP_INTERVAL).await;
    }

    if let Some(access) = &access_control {
        access.block();
    }
    if let Some(task) = agent_task {
        task.abort();
        let _ = task.await;
    }
    let api_result = api.stop().await;
    if serve_result.is_ok() {
        serve_result = api_result;
    }

    let cleanup_result = runtime
        .lock()
        .map_err(|_| "runtime state became unavailable during cleanup".to_owned())
        .and_then(|mut runtime| runtime.cleanup());
    serve_result?;
    cleanup_result
}

impl Runtime {
    pub(crate) fn terminal_user(&self) -> Result<&str, String> {
        self.services
            .get::<TerminalSupervisor>()
            .map(TerminalSupervisor::user)
            .ok_or_else(|| "Терминал отключён".into())
    }

    pub(crate) fn set_terminal_user(&mut self, user: &str) -> Result<(), String> {
        let store = self
            .settings
            .as_ref()
            .ok_or("Агент запущен без постоянных настроек")?;
        let terminal = self
            .services
            .get_mut::<TerminalSupervisor>()
            .ok_or("Терминал отключён")?;
        terminal.set_user(user, |user| store.save_terminal_user(user))
    }

    pub(crate) fn file_root(&self) -> Result<PathBuf, String> {
        Ok(self
            .services
            .get::<FileServiceSupervisor>()
            .ok_or("Файловый сервис отключён")?
            .root_dir())
    }

    pub(crate) fn set_file_root(&mut self, root: PathBuf) -> Result<PathBuf, String> {
        let store = self
            .settings
            .as_ref()
            .ok_or("Агент запущен без постоянных настроек")?;
        let files = self
            .services
            .get::<FileServiceSupervisor>()
            .ok_or("Файловый сервис отключён")?;
        files.set_root_dir(&root, |root| store.save_file_root(root))
    }

    fn reconcile_services(&mut self) -> Result<(), String> {
        let Some(state) = &self.managed else {
            return Ok(());
        };
        let addresses = [state.map.device.ipv4.into(), state.map.device.ipv6.into()];
        self.services.reconcile(&addresses);
        let running = self.services.running();
        if running != self.running_services {
            self.running_services = running;
            if let (Some(state), Some(map_file)) = (self.managed.as_ref(), self.last_map_file.clone())
            {
                let map = state.map.clone();
                let local = state.local.clone();
                let deadline = state.deadline;
                self.apply_managed_map(map, local, deadline, &map_file)?;
            }
        }
        if let Some(exit_id) = self.vpn.selected_exit_device_id().map(str::to_owned)
            && let Some(state) = &self.managed
        {
            let lease_active = state.lease_active(Instant::now());
            let connected = state
                .map
                .peers
                .iter()
                .find(|p| p.device.id == exit_id)
                .and_then(|p| policy::public_key(&p.device.public_key).ok())
                .is_some_and(|key| {
                    self.managed_path(&key)
                        .is_ok_and(portal::PeerPath::is_connected)
                });
            self.vpn.refresh_client_path(lease_active, connected);
        }
        Ok(())
    }

    pub(crate) fn exit_advertisement(&self) -> PublishExit {
        let lease_active = self
            .managed
            .as_ref()
            .is_some_and(|state| state.deadline > Instant::now());
        self.vpn
            .exit_advertisement(lease_active, self.shutdown_requested)
    }

    pub(crate) fn vpn_connect(&mut self, device_id: String) -> Result<String, String> {
        let (map, local, deadline, map_file) = {
            let state = self
                .managed
                .as_ref()
                .ok_or("VPN client requires managed mode")?;
            let map_file = self
                .last_map_file
                .clone()
                .ok_or("network map cache unavailable")?;
            (
                state.map.clone(),
                state.local.clone(),
                state.deadline,
                map_file,
            )
        };
        let message = self.vpn.connect_client(device_id, map.device.ipv4)?;
        self.apply_managed_map(map, local, deadline, &map_file)?;
        Ok(message)
    }

    pub(crate) fn vpn_disconnect(&mut self) -> Result<String, String> {
        let Some(stack) = self.vpn.begin_disconnect_client() else {
            return Ok("VPN is already disconnected".into());
        };
        // Strictly reverse order: remove WireGuard 0.0.0.0/0 and transit rules first.
        if let (Some(state), Some(map_file)) = (self.managed.as_ref(), self.last_map_file.clone()) {
            let map = state.map.clone();
            let local = state.local.clone();
            let deadline = state.deadline;
            let _ = self.apply_managed_map(map, local, deadline, &map_file);
        }
        // Then tear down DNS -> Policy routing -> Kill-switch.
        self.vpn.finish_disconnect_client(stack)
    }

    pub(crate) fn vpn_set_exit(
        &mut self,
        enabled: bool,
        uplink: Option<String>,
    ) -> Result<String, String> {
        let (map, local, deadline, map_file) = {
            let state = self
                .managed
                .as_ref()
                .ok_or("exit node mode requires managed mode")?;
            let map_file = self
                .last_map_file
                .clone()
                .ok_or("network map cache unavailable")?;
            (
                state.map.clone(),
                state.local.clone(),
                state.deadline,
                map_file,
            )
        };
        let message = self.vpn.set_exit(enabled, uplink)?;
        self.apply_managed_map(map, local, deadline, &map_file)?;
        Ok(message)
    }

    fn discard_peer_queues(&self) -> Result<(), String> {
        let device = self.device.as_ref().expect("running device");
        for key in self.peers.keys() {
            device
                .discard_peer_queue(key)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    pub(crate) fn service_inventory(&self) -> ServicePorts {
        if self
            .managed
            .as_ref()
            .is_some_and(|state| state.deadline > Instant::now())
            && !self.shutdown_requested
        {
            self.running_services.clone()
        } else {
            ServicePorts::new()
        }
    }

    pub(crate) fn remote_service(
        &self,
        device_id: &str,
        id: &str,
        require_path: bool,
    ) -> Result<SocketAddr, ServiceTargetError> {
        use ServiceTargetError::*;
        let state = self.managed.as_ref().ok_or(Unavailable)?;
        let peer = state
            .map
            .peers
            .iter()
            .find(|peer| peer.device.id == device_id)
            .ok_or(Forbidden)?;
        let port = state
            .active_services(peer)
            .and_then(|ports| ports.get(id))
            .copied();
        if !peer.outgoing.allows_service(id) {
            return Err(Forbidden);
        }
        let port = port.ok_or(Unavailable)?;
        if require_path {
            let key = policy::public_key(&peer.device.public_key).map_err(|_| NoPath)?;
            if !self
                .managed_path(&key)
                .is_ok_and(portal::PeerPath::is_connected)
            {
                return Err(NoPath);
            }
        }
        Ok(SocketAddr::new(peer.device.ipv4.into(), port))
    }

    pub(crate) fn prepare_web_network(
        &mut self,
        map: &NetworkMap,
    ) -> Result<Arc<AccessControl>, String> {
        if self.managed.is_some() {
            return Err("Сеть уже активна".into());
        }
        let access = self
            .access_control
            .clone()
            .ok_or("Запустите Portal без параметров ручного WireGuard")?;
        access.block();
        for address in [
            InterfaceAddress {
                address: map.device.ipv4.into(),
                prefix_len: 32,
            },
            InterfaceAddress {
                address: map.device.ipv6.into(),
                prefix_len: 128,
            },
        ] {
            if !self.addresses.contains(&address) {
                self.platform
                    .add_interface_address(&self.tun_name, address)?;
                self.addresses.push(address);
            }
        }
        Ok(access)
    }

    pub(crate) fn public_key(&self) -> Result<String, String> {
        let device = self.device.as_ref().ok_or("runtime has stopped")?;
        Ok(encode_hex(&device.public_key()))
    }

    fn peer_location(
        &self,
        key: &PeerKey,
        peer: &PeerRecord,
    ) -> (&'static str, Option<SocketAddr>) {
        let path = self
            .device
            .as_ref()
            .and_then(|device| device.peer_path(key).ok());
        let state = match (&self.managed, path) {
            (Some(network), _) if network.deadline <= Instant::now() => "offline",
            (_, Some(path)) => path.as_str(),
            _ => "offline",
        };
        (
            state,
            path.and_then(portal::PeerPath::endpoint).or(peer.endpoint),
        )
    }

    pub(crate) fn snapshot(&self) -> Result<crate::snapshot::Snapshot, String> {
        use crate::snapshot;
        let device = self.device.as_ref().ok_or("runtime has stopped")?;
        let stats = device.stats();
        let remotes = self.managed.as_ref().map(|state| {
            state
                .map
                .peers
                .iter()
                .map(|p| (p.device.public_key.as_str(), p))
                .collect::<HashMap<_, _>>()
        });
        let mut peers = self
            .peers
            .iter()
            .map(|(key, peer)| {
                let public_key = encode_hex(key);
                let remote = remotes
                    .as_ref()
                    .and_then(|peers| peers.get(public_key.as_str()).copied());
                let (incoming_tcp, incoming_services) = if let Some(state) = &self.managed {
                    let local = state.local.get(&public_key);
                    let tcp = remote
                        .into_iter()
                        .flat_map(|peer| &peer.incoming.tcp)
                        .copied()
                        .filter(|port| local.is_some_and(|rule| rule.tcp.contains(port)))
                        .collect();
                    let services = remote
                        .into_iter()
                        .flat_map(|peer| &peer.incoming.services)
                        .filter(|id| local.is_some_and(|rule| rule.allows_service(id)))
                        .cloned()
                        .collect();
                    (Some(tcp), Some(services))
                } else {
                    (None, None)
                };
                let (path, endpoint) = self.peer_location(key, peer);
                snapshot::Peer {
                    public_key: public_key.clone(),
                    device_id: remote.map(|p| p.device.id.clone()),
                    name: remote.map(|p| p.device.name.clone()),
                    owned: remote.and_then(|p| {
                        self.managed
                            .as_ref()
                            .map(|state| p.device.owner_user_id == state.map.user.id)
                    }),
                    endpoint,
                    online: remote.map(|p| p.online),
                    path,
                    allowed_ips: peer.allowed_ips.iter().map(ToString::to_string).collect(),
                    keepalive_seconds: peer.keepalive.map(|v| v.as_secs()),
                    incoming_tcp,
                    incoming_services,
                    outgoing_tcp: self
                        .managed
                        .as_ref()
                        .map(|_| remote.map(|p| p.outgoing.tcp.clone()).unwrap_or_default()),
                    outgoing_services: self.managed.as_ref().map(|_| {
                        remote
                            .map(|p| p.outgoing.services.clone())
                            .unwrap_or_default()
                    }),
                    services: remote
                        .and_then(|peer| self.managed.as_ref()?.active_services(peer))
                        .cloned()
                        .unwrap_or_default(),
                    exit: remote
                        .and_then(|peer| self.managed.as_ref()?.active_exit(peer))
                        .cloned(),
                    traffic: device.peer_stats(key).ok().map(|stats| snapshot::Traffic {
                        tx_packets: stats.tx_packets,
                        tx_bytes: stats.tx_bytes,
                        rx_packets: stats.rx_packets,
                        rx_bytes: stats.rx_bytes,
                    }),
                }
            })
            .collect::<Vec<_>>();
        peers.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.public_key.cmp(&b.public_key))
        });
        let now = Instant::now();
        Ok(snapshot::Snapshot {
            setup_available: self.web_setup,
            mode: if self.managed.is_some() {
                "managed"
            } else {
                "manual"
            },
            healthy: device.health().is_ok(),
            interface: snapshot::Interface {
                name: self.tun_name.clone(),
                listen: device.listen_addr(),
                public_key: encode_hex(&device.public_key()),
                addresses: self.addresses.iter().map(ToString::to_string).collect(),
            },
            network: self.managed.as_ref().map(|state| snapshot::Network {
                device_id: state.map.device.id.clone(),
                device_name: state.map.device.name.clone(),
                user_id: state.map.user.id.clone(),
                user_name: state.map.user.name.clone(),
                network_id: state.map.network_id.clone(),
                revision: state.map.revision,
                policy_revision: state.map.policy.revision,
                policy_pending: state.map.policy.permissions != state.local,
                coordinator_connected: state.connected,
                lease_active: state.lease_active(now),
                lease_remaining_seconds: state.lease_remaining_seconds(now),
                relay: device.relay_status(),
            }),
            peers,
            services: self.service_inventory(),
            stats: snapshot::Stats {
                received_udp_packets: stats.received_udp_packets,
                received_tun_packets: stats.received_tun_packets,
                dropped_packets: stats.dropped_packets,
                timer_send_errors: stats.timer_send_errors,
                udp_send_errors: stats.udp_send_errors,
            },
            terminal: self
                .services
                .get::<TerminalSupervisor>()
                .map(TerminalSupervisor::snapshot),
            files: self
                .services
                .get::<FileServiceSupervisor>()
                .map(FileServiceSupervisor::snapshot),
            vpn: self.managed.as_ref().map(|_| self.vpn.snapshot()),
        })
    }

    pub(crate) fn apply_managed_map(
        &mut self,
        map: NetworkMap,
        local: Permissions,
        deadline: Instant,
        cache_file: &std::path::Path,
    ) -> Result<(), String> {
        let key = self.device.as_ref().expect("running device").public_key();
        // Concurrent immediate refreshes can finish before the older long poll.
        if let Some(old) = &self.managed
            && map.network_id == old.map.network_id
            && map.generation == old.map.generation
            && (map.revision < old.map.revision || map.generated_at < old.map.generated_at)
        {
            return Ok(());
        }
        // Local policy edits reuse the same map and its original receipt time.
        let map_received_at = self
            .managed
            .as_ref()
            .filter(|state| {
                state.map.generation == map.generation && state.map.generated_at == map.generated_at
            })
            .map(|state| state.map_received_at)
            .unwrap_or_else(Instant::now);
        let mut compiled = match policy::compile_with_service_ports(
            &map,
            &local,
            key,
            self.managed.as_ref().map(|s| &s.map),
            &self.running_services,
            map_received_at,
        ) {
            Ok(rules) => rules,
            Err(e) => {
                if let Some(access) = &self.access_control {
                    access.block();
                }
                self.shutdown_requested = true;
                return Err(e);
            }
        };
        let device_ref = self.device.as_ref();
        let transit = self.vpn.reconcile(
            &map,
            &local,
            &compiled.peer_keys,
            deadline,
            map_received_at,
            |peer_key| {
                device_ref
                    .and_then(|d| d.peer_path(peer_key).ok())
                    .is_some_and(portal::PeerPath::is_connected)
            },
        );
        compiled.rules.transit = transit.transit;
        compiled.rules.blocked_transit_cidrs = transit.blocked_cidrs;
        let default_route_peer = transit.default_route_peer;
        let access = self
            .access_control
            .clone()
            .ok_or("managed access control unavailable")?;
        let removed = self
            .peers
            .keys()
            .copied()
            .filter(|key| !compiled.rules.peers.contains_key(key))
            .collect::<Vec<_>>();
        let relay = map.supported_relay();
        let relay_reset = self.managed.as_ref().is_none_or(|old| {
            old.map.generation != map.generation || old.map.supported_relay() != relay
        });
        let result = access.update(compiled.rules, deadline, |changed| {
            if relay.is_some() && self.mtu > portal::RELAY_TUN_MTU {
                self.platform
                    .set_mtu(&self.tun_name, portal::RELAY_TUN_MTU)?;
                self.mtu = portal::RELAY_TUN_MTU;
            }
            self.device
                .as_ref()
                .expect("running device")
                .configure_relay(relay.map(|_| deadline), relay_reset)
                .map_err(|e| e.to_string())?;

            if changed {
                // Holding the worker gate drains in-flight operations. Discard pending
                // plaintext before enabling new grants, preserving authenticated sessions.
                self.discard_peer_queues()?;
                let device = self.device.as_ref().expect("running device");
                for key in removed {
                    device.remove_peer(&key).map_err(|e| e.to_string())?;
                    self.peers.remove(&key);
                }
            }
            for (peer, key) in map.peers.iter().zip(compiled.peer_keys) {
                let mut allowed_ips = vec![
                    AllowedIp::new(peer.device.ipv4.into(), 32).map_err(|e| e.to_string())?,
                    AllowedIp::new(peer.device.ipv6.into(), 128).map_err(|e| e.to_string())?,
                ];
                if default_route_peer == Some(key) {
                    allowed_ips.push(
                        AllowedIp::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0)
                            .map_err(|e| e.to_string())?,
                    );
                }
                self.upsert_peer(
                    key,
                    None,
                    None,
                    Some(Duration::from_secs(25)),
                    allowed_ips,
                )?;
                let candidates = peer
                    .device
                    .endpoints
                    .iter()
                    .copied()
                    .filter(|e| self.endpoint_supported(*e))
                    .collect();
                self.device
                    .as_ref()
                    .expect("running device")
                    .set_peer_candidates(&key, candidates)
                    .map_err(|e| e.to_string())?;
            }
            let desired = self.desired_routes(&self.peers);
            let errors = self.remove_stale_routes(&desired);
            if !errors.is_empty() {
                return Err(errors.join("; "));
            }
            let bytes = serde_json::to_vec(&map).map_err(|e| e.to_string())?;
            crate::private_file::write(cache_file, &bytes, false)?;
            Ok(())
        });
        if result.is_err() {
            self.shutdown_requested = true;
        }
        result?;
        self.last_map_file = Some(cache_file.to_path_buf());
        self.managed = Some(ManagedState {
            map,
            map_received_at,
            local,
            deadline,
            connected: true,
        });
        Ok(())
    }

    pub(crate) fn apply_local_policy(
        &mut self,
        permissions: Permissions,
        cache_file: &std::path::Path,
        desired_file: Option<&std::path::Path>,
    ) -> Result<bool, String> {
        let state = self.managed.as_ref().ok_or("managed state unavailable")?;
        if permissions == state.local {
            return Ok(false);
        }
        if let Some(path) = desired_file {
            let bytes = serde_json::to_vec(&permissions).map_err(|e| e.to_string())?;
            crate::private_file::write(path, &bytes, false)?;
        }
        self.apply_managed_map(state.map.clone(), permissions, state.deadline, cache_file)?;
        Ok(true)
    }

    pub(crate) fn start_managed_probe(
        &self,
        key: PeerKey,
        candidates: Vec<SocketAddr>,
    ) -> Result<(), String> {
        let device = self.device.as_ref().ok_or("device stopped")?;
        device
            .set_peer_candidates(&key, candidates)
            .map_err(|e| e.to_string())?;
        device.request_peer_probe(&key).map_err(|e| e.to_string())
    }

    pub(crate) fn managed_path(&self, key: &PeerKey) -> Result<portal::PeerPath, String> {
        self.device
            .as_ref()
            .ok_or("device stopped")?
            .peer_path(key)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn wants_relay_session(&self, deadline: Instant) -> bool {
        self.device
            .as_ref()
            .is_some_and(|device| device.wants_relay_session(deadline))
    }

    pub(crate) fn relay_registered(&self) -> bool {
        self.device.as_ref().and_then(Device::relay_status) == Some("registered")
    }

    pub(crate) fn install_relay_session(
        &self,
        session: portal::RelaySession,
        descriptor: &portal_net::model::RelayService,
        endpoints: Vec<SocketAddr>,
        requested_at: Instant,
    ) -> Result<(), String> {
        let state = self.managed.as_ref().ok_or("managed state unavailable")?;
        if state.map.generation != session.generation
            || state.map.supported_relay() != Some(descriptor)
            || !(1..=120_000).contains(&session.valid_for_ms)
        {
            return Ok(());
        }
        let deadline = state
            .deadline
            .min(requested_at + Duration::from_millis(session.valid_for_ms));
        self.device
            .as_ref()
            .ok_or("device stopped")?
            .install_relay_session(session, endpoints, deadline)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn start_discovery(&self, servers: &[SocketAddr]) -> Result<(), String> {
        self.device
            .as_ref()
            .ok_or("device stopped")?
            .discover_endpoints(servers)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn retry_discovery(&self) -> Result<(), String> {
        self.device
            .as_ref()
            .ok_or("device stopped")?
            .retry_discovery()
            .map_err(|e| e.to_string())
    }

    pub(crate) fn discovered_endpoints(&self) -> Result<Vec<SocketAddr>, String> {
        self.device
            .as_ref()
            .ok_or("device stopped")?
            .discovered_endpoints()
            .map_err(|e| e.to_string())
    }

    pub(crate) fn listen_addr(&self) -> Result<SocketAddr, String> {
        Ok(self.device.as_ref().ok_or("device stopped")?.listen_addr())
    }

    pub(crate) fn endpoint_supported(&self, endpoint: SocketAddr) -> bool {
        self.dual_stack
            || endpoint.is_ipv4()
                == self
                    .device
                    .as_ref()
                    .expect("running device")
                    .listen_addr()
                    .is_ipv4()
    }

    /// Dispatch one authenticated JSON API operation to its Device or host-network operation.
    pub(crate) fn handle_api_request(
        &mut self,
        request: ManagementRequest,
    ) -> Result<String, String> {
        if self.access_control.is_some()
            && matches!(
                &request,
                ManagementRequest::PeerUpsert { .. }
                    | ManagementRequest::PeerRemove { .. }
                    | ManagementRequest::EndpointSet { .. }
                    | ManagementRequest::EndpointClear { .. }
            )
        {
            return Err("managed peers and endpoints are controlled by the coordinator; edit the local policy file to change access".into());
        }
        match request {
            ManagementRequest::PeerUpsert {
                public_key,
                preshared_key,
                endpoint,
                keepalive_seconds,
                allowed_ips,
            } => {
                let preshared_key = preshared_key
                    .map(|value| parse_key_hex(&value.0).map(SecretKey))
                    .transpose()?;
                let public_key = parse_key_hex(&public_key)?;
                let keepalive = keepalive_seconds
                    .map(|seconds| {
                        if seconds == 0 || seconds > u16::MAX as u64 {
                            return Err(String::from(
                                "keepalive must be between 1 and 65535 seconds",
                            ));
                        }
                        Ok(Duration::from_secs(seconds))
                    })
                    .transpose()?;
                let allowed_ips = allowed_ips
                    .into_iter()
                    .map(|value| {
                        value
                            .parse::<AllowedIp>()
                            .map_err(|error| format!("invalid allowed IP `{value}`: {error}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                self.upsert_peer(public_key, preshared_key, endpoint, keepalive, allowed_ips)
            }
            ManagementRequest::PeerRemove { public_key } => {
                self.remove_peer(parse_key_hex(&public_key)?)
            }
            ManagementRequest::EndpointSet {
                public_key,
                endpoint,
            } => self.set_endpoint(parse_key_hex(&public_key)?, endpoint),
            ManagementRequest::EndpointClear { public_key } => {
                self.clear_endpoint(parse_key_hex(&public_key)?)
            }
            ManagementRequest::Stats => {
                let stats = self.device.as_ref().expect("running device").stats();
                Ok(format!(
                    "received_udp={} received_tun={} dropped={} timer_send_errors={} udp_send_errors={}",
                    stats.received_udp_packets,
                    stats.received_tun_packets,
                    stats.dropped_packets,
                    stats.timer_send_errors,
                    stats.udp_send_errors
                ))
            }
            ManagementRequest::PeerStats { public_key } => {
                let key = parse_key_hex(&public_key)?;
                let stats = self
                    .device
                    .as_ref()
                    .expect("running device")
                    .peer_stats(&key)
                    .map_err(|error| error.to_string())?;
                Ok(format!(
                    "peer={} tx_packets={} tx_bytes={} rx_packets={} rx_bytes={}",
                    encode_hex(&key),
                    stats.tx_packets,
                    stats.tx_bytes,
                    stats.rx_packets,
                    stats.rx_bytes
                ))
            }
            ManagementRequest::Health => {
                self.device
                    .as_ref()
                    .expect("running device")
                    .health()
                    .map_err(|error| error.to_string())?;
                Ok("healthy".into())
            }
            ManagementRequest::Status => {
                let device = self.device.as_ref().expect("running device");
                device.health().map_err(|error| error.to_string())?;
                let now = Instant::now();
                let terminal = self
                    .services
                    .get::<TerminalSupervisor>()
                    .map(|service| {
                        format!(
                            "terminal={} port={}{}",
                            service.status(),
                            service.listen_port(),
                            service
                                .last_exit()
                                .map(|e| format!(" exit={e}"))
                                .unwrap_or_default()
                        )
                    })
                    .unwrap_or_else(|| "terminal=disabled".into());
                Ok(format!(
                    "tun={} listen={} public_key={} peers={} {} {}",
                    self.tun_name,
                    device.listen_addr(),
                    encode_hex(&device.public_key()),
                    self.peers.len(),
                    self.managed.as_ref().map(|s| format!("mode=managed device={} network={} generation={} revision={} policy_revision={} policy_pending={} coordinator_connected={} lease_active={} lease_remaining_seconds={}", s.map.device.id, s.map.network_id, s.map.generation, s.map.revision, s.map.policy.revision, s.map.policy.permissions != s.local, s.connected, s.lease_active(now), s.lease_remaining_seconds(now))).unwrap_or_else(|| "mode=manual".into()),
                    terminal
                ))
            }
            ManagementRequest::List => {
                let mut peers = self
                    .peers
                    .iter()
                    .map(|(key, peer)| {
                        let ips = if peer.allowed_ips.is_empty() {
                            "-".to_owned()
                        } else {
                            peer.allowed_ips
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        };
                        let (state, endpoint) = self.peer_location(key, peer);
                        format!(
                            "{} path={} endpoint={} keepalive={} allowed_ips={}",
                            encode_hex(key),
                            state,
                            endpoint
                                .map(|endpoint| endpoint.to_string())
                                .unwrap_or_else(|| "-".into()),
                            peer.keepalive
                                .map(|value| value.as_secs().to_string())
                                .unwrap_or_else(|| "-".into()),
                            ips
                        )
                    })
                    .collect::<Vec<_>>();
                peers.sort();
                Ok(if peers.is_empty() {
                    "no peers".into()
                } else {
                    peers.join("; ")
                })
            }
            ManagementRequest::Shutdown => {
                self.shutdown_requested = true;
                Ok("shutdown requested".into())
            }
            ManagementRequest::Connect { .. } => {
                Err("P2P requests require the asynchronous agent handler".into())
            }
            ManagementRequest::VpnConnect { device_id } => self.vpn_connect(device_id),
            ManagementRequest::VpnDisconnect => self.vpn_disconnect(),
            ManagementRequest::VpnSetExit { enabled, uplink } => {
                self.vpn_set_exit(enabled, uplink)
            }
        }
    }

    // Stage route changes, update Device and roll back newly added routes if the peer update fails.
    fn upsert_peer(
        &mut self,
        public_key: PeerKey,
        preshared_key: Option<SecretKey>,
        requested_endpoint: Option<SocketAddr>,
        keepalive: Option<Duration>,
        allowed_ips: Vec<AllowedIp>,
    ) -> Result<String, String> {
        let old_record = self.peers.get(&public_key).cloned();
        let record = PeerRecord {
            endpoint: requested_endpoint
                .or_else(|| old_record.as_ref().and_then(|peer| peer.endpoint)),
            keepalive,
            allowed_ips,
        };
        let mut staged = self.peers.clone();
        staged.insert(public_key, record.clone());
        let desired_routes = self.desired_routes(&staged);
        let newly_added = self.add_missing_routes(&desired_routes)?;

        let peer_config = PeerConfig {
            public_key,
            preshared_key: preshared_key.as_ref().map(|key| key.0),
            endpoint: requested_endpoint,
            persistent_keepalive: keepalive,
            allowed_ips: record.allowed_ips.clone(),
        };
        if let Err(error) = self
            .device
            .as_ref()
            .expect("running device")
            .upsert_peer(peer_config)
        {
            self.rollback_new_routes(&newly_added);
            return Err(error.to_string());
        }

        self.peers = staged;
        let stale_route_errors = self.remove_stale_routes(&desired_routes);
        if stale_route_errors.is_empty() {
            Ok(format!("peer {} upserted", encode_hex(&public_key)))
        } else {
            Err(format!(
                "peer was updated, but stale host route cleanup failed: {}",
                stale_route_errors.join("; ")
            ))
        }
    }

    // Remove a peer from Device and then release host routes no longer used by any peer.
    fn remove_peer(&mut self, public_key: PeerKey) -> Result<String, String> {
        self.device
            .as_ref()
            .expect("running device")
            .remove_peer(&public_key)
            .map_err(|error| error.to_string())?;
        self.peers.remove(&public_key);
        let desired = self.desired_routes(&self.peers);
        let errors = self.remove_stale_routes(&desired);
        if errors.is_empty() {
            Ok(format!("peer {} removed", encode_hex(&public_key)))
        } else {
            Err(format!(
                "peer was removed, but host route cleanup failed: {}",
                errors.join("; ")
            ))
        }
    }

    // Change the endpoint of a peer currently tracked by this runtime.
    fn set_endpoint(
        &mut self,
        public_key: PeerKey,
        endpoint: SocketAddr,
    ) -> Result<String, String> {
        if !self.peers.contains_key(&public_key) {
            return Err("peer is not managed by this runtime".into());
        }
        self.device
            .as_ref()
            .expect("running device")
            .set_peer_endpoint(&public_key, endpoint)
            .map_err(|error| error.to_string())?;
        self.peers
            .get_mut(&public_key)
            .expect("peer checked")
            .endpoint = Some(endpoint);
        Ok(format!(
            "endpoint for {} set to {endpoint}",
            encode_hex(&public_key)
        ))
    }

    // Clear the configured endpoint for a tracked peer.
    fn clear_endpoint(&mut self, public_key: PeerKey) -> Result<String, String> {
        if !self.peers.contains_key(&public_key) {
            return Err("peer is not managed by this runtime".into());
        }
        self.device
            .as_ref()
            .expect("running device")
            .clear_peer_endpoint(&public_key)
            .map_err(|error| error.to_string())?;
        self.peers
            .get_mut(&public_key)
            .expect("peer checked")
            .endpoint = None;
        Ok(format!("endpoint for {} cleared", encode_hex(&public_key)))
    }

    // Build the set of host routes required by managed peers, or an empty set when disabled.
    fn desired_routes(&self, peers: &HashMap<PeerKey, PeerRecord>) -> HashSet<AllowedIp> {
        if !self.auto_routes {
            return HashSet::new();
        }
        let managed = self.managed.is_some() || self.access_control.is_some();
        peers
            .values()
            .flat_map(|peer| peer.allowed_ips.iter().copied())
            // In managed VPN mode, default routes (0.0.0.0/0, ::/0) are managed via
            // policy routing (table 51820), not main-table ensure_host_route.
            .filter(|route| !managed || route.prefix_len() > 0)
            .collect()
    }

    // Add routes missing from the current set and undo this call's additions if one fails.
    fn add_missing_routes(
        &mut self,
        desired: &HashSet<AllowedIp>,
    ) -> Result<Vec<AllowedIp>, String> {
        let mut added = Vec::new();
        for route in desired {
            if self.routes.contains_key(route) {
                continue;
            }
            match self.platform.ensure_host_route(&self.tun_name, *route) {
                Ok(owned) => {
                    self.routes.insert(*route, owned);
                    added.push(*route);
                }
                Err(error) => {
                    self.rollback_new_routes(&added);
                    return Err(error);
                }
            }
        }
        Ok(added)
    }

    // Undo routes added during a failed peer update while preserving routes owned elsewhere.
    fn rollback_new_routes(&mut self, routes: &[AllowedIp]) {
        for route in routes.iter().rev() {
            match self.routes.get(route).copied() {
                Some(true) => {
                    if self
                        .platform
                        .delete_host_route(&self.tun_name, *route)
                        .is_ok()
                    {
                        self.routes.remove(route);
                    }
                }
                Some(false) => {
                    self.routes.remove(route);
                }
                None => {}
            }
        }
    }

    // Remove routes no longer required and retain entries whose deletion failed for later cleanup.
    fn remove_stale_routes(&mut self, desired: &HashSet<AllowedIp>) -> Vec<String> {
        let stale = self
            .routes
            .keys()
            .filter(|route| !desired.contains(route))
            .copied()
            .collect::<Vec<_>>();
        let mut errors = Vec::new();
        for route in stale {
            let owned = self.routes.get(&route).copied().unwrap_or(false);
            if owned && let Err(error) = self.platform.delete_host_route(&self.tun_name, route) {
                errors.push(error);
                continue;
            }
            self.routes.remove(&route);
        }
        errors
    }

    // Release runtime-owned routes, restore interface state, and stop the WireGuard Device.
    fn cleanup(&mut self) -> Result<(), String> {
        self.vpn.cleanup_on_shutdown();
        let desired = HashSet::new();
        let mut errors = Vec::new();
        errors.extend(self.remove_stale_routes(&desired));
        errors.extend(self.services.stop());
        if let Err(error) =
            self.platform
                .cleanup_interface(&self.tun_name, &self.addresses, self.link_up)
        {
            errors.push(error);
        }
        if let Some(mut device) = self.device.take()
            && let Err(error) = device.shutdown()
        {
            errors.push(format!("device shutdown failed: {error}"));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

pub(crate) enum ServiceTargetError {
    Forbidden,
    Unavailable,
    NoPath,
}

// Decode a 64-character WireGuard key and clear the partially decoded bytes on failure.
fn parse_key_hex(value: &str) -> Result<PeerKey, String> {
    if value.len() != 64 {
        return Err("key must be exactly 64 hexadecimal characters".into());
    }
    let mut key = [0_u8; 32];
    for index in 0..key.len() {
        let offset = index * 2;
        let high = match hex_nibble(value.as_bytes()[offset]) {
            Ok(nibble) => nibble,
            Err(error) => {
                key.zeroize();
                return Err(error);
            }
        };
        let low = match hex_nibble(value.as_bytes()[offset + 1]) {
            Ok(nibble) => nibble,
            Err(error) => {
                key.zeroize();
                return Err(error);
            }
        };
        key[index] = (high << 4) | low;
    }
    Ok(key)
}

// Convert one ASCII hexadecimal character to its four-bit value.
fn hex_nibble(value: u8) -> Result<u8, String> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err("key contains a non-hexadecimal character".into()),
    }
}

// Encode bytes as lowercase hexadecimal for local status and operation responses.
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
