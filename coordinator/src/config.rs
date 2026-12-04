use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub state_dir: PathBuf,
    #[serde(default = "default_v4")]
    pub ipv4_network: Ipv4Net,
    #[serde(default = "default_v6")]
    pub ipv6_network: Ipv6Net,
    #[serde(default = "default_lease")]
    pub lease_seconds: u64,
    pub tls: TlsConfig,
    #[serde(default)]
    pub stun: StunConfig,
    #[serde(default)]
    pub relay: RelayConfig,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

/// By default UDP shares the HTTPS listen address and numeric port.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct StunConfig {
    pub enabled: bool,
    pub listen: Option<SocketAddr>,
    pub endpoints: Vec<SocketAddr>,
}
impl Default for StunConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: None,
            endpoints: Vec::new(),
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelayConfig {
    pub enabled: bool,
    pub listen: Option<SocketAddr>,
    pub endpoints: Vec<SocketAddr>,
}

fn default_v4() -> Ipv4Net {
    "10.77.0.0/16".parse().expect("constant network")
}
fn default_v6() -> Ipv6Net {
    "fd77:706f:7274::/64".parse().expect("constant network")
}
fn default_lease() -> u64 {
    300
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes =
            std::fs::read(path).map_err(|e| format!("could not read coordinator config: {e}"))?;
        let mut config: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid coordinator config: {e}"))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        if config.state_dir.is_relative() {
            config.state_dir = base.join(&config.state_dir);
        }
        if config.tls.cert_file.is_relative() {
            config.tls.cert_file = base.join(&config.tls.cert_file);
        }
        if config.tls.key_file.is_relative() {
            config.tls.key_file = base.join(&config.tls.key_file);
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.tls.cert_file.as_os_str().is_empty() || self.tls.key_file.as_os_str().is_empty() {
            return Err("TLS certificate and key files are required".into());
        }
        portal_net::validate::validate_endpoints(&self.stun.endpoints)
            .map_err(|_| "STUN endpoints must contain at most eight unicast IP:port addresses")?;
        if !self.stun.enabled && (!self.stun.endpoints.is_empty() || self.stun.listen.is_some()) {
            return Err("disabled STUN must not specify listen or endpoints".into());
        }
        portal_net::validate::validate_endpoints(&self.relay.endpoints)
            .map_err(|_| "relay endpoints must contain at most eight unicast IP:port addresses")?;
        if !self.relay.enabled && (!self.relay.endpoints.is_empty() || self.relay.listen.is_some())
        {
            return Err("disabled relay must not specify listen or endpoints".into());
        }
        if self.state_dir.as_os_str().is_empty() {
            return Err("state_dir is required".into());
        }
        if !(30..=3600).contains(&self.lease_seconds) {
            return Err("lease_seconds must be between 30 and 3600".into());
        }
        Self::validate_ipv4_pool(self.ipv4_network)?;
        Self::validate_ipv6_pool(self.ipv6_network)
    }

    pub fn validate_ipv4_pool(network: Ipv4Net) -> Result<(), String> {
        if !network.network().is_private()
            || !network.broadcast().is_private()
            || !(16..=30).contains(&network.prefix_len())
            || network.addr() != network.network()
        {
            return Err("ipv4_network must be an aligned private /16 to /30 network".into());
        }
        Ok(())
    }

    pub fn validate_ipv6_pool(network: Ipv6Net) -> Result<(), String> {
        if network.network().segments()[0] & 0xfe00 != 0xfc00
            || network.prefix_len() != 64
            || network.addr() != network.network()
        {
            return Err("ipv6_network must be an aligned ULA /64 network".into());
        }
        Ok(())
    }
}
