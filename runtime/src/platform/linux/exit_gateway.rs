use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use super::validate_interface_name;

pub const EXIT_NFT_TABLE: &str = "portal_exit";

/// Result of exit-node preflight validation.
#[derive(Clone, Debug)]
pub struct ExitPreflight {
    pub uplink: String,
    pub local_subnets: Vec<(Ipv4Addr, u8)>,
}

/// Active Linux exit-node gateway state (nftables NAT + forwarding).
pub struct ExitGateway {
    tun_name: String,
    local_subnets: Vec<(Ipv4Addr, u8)>,
    allowed_clients: HashSet<Ipv4Addr>,
    installed: bool,
}

impl ExitGateway {
    /// Detect the default IPv4 uplink interface (excluding `exclude_tun` and `lo`).
    pub fn detect_default_uplink(exclude_tun: &str) -> Result<String, String> {
        if let Ok(output) = Command::new("ip")
            .args(["-4", "route", "show", "default"])
            .output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                while let Some(token) = parts.next() {
                    if token == "dev"
                        && let Some(iface) = parts.next()
                        && iface != exclude_tun
                        && iface != "lo"
                        && validate_interface_name(iface).is_ok()
                    {
                        return Ok(iface.to_owned());
                    }
                }
            }
        }
        if let Ok(route_table) = fs::read_to_string("/proc/net/route") {
            for line in route_table.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 2
                    && cols[1] == "00000000"
                    && cols[0] != exclude_tun
                    && cols[0] != "lo"
                    && validate_interface_name(cols[0]).is_ok()
                {
                    return Ok(cols[0].to_owned());
                }
            }
        }
        Err("Не удалось автоматически определить внешний сетевой интерфейс (нет маршрута по умолчанию)".into())
    }

    /// Validate host readiness for acting as an IPv4 exit node:
    /// 1. `/proc/sys/net/ipv4/ip_forward` must be `1` (enabled automatically when permitted)
    /// 2. `uplink` must exist and be `UP`
    /// 3. `nft` must be available
    /// 4. Collect host local IPv4 subnets to block LAN access from VPN clients.
    pub fn preflight(uplink: &str) -> Result<ExitPreflight, String> {
        validate_interface_name(uplink)
            .map_err(|_| format!("invalid uplink interface name `{uplink}`"))?;

        let ip_forward = fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map_err(|e| format!("could not read /proc/sys/net/ipv4/ip_forward: {e}"))?;
        if ip_forward.trim() != "1" {
            if let Err(err) = fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n") {
                return Err(format!(
                    "IPv4 forwarding is disabled (/proc/sys/net/ipv4/ip_forward != 1) and could not be enabled automatically: {err}"
                ));
            }
        }

        let link_out = Command::new("ip")
            .args(["-o", "link", "show", "dev", uplink])
            .output()
            .map_err(|e| format!("could not run `ip link show`: {e}"))?;
        if !link_out.status.success() {
            return Err(format!("uplink interface `{uplink}` does not exist"));
        }
        let link_text = String::from_utf8_lossy(&link_out.stdout);
        // Accept UP or UNKNOWN (virtual/veth/dummy interfaces often report state UNKNOWN while <UP>).
        let is_up = link_text.contains("state UP")
            || link_text.contains("state UNKNOWN")
            || link_text.contains("<UP,")
            || link_text.contains(",UP,")
            || link_text.contains(",UP>");
        if !is_up {
            return Err(format!("uplink interface `{uplink}` is not UP"));
        }

        let nft_check = Command::new("nft")
            .arg("--version")
            .output()
            .map_err(|e| format!("nftables (`nft`) is required for exit node mode: {e}"))?;
        if !nft_check.status.success() {
            return Err("nftables (`nft`) is unavailable".into());
        }

        let local_subnets = collect_host_ipv4_subnets()?;
        Ok(ExitPreflight {
            uplink: uplink.to_owned(),
            local_subnets,
        })
    }

    /// Install the `inet portal_exit` nftables table with forwarding + masquerade rules.
    pub fn enable(tun_name: &str, preflight: ExitPreflight) -> Result<Self, String> {
        validate_interface_name(tun_name)?;
        validate_interface_name(&preflight.uplink)?;

        let ruleset = build_exit_ruleset(tun_name, &preflight.uplink, &preflight.local_subnets);
        apply_nft_ruleset(&ruleset)?;

        Ok(Self {
            tun_name: tun_name.to_owned(),
            local_subnets: preflight.local_subnets,
            allowed_clients: HashSet::new(),
            installed: true,
        })
    }

    pub fn local_subnets(&self) -> &[(Ipv4Addr, u8)] {
        &self.local_subnets
    }

    /// Synchronize `@allowed_clients` in `inet portal_exit` with the current authorized
    /// client IPv4 addresses and lease TTL (in seconds). Revoked clients are removed
    /// immediately and their conntrack entries are flushed.
    pub fn sync_clients(
        &mut self,
        clients: &HashSet<Ipv4Addr>,
        ttl_seconds: u64,
    ) -> Result<(), String> {
        if !self.installed {
            return Ok(());
        }
        let ttl = ttl_seconds.clamp(15, 3600);
        let removed: Vec<Ipv4Addr> = self
            .allowed_clients
            .difference(clients)
            .copied()
            .collect();

        // Remove revoked clients first and flush conntrack.
        for ip in &removed {
            let _ = run_nft_args(&[
                "delete",
                "element",
                "inet",
                EXIT_NFT_TABLE,
                "allowed_clients",
                &format!("{{ {ip} }}"),
            ]);
            flush_conntrack_for_client(*ip);
        }

        // Refresh / add authorized clients with updated timeout.
        if !clients.is_empty() {
            let mut script = String::new();
            for ip in clients {
                // Delete before re-adding or use add/replace so timeout refreshes cleanly.
                let _ = run_nft_args(&[
                    "delete",
                    "element",
                    "inet",
                    EXIT_NFT_TABLE,
                    "allowed_clients",
                    &format!("{{ {ip} }}"),
                ]);
                script.push_str(&format!(
                    "add element inet {EXIT_NFT_TABLE} allowed_clients {{ {ip} timeout {ttl}s }}\n"
                ));
            }
            apply_nft_ruleset(&script)?;
        }

        self.allowed_clients = clients.clone();
        Ok(())
    }

    /// Remove `inet portal_exit` and flush conntrack entries for active clients.
    pub fn disable(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        for ip in self.allowed_clients.drain() {
            flush_conntrack_for_client(ip);
        }
        if self.installed {
            if let Err(err) = delete_exit_table() {
                errors.push(err);
            }
            self.installed = false;
        }
        let _ = &self.tun_name;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

impl Drop for ExitGateway {
    fn drop(&mut self) {
        let _ = self.disable();
    }
}

/// Remove the `inet portal_exit` table if present. Safe to call during recovery/reset.
pub fn delete_exit_table() -> Result<(), String> {
    let output = Command::new("nft")
        .args(["delete", "table", "inet", EXIT_NFT_TABLE])
        .output()
        .map_err(|e| format!("could not run `nft delete table inet {EXIT_NFT_TABLE}`: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
        Ok(())
    } else {
        Err(format!(
            "failed to delete nft table inet {EXIT_NFT_TABLE}: {}",
            stderr.trim()
        ))
    }
}

pub(crate) fn build_exit_ruleset(
    tun_name: &str,
    uplink: &str,
    local_subnets: &[(Ipv4Addr, u8)],
) -> String {
    const BASE_BLOCKED: [(Ipv4Addr, u8); 9] = [
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(240, 0, 0, 0), 4),
    ];
    let mut blocked: Vec<String> = BASE_BLOCKED
        .iter()
        .map(|(net, prefix)| format!("{net}/{prefix}"))
        .collect();
    for &(net, prefix) in local_subnets {
        if BASE_BLOCKED
            .iter()
            .any(|&(base_net, base_prefix)| cidr_contains(base_net, base_prefix, net, prefix))
        {
            continue;
        }
        let cidr = format!("{net}/{prefix}");
        if !blocked.contains(&cidr) {
            blocked.push(cidr);
        }
    }
    let blocked_elements = blocked.join(", ");

    format!(
        "\
table inet {EXIT_NFT_TABLE}
delete table inet {EXIT_NFT_TABLE}

table inet {EXIT_NFT_TABLE} {{
    set allowed_clients {{
        type ipv4_addr
        flags timeout
    }}

    set blocked_destinations {{
        type ipv4_addr
        flags interval
        auto-merge
        elements = {{ {blocked_elements} }}
    }}

    chain forward {{
        type filter hook forward priority 0; policy accept;
        iifname \"{tun_name}\" ip daddr @blocked_destinations drop
        iifname \"{tun_name}\" oifname \"{uplink}\" ip saddr @allowed_clients accept
        iifname \"{uplink}\" oifname \"{tun_name}\" ip daddr @allowed_clients ct state established,related accept
        iifname \"{tun_name}\" drop
        oifname \"{tun_name}\" drop
    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        iifname \"{tun_name}\" oifname \"{uplink}\" ip saddr @allowed_clients masquerade
    }}
}}
"
    )
}

fn apply_nft_ruleset(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not spawn `nft -f -`: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("could not write nftables ruleset: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for `nft`: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("nftables failed: {}", stderr.trim()))
    }
}

fn run_nft_args(args: &[&str]) -> Result<(), String> {
    let output = Command::new("nft")
        .args(args)
        .output()
        .map_err(|e| format!("could not run `nft`: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

fn flush_conntrack_for_client(ip: Ipv4Addr) {
    let ip_str = ip.to_string();
    let _ = Command::new("conntrack")
        .args(["-D", "-s", &ip_str])
        .output();
    let _ = Command::new("conntrack")
        .args(["-D", "-d", &ip_str])
        .output();
}

fn collect_host_ipv4_subnets() -> Result<Vec<(Ipv4Addr, u8)>, String> {
    let output = Command::new("ip")
        .args(["-4", "-o", "addr", "show"])
        .output()
        .map_err(|e| format!("could not list host IPv4 addresses: {e}"))?;
    if !output.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut subnets = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(idx) = parts.iter().position(|&p| p == "inet")
            && let Some(cidr) = parts.get(idx + 1)
            && let Some((ip_str, prefix_str)) = cidr.split_once('/')
            && let (Ok(ip), Ok(prefix)) = (ip_str.parse::<Ipv4Addr>(), prefix_str.parse::<u8>())
            && prefix > 0
            && prefix <= 32
        {
            let mask = if prefix == 32 {
                !0u32
            } else {
                !0u32 << (32 - prefix)
            };
            let net = Ipv4Addr::from(u32::from(ip) & mask);
            if !subnets.contains(&(net, prefix)) {
                subnets.push((net, prefix));
            }
        }
    }
    Ok(subnets)
}

fn cidr_contains(base_net: Ipv4Addr, base_prefix: u8, sub_net: Ipv4Addr, sub_prefix: u8) -> bool {
    if sub_prefix < base_prefix {
        return false;
    }
    let mask = if base_prefix == 0 {
        0u32
    } else if base_prefix == 32 {
        !0u32
    } else {
        !0u32 << (32 - base_prefix)
    };
    (u32::from(base_net) & mask) == (u32::from(sub_net) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_ruleset_contains_masquerade_timeout_set_and_lan_blocks() {
        let ruleset = build_exit_ruleset(
            "portal0",
            "eth0",
            &[
                ("10.77.0.1".parse().unwrap(), 32),
                ("10.201.0.0".parse().unwrap(), 24),
                ("198.18.0.0".parse().unwrap(), 24),
            ],
        );
        assert!(ruleset.contains("table inet portal_exit"));
        assert!(ruleset.contains("flags timeout"));
        assert!(ruleset.contains("auto-merge"));
        assert!(ruleset.contains("169.254.0.0/16"));
        assert!(ruleset.contains("198.18.0.0/24"));
        assert!(!ruleset.contains("10.77.0.1/32"));
        assert!(!ruleset.contains("10.201.0.0/24"));
        assert!(ruleset.contains("iifname \"portal0\" oifname \"eth0\" ip saddr @allowed_clients accept"));
        assert!(ruleset.contains("iifname \"eth0\" oifname \"portal0\" ip daddr @allowed_clients ct state established,related accept"));
        assert!(ruleset.contains("masquerade"));
    }
}
