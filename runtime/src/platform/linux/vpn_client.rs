use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use super::exit_gateway::delete_exit_table;
use super::validate_interface_name;

pub const PORTAL_FWMARK: u32 = 51820;
pub const PORTAL_ROUTE_TABLE: u32 = 51820;
// Must be lower than Linux's default `32766: lookup main` rule priority.
pub const PORTAL_RULE_PREF_MAIN: u32 = 5180;
pub const PORTAL_RULE_PREF_TUN: u32 = 5182;
pub const CLIENT_NFT_TABLE: &str = "portal_client";
pub const VPN_STATE_FILE: &str = "/run/portal-vpn.state";

/// Persisted crash-recovery state stored in `/run/portal-vpn.state`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPersistedState {
    pub role: String,
    pub tun_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_exit_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink: Option<String>,
    #[serde(default)]
    pub kill_switch_configured: bool,
    #[serde(default)]
    pub policy_routing_configured: bool,
    #[serde(default)]
    pub dns_configured: bool,
    #[serde(default)]
    pub exit_nft_configured: bool,
}

impl VpnPersistedState {
    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        let state: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid {}: {e}", path.display()))?;
        Ok(Some(state))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        crate::private_file::write(path, &bytes, false)
    }

    pub fn remove(path: &Path) {
        let _ = fs::remove_file(path);
    }
}

/// Manages Linux host networking for a full-tunnel IPv4 VPN client.
/// Activation order: Kill-switch -> Policy routing -> DNS (caller then installs WireGuard 0.0.0.0/0).
/// Deactivation order (strictly reverse): (caller removes WireGuard 0.0.0.0/0) -> DNS -> Policy routing -> Kill-switch.
pub struct VpnClientStack {
    tun_name: String,
    kill_switch_active: bool,
    policy_routing_active: bool,
    dns_active: bool,
    configured_dns: Vec<Ipv4Addr>,
}

impl VpnClientStack {
    pub fn new(tun_name: impl Into<String>) -> Self {
        Self {
            tun_name: tun_name.into(),
            kill_switch_active: false,
            policy_routing_active: false,
            dns_active: false,
            configured_dns: Vec::new(),
        }
    }

    pub fn kill_switch_active(&self) -> bool {
        self.kill_switch_active
    }

    pub fn policy_routing_active(&self) -> bool {
        self.policy_routing_active
    }

    pub fn dns_active(&self) -> bool {
        self.dns_active
    }

    /// Step 1 of activation: enable hard nftables kill-switch blocking direct IPv4/IPv6 and DNS leaks.
    pub fn enable_kill_switch(&mut self) -> Result<(), String> {
        validate_interface_name(&self.tun_name)?;
        if self.kill_switch_active {
            return Ok(());
        }
        let ruleset = build_client_kill_switch_ruleset(&self.tun_name, PORTAL_FWMARK);
        apply_nft_ruleset(&ruleset)?;
        self.kill_switch_active = true;
        Ok(())
    }

    /// Step 2 of activation: install policy routing table 51820 + `ip rule` excluding `PORTAL_FWMARK`.
    pub fn enable_policy_routing(&mut self, client_virtual_ipv4: Ipv4Addr) -> Result<(), String> {
        validate_interface_name(&self.tun_name)?;
        check_rp_filter_compatibility()?;

        // Dedicated routing table 51820: default dev <tun> src <client_virtual_ipv4>
        run_ip_checked(&[
            "-4",
            "route",
            "replace",
            "default",
            "dev",
            &self.tun_name,
            "src",
            &client_virtual_ipv4.to_string(),
            "table",
            &PORTAL_ROUTE_TABLE.to_string(),
        ])?;

        // Clean any stale rules at our priorities before adding.
        let _ = run_ip_allow_missing(&[
            "-4",
            "rule",
            "del",
            "pref",
            &PORTAL_RULE_PREF_MAIN.to_string(),
        ]);
        let _ = run_ip_allow_missing(&[
            "-4",
            "rule",
            "del",
            "pref",
            &PORTAL_RULE_PREF_TUN.to_string(),
        ]);

        // Higher-priority rule: keep exact /32 mesh routes from `main` (suppress default route).
        if let Err(err) = run_ip_checked(&[
            "-4",
            "rule",
            "add",
            "table",
            "main",
            "suppress_prefixlength",
            "0",
            "pref",
            &PORTAL_RULE_PREF_MAIN.to_string(),
        ]) {
            let _ = self.disable_policy_routing();
            return Err(err);
        }

        // Send all unmarked IPv4 traffic into table 51820.
        if let Err(err) = run_ip_checked(&[
            "-4",
            "rule",
            "add",
            "not",
            "fwmark",
            &PORTAL_FWMARK.to_string(),
            "table",
            &PORTAL_ROUTE_TABLE.to_string(),
            "pref",
            &PORTAL_RULE_PREF_TUN.to_string(),
        ]) {
            let _ = self.disable_policy_routing();
            return Err(err);
        }

        self.policy_routing_active = true;
        Ok(())
    }

    /// Step 3 of activation: configure `systemd-resolved` DNS servers and `~.` routing domain on `<tun>`.
    pub fn configure_dns(&mut self, servers: &[IpAddr]) -> Result<(), String> {
        validate_interface_name(&self.tun_name)?;
        let v4_servers: Vec<Ipv4Addr> = servers
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .collect();
        if v4_servers.is_empty() {
            return Err("exit node did not advertise any IPv4 DNS servers".into());
        }
        if self.dns_active && self.configured_dns == v4_servers {
            return Ok(());
        }

        let mut dns_args: Vec<String> = vec!["dns".into(), self.tun_name.clone()];
        for ip in &v4_servers {
            dns_args.push(ip.to_string());
        }
        let dns_out = Command::new("resolvectl")
            .args(&dns_args)
            .output()
            .map_err(|e| format!("systemd-resolved (`resolvectl`) is unavailable: {e}"))?;
        if !dns_out.status.success() {
            let stderr = String::from_utf8_lossy(&dns_out.stderr);
            return Err(format!("resolvectl dns failed: {}", stderr.trim()));
        }

        let dom_out = Command::new("resolvectl")
            .args(["domain", &self.tun_name, "~."])
            .output()
            .map_err(|e| format!("resolvectl domain failed: {e}"))?;
        if !dom_out.status.success() {
            let _ = Command::new("resolvectl")
                .args(["revert", &self.tun_name])
                .output();
            let stderr = String::from_utf8_lossy(&dom_out.stderr);
            return Err(format!("resolvectl domain failed: {}", stderr.trim()));
        }

        self.dns_active = true;
        self.configured_dns = v4_servers;
        Ok(())
    }

    /// Reverse teardown: DNS -> Policy routing -> Kill-switch.
    /// Caller must remove WireGuard `0.0.0.0/0` before calling this.
    pub fn disable_all(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        if let Err(err) = self.disable_dns() {
            errors.push(err);
        }
        if let Err(err) = self.disable_policy_routing() {
            errors.push(err);
        }
        if let Err(err) = self.disable_kill_switch() {
            errors.push(err);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub fn disable_dns(&mut self) -> Result<(), String> {
        if !self.dns_active {
            return Ok(());
        }
        self.dns_active = false;
        self.configured_dns.clear();
        revert_dns(&self.tun_name)
    }

    pub fn disable_policy_routing(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        if let Err(err) = run_ip_allow_missing(&[
            "-4",
            "rule",
            "del",
            "pref",
            &PORTAL_RULE_PREF_TUN.to_string(),
        ]) {
            errors.push(err);
        }
        if let Err(err) = run_ip_allow_missing(&[
            "-4",
            "rule",
            "del",
            "pref",
            &PORTAL_RULE_PREF_MAIN.to_string(),
        ]) {
            errors.push(err);
        }
        if let Err(err) = run_ip_allow_missing(&[
            "-4",
            "route",
            "flush",
            "table",
            &PORTAL_ROUTE_TABLE.to_string(),
        ]) {
            errors.push(err);
        }
        self.policy_routing_active = false;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub fn disable_kill_switch(&mut self) -> Result<(), String> {
        if !self.kill_switch_active {
            return Ok(());
        }
        let res = delete_client_table();
        self.kill_switch_active = false;
        res
    }
}

/// Emergency local reset (`portal vpn reset`): removes only Portal-owned VPN host resources
/// (`inet portal_client`, `inet portal_exit`, `ip rule` prefs, table 51820, DNS on `<tun>`)
/// using `/run/portal-vpn.state` even when the daemon is dead.
pub fn reset_vpn_state(state_path: Option<&Path>) -> Result<String, String> {
    let path = state_path.unwrap_or_else(|| Path::new(VPN_STATE_FILE));
    let saved = VpnPersistedState::load(path).unwrap_or(None);
    let mut errors = Vec::new();
    let mut cleaned = Vec::new();

    if let Some(state) = &saved
        && !state.tun_name.is_empty()
        && validate_interface_name(&state.tun_name).is_ok()
    {
        if let Err(err) = revert_dns(&state.tun_name) {
            errors.push(format!("dns: {err}"));
        } else {
            cleaned.push(format!("dns({})", state.tun_name));
        }
    }

    if let Err(err) = run_ip_allow_missing(&[
        "-4",
        "rule",
        "del",
        "pref",
        &PORTAL_RULE_PREF_TUN.to_string(),
    ]) {
        errors.push(err);
    }
    if let Err(err) = run_ip_allow_missing(&[
        "-4",
        "rule",
        "del",
        "pref",
        &PORTAL_RULE_PREF_MAIN.to_string(),
    ]) {
        errors.push(err);
    }
    if let Err(err) = run_ip_allow_missing(&[
        "-4",
        "route",
        "flush",
        "table",
        &PORTAL_ROUTE_TABLE.to_string(),
    ]) {
        errors.push(err);
    }
    cleaned.push(format!("routing(table {PORTAL_ROUTE_TABLE})"));

    if let Err(err) = delete_client_table() {
        errors.push(err);
    } else {
        cleaned.push(format!("nft(inet {CLIENT_NFT_TABLE})"));
    }

    if let Err(err) = delete_exit_table() {
        errors.push(err);
    } else {
        cleaned.push("nft(inet portal_exit)".into());
    }

    VpnPersistedState::remove(path);

    if errors.is_empty() {
        Ok(format!("reset Portal VPN host state: {}", cleaned.join(", ")))
    } else {
        Err(format!(
            "partial VPN reset ({}): {}",
            cleaned.join(", "),
            errors.join("; ")
        ))
    }
}

pub(crate) fn build_client_kill_switch_ruleset(tun_name: &str, fwmark: u32) -> String {
    format!(
        "\
table inet {CLIENT_NFT_TABLE}
delete table inet {CLIENT_NFT_TABLE}

table inet {CLIENT_NFT_TABLE} {{
    chain output {{
        type filter hook output priority 0; policy drop;
        oifname \"lo\" accept
        meta mark {fwmark} accept
        oifname \"{tun_name}\" accept
        udp dport {{ 53, 853 }} drop
        tcp dport {{ 53, 853 }} drop
        udp sport 68 udp dport 67 accept
        icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept
    }}

    chain forward {{
        type filter hook forward priority 0; policy accept;
        oifname \"{tun_name}\" drop
        iifname \"{tun_name}\" drop
    }}
}}
"
    )
}

fn check_rp_filter_compatibility() -> Result<(), String> {
    let mut strict_active = false;
    if let Ok(entries) = fs::read_dir("/proc/sys/net/ipv4/conf") {
        for entry in entries.flatten() {
            let rp_path = entry.path().join("rp_filter");
            if let Ok(val) = fs::read_to_string(&rp_path)
                && val.trim() == "1"
            {
                strict_active = true;
                break;
            }
        }
    } else if fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter")
        .is_ok_and(|val| val.trim() == "1")
    {
        strict_active = true;
    }

    if strict_active {
        let src_valid_mark = fs::read_to_string("/proc/sys/net/ipv4/conf/all/src_valid_mark")
            .unwrap_or_else(|_| "0".into());
        if src_valid_mark.trim() != "1" {
            // Try enabling src_valid_mark=1 so strict rp_filter works with fwmark policy routing.
            if fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", b"1\n").is_err() {
                return Err(
                    "strict rp_filter=1 is active without net.ipv4.conf.all.src_valid_mark=1"
                        .into(),
                );
            }
        }
    }
    Ok(())
}

fn revert_dns(tun_name: &str) -> Result<(), String> {
    let output = match Command::new("resolvectl")
        .args(["revert", tun_name])
        .output()
    {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("could not run `resolvectl revert`: {e}")),
    };
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such device") || stderr.contains("not found") {
            Ok(())
        } else {
            Err(format!("resolvectl revert failed: {}", stderr.trim()))
        }
    }
}

fn delete_client_table() -> Result<(), String> {
    let output = Command::new("nft")
        .args(["delete", "table", "inet", CLIENT_NFT_TABLE])
        .output()
        .map_err(|e| format!("could not run `nft delete table inet {CLIENT_NFT_TABLE}`: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
        Ok(())
    } else {
        Err(format!(
            "failed to delete nft table inet {CLIENT_NFT_TABLE}: {}",
            stderr.trim()
        ))
    }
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

fn run_ip_checked(args: &[&str]) -> Result<(), String> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("could not run `ip {}`: {e}", args.join(" ")))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("ip {} failed: {}", args.join(" "), stderr.trim()))
    }
}

fn run_ip_allow_missing(args: &[&str]) -> Result<(), String> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("could not run `ip {}`: {e}", args.join(" ")))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("No such file")
        || stderr.contains("No such process")
        || stderr.contains("does not exist")
        || stderr.contains("not found")
        || stderr.contains("RTNETLINK answers: No such")
    {
        Ok(())
    } else {
        Err(format!("ip {} failed: {}", args.join(" "), stderr.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_routing_priorities_precede_linux_main_table() {
        const LINUX_DEFAULT_MAIN_PREF: u32 = 32766;
        assert!(PORTAL_RULE_PREF_MAIN < PORTAL_RULE_PREF_TUN);
        assert!(PORTAL_RULE_PREF_TUN < LINUX_DEFAULT_MAIN_PREF);
    }

    #[test]
    fn kill_switch_ruleset_drops_direct_traffic_and_dns_while_allowing_mark_and_tun() {
        let ruleset = build_client_kill_switch_ruleset("portal0", PORTAL_FWMARK);
        assert!(ruleset.contains("table inet portal_client"));
        assert!(ruleset.contains("policy drop;"));
        assert!(ruleset.contains("oifname \"lo\" accept"));
        assert!(ruleset.contains("meta mark 51820 accept"));
        assert!(ruleset.contains("oifname \"portal0\" accept"));
        assert!(ruleset.contains("udp dport { 53, 853 } drop"));
        assert!(ruleset.contains("tcp dport { 53, 853 } drop"));
        assert!(ruleset.contains("oifname \"portal0\" drop"));
    }
}
