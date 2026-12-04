use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::TerminalConfig;
use crate::services::NetworkService;
use portal_net::model::TERMINAL_SERVICE;

/// Owns the foreground OpenSSH process used by the first terminal iteration.
pub(crate) struct TerminalSupervisor {
    config: TerminalConfig,
    child: Option<Child>,
    config_file: PathBuf,
    last_exit: Option<String>,
    restart_after: Option<Instant>,
    ready: bool,
}

pub(crate) fn register(services: &mut crate::services::Services, config: TerminalConfig) {
    if config.enabled {
        services.register(TerminalSupervisor::new(config));
    }
}

impl TerminalSupervisor {
    pub(crate) fn snapshot(&self) -> crate::snapshot::Terminal {
        crate::snapshot::Terminal {
            service: self.snapshot_status(),
            user: self.user().to_owned(),
            last_exit: self.last_exit().map(str::to_owned),
        }
    }

    pub(crate) fn new(config: TerminalConfig) -> Self {
        let config_file = config.host_key_dir.join("sshd_config");
        Self {
            config,
            child: None,
            config_file,
            last_exit: None,
            restart_after: None,
            ready: false,
        }
    }

    pub(crate) fn status(&self) -> &'static str {
        if self.ready {
            "running"
        } else if self.child.is_some() {
            "starting"
        } else if self.last_exit.is_some() {
            "failed"
        } else {
            "stopped"
        }
    }
    pub(crate) fn listen_port(&self) -> u16 {
        self.config.listen_port
    }
    pub(crate) fn user(&self) -> &str {
        &self.config.user
    }

    pub(crate) fn load_saved_user(path: &Path) -> Result<Option<String>, String> {
        if !path.try_exists().map_err(|error| error.to_string())? {
            return Ok(None);
        }
        let bytes = crate::private_file::read(path, 1024)?;
        let user: String = serde_json::from_slice(&bytes)
            .map_err(|error| format!("invalid saved terminal user: {error}"))?;
        if !valid_user_name(&user) || user == "root" {
            return Err("invalid saved terminal user".into());
        }
        Ok(Some(user))
    }

    pub(crate) fn set_user(
        &mut self,
        user: &str,
        save: impl FnOnce(&str) -> Result<(), String>,
    ) -> Result<(), String> {
        validate_login_account(user)?;
        if self.user() == user {
            return Ok(());
        }
        // Stop accepting new connections with the old AllowUsers before persisting the change.
        // If saving fails, the supervisor can restart with the old configuration.
        self.shutdown()?;
        save(user)?;
        self.config.user = user.to_owned();
        self.last_exit = None;
        self.restart_after = None;
        Ok(())
    }

    pub(crate) fn last_exit(&self) -> Option<&str> {
        self.last_exit.as_deref()
    }

    fn run(&mut self, addresses: &[IpAddr]) -> Result<(), String> {
        if !self.config.enabled || addresses.is_empty() {
            return Ok(());
        }
        if let Some(child) = self.child.as_mut() {
            match child
                .try_wait()
                .map_err(|e| format!("could not inspect sshd: {e}"))?
            {
                None => {
                    if !self.ready {
                        self.ready = addresses.iter().all(|&address| {
                            TcpStream::connect_timeout(
                                &SocketAddr::new(address, self.config.listen_port),
                                Duration::from_millis(25),
                            )
                            .is_ok()
                        });
                    }
                    return Ok(());
                }
                Some(status) => {
                    self.last_exit = Some(status.to_string());
                    self.child = None;
                    self.ready = false;
                    self.restart_after = Some(Instant::now() + Duration::from_secs(2));
                }
            }
        }
        if self.restart_after.is_some_and(|at| at > Instant::now()) {
            return Ok(());
        }
        self.prepare_config(addresses)?;
        // OpenSSH requires an absolute executable path when starting the daemon.
        let sshd = ["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd", "/bin/sshd"]
            .into_iter()
            .find(|path| Path::new(path).is_file())
            .ok_or("sshd is unavailable: system executable not found")?;
        let check = Command::new(sshd)
            .args(["-t", "-f"])
            .arg(&self.config_file)
            .output()
            .map_err(|e| format!("sshd is unavailable: {e}"))?;
        if !check.status.success() {
            return Err(format!(
                "sshd configuration check failed: {}",
                String::from_utf8_lossy(&check.stderr).trim()
            ));
        }
        let child = Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(&self.config_file)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("could not start sshd: {e}"))?;
        self.child = Some(child);
        self.last_exit = None;
        self.restart_after = None;
        Ok(())
    }

    fn prepare_config(&self, addresses: &[IpAddr]) -> Result<(), String> {
        if !valid_user_name(&self.config.user) {
            return Err("terminal user must be a simple system account name".into());
        }
        fs::create_dir_all(&self.config.host_key_dir)
            .map_err(|e| format!("could not create SSH host-key directory: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.config.host_key_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("could not secure SSH host-key directory: {e}"))?;
        }
        let key = self.config.host_key_dir.join("ssh_host_ed25519_key");
        if !key.exists() {
            let result = Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&key)
                .output()
                .map_err(|e| format!("could not create SSH host key: {e}"))?;
            if !result.status.success() {
                return Err(format!(
                    "ssh-keygen failed: {}",
                    String::from_utf8_lossy(&result.stderr).trim()
                ));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key)
                .map_err(|e| format!("could not inspect SSH host key: {e}"))?
                .permissions()
                .mode()
                & 0o777;
            if mode != 0o600 {
                return Err("SSH host key must have permissions 0600".into());
            }
        }
        let authorized = self.config.authorized_keys_file.display();
        let mut text = String::new();
        for ip in addresses {
            text.push_str("ListenAddress ");
            if ip.is_ipv6() {
                text.push('[');
            }
            text.push_str(&ip.to_string());
            if ip.is_ipv6() {
                text.push(']');
            }
            text.push(':');
            text.push_str(&self.config.listen_port.to_string());
            text.push('\n');
        }
        text.push_str(&format!(
            "HostKey {}\nAuthorizedKeysFile {}\nAllowUsers {}\n",
            key.display(),
            authorized,
            self.config.user
        ));
        text.push_str(&format!(
            "MaxSessions {}\nClientAliveInterval {}\nClientAliveCountMax 1\n",
            self.config.max_sessions, self.config.idle_timeout_seconds
        ));
        text.push_str("PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowTcpForwarding no\nX11Forwarding no\nPermitTunnel no\nGatewayPorts no\nPermitUserEnvironment no\nUsePAM no\nPidFile none\n");
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&self.config_file)
            .map_err(|e| format!("could not write sshd configuration: {e}"))?;
        file.write_all(text.as_bytes())
            .map_err(|e| format!("could not write sshd configuration: {e}"))?;
        Ok(())
    }

    pub(crate) fn shutdown(&mut self) -> Result<(), String> {
        self.ready = false;
        if let Some(mut child) = self.child.take() {
            #[cfg(unix)]
            {
                // Give sshd a chance to close sessions and flush diagnostics.
                let _ = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            }
            #[cfg(not(unix))]
            let _ = child.kill();
            std::thread::sleep(Duration::from_millis(100));
            if child
                .try_wait()
                .map_err(|e| format!("could not stop sshd: {e}"))?
                .is_none()
            {
                let _ = child.kill();
            }
            child
                .wait()
                .map_err(|e| format!("could not stop sshd: {e}"))?;
        }
        Ok(())
    }
}

impl NetworkService for TerminalSupervisor {
    fn id(&self) -> &'static str {
        TERMINAL_SERVICE
    }

    fn port(&self) -> u16 {
        self.listen_port()
    }

    fn ready(&self) -> bool {
        self.ready
    }

    fn status(&self) -> &'static str {
        TerminalSupervisor::status(self)
    }

    fn reconcile(&mut self, addresses: &[IpAddr]) -> Result<(), String> {
        let result = self.run(addresses);
        if let Err(error) = &result {
            self.ready = false;
            self.last_exit = Some(error.clone());
        }
        result
    }

    fn stop(&mut self) -> Result<(), String> {
        self.shutdown()
    }
}

pub(crate) fn valid_user_name(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 32
        && user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

fn validate_login_account(user: &str) -> Result<(), String> {
    if !valid_user_name(user) {
        return Err("Некорректное имя пользователя Linux".into());
    }
    let account = Command::new("getent")
        .args(["--", "passwd", user])
        .output()
        .map_err(|error| format!("Не удалось проверить учётную запись Linux: {error}"))?;
    let entry = String::from_utf8_lossy(&account.stdout);
    let mut fields = entry.split(':');
    let name = fields.next();
    let uid = fields.nth(1).and_then(|value| value.parse::<u32>().ok());
    if !account.status.success() || name != Some(user) || uid.is_none() {
        return Err("Учётная запись Linux с таким именем не найдена".into());
    }
    if uid == Some(0) {
        return Err("Вход в терминал под учётной записью с UID 0 запрещён".into());
    }
    Ok(())
}

pub(crate) mod session;

pub(crate) mod api;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn terminal_user_update_persists_and_changes_the_ssh_allow_list() {
        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join("runtime.json");
        fs::write(
            &config_path,
            r#"{"terminal":{"host_key_dir":"ssh","listen_port":32222},"files":{"root_dir":"/srv/shared"}}"#,
        )
        .unwrap();
        let config = crate::FileConfig::load(&config_path).unwrap();
        let mut terminal = TerminalSupervisor::new(config.terminal);
        let save = |user: &str| crate::FileConfig::save_terminal_user(&config_path, user);
        assert!(terminal.set_user("root", save).is_err());
        assert!(terminal.set_user("invalid user", save).is_err());
        assert!(
            terminal
                .set_user("nobody", |_| Err("write failed".into()))
                .is_err()
        );
        assert_eq!(terminal.user(), "portal");

        terminal.set_user("nobody", save).unwrap();
        assert_eq!(terminal.user(), "nobody");
        let reloaded = crate::FileConfig::load(&config_path).unwrap();
        assert_eq!(reloaded.terminal.user, "nobody");
        assert_eq!(reloaded.terminal.listen_port, 32222);
        assert_eq!(reloaded.files.root_dir, Path::new("/srv/shared"));

        fs::create_dir(&reloaded.terminal.host_key_dir).unwrap();
        let host_key = reloaded.terminal.host_key_dir.join("ssh_host_ed25519_key");
        fs::write(&host_key, "").unwrap();
        fs::set_permissions(&host_key, fs::Permissions::from_mode(0o600)).unwrap();
        terminal
            .prepare_config(&["10.0.0.1".parse().unwrap()])
            .unwrap();
        let sshd_config = fs::read_to_string(&terminal.config_file).unwrap();
        assert!(sshd_config.lines().any(|line| line == "AllowUsers nobody"));
    }
}
