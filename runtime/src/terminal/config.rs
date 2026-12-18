use std::path::{Path, PathBuf};

/// SSH terminal service configuration. The service is supervised by Portal and
/// binds only to the virtual addresses assigned by the coordinator.
#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TerminalConfig {
    pub enabled: bool,
    pub listen_port: u16,
    pub user: String,
    pub authorized_keys_file: PathBuf,
    pub host_key_dir: PathBuf,
    pub max_sessions: u16,
    pub idle_timeout_seconds: u32,
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_port: 2222,
            user: "portal".into(),
            authorized_keys_file: Self::HOME_AUTHORIZED_KEYS_FILE.into(),
            host_key_dir: "/etc/portal/ssh".into(),
            max_sessions: 8,
            idle_timeout_seconds: 900,
        }
    }
}

impl TerminalConfig {
    const HOME_AUTHORIZED_KEYS_FILE: &str = "%h/.ssh/portal_authorized_keys";

    pub(super) fn has_home_authorized_keys_file(&self) -> bool {
        self.authorized_keys_file == Path::new(Self::HOME_AUTHORIZED_KEYS_FILE)
    }

    pub(super) fn validate(&self) -> Result<(), String> {
        let bad_path = |path: &Path| {
            path.to_str()
                .is_none_or(|s| s.is_empty() || s.chars().any(|c| c.is_control() || c.is_whitespace()))
        };
        if self.listen_port == 0
            || self.max_sessions == 0
            || self.max_sessions > 256
            || self.idle_timeout_seconds == 0
            || self.user.trim().is_empty()
            || self.user.chars().any(char::is_control)
            || bad_path(&self.authorized_keys_file)
            || bad_path(&self.host_key_dir)
        {
            return Err("invalid terminal configuration".into());
        }
        Ok(())
    }
}
