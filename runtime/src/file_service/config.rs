use std::path::PathBuf;

/// WebDAV file service configuration. The service is bound only to Portal virtual addresses.
#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileServiceConfig {
    pub enabled: bool,
    pub listen_port: u16,
    pub root_dir: PathBuf,
    pub user: String,
    pub read_only: bool,
    pub max_connections: u16,
    pub idle_timeout_seconds: u32,
    pub max_file_size: u64,
}

impl Default for FileServiceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_port: 2223,
            root_dir: Self::DEFAULT_ROOT_DIR.into(),
            user: "portal-files".into(),
            read_only: true,
            max_connections: 16,
            idle_timeout_seconds: 900,
            max_file_size: 10 * 1024 * 1024 * 1024,
        }
    }
}

impl FileServiceConfig {
    pub(crate) const DEFAULT_ROOT_DIR: &str = "/srv/portal-files";

    pub(super) fn validate(&self) -> Result<(), String> {
        if self.enabled
            && (self.listen_port == 0
                || self.max_connections == 0
                || self.idle_timeout_seconds == 0
                || self.max_file_size == 0
                || self.root_dir.as_os_str().is_empty()
                || !self.root_dir.is_absolute()
                || self.user.trim().is_empty()
                || self
                    .user
                    .chars()
                    .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))))
        {
            return Err("invalid file service configuration".into());
        }
        Ok(())
    }
}
