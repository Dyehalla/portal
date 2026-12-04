use std::path::{Path, PathBuf};

use portal_coordinator::{
    Coordinator,
    config::{Config, StunConfig, TlsConfig},
};

pub(crate) struct TestCoordinator {
    directory: tempfile::TempDir,
    pub ca: PathBuf,
    pub url: String,
    handle: axum_server::Handle<std::net::SocketAddr>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl TestCoordinator {
    pub(crate) async fn start() -> Self {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let ca = directory.path().join("ca.pem");
        let key = directory.path().join("tls.key");
        std::fs::write(&ca, cert.cert.pem()).unwrap();
        std::fs::write(&key, cert.key_pair.serialize_pem()).unwrap();
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            state_dir: directory.path().join("server"),
            ipv4_network: "10.77.0.0/16".parse().unwrap(),
            ipv6_network: "fd77:706f:7274::/64".parse().unwrap(),
            lease_seconds: 300,
            tls: TlsConfig {
                cert_file: ca.clone(),
                key_file: key,
            },
            stun: StunConfig::default(),
            relay: Default::default(),
        };
        let coordinator = Coordinator::open(config).await.unwrap();
        let handle = axum_server::Handle::new();
        let task = tokio::spawn(coordinator.serve(handle.clone()));
        let url = format!("https://{}", handle.listening().await.unwrap());
        Self {
            directory,
            ca,
            url,
            handle,
            task,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        self.directory.path()
    }

    pub(crate) async fn stop(self) {
        self.handle.shutdown();
        self.task.await.unwrap().unwrap();
    }
}
