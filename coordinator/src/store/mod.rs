use crate::{
    config::Config,
    credentials::{self, Credential, Role},
    error::{Error, Result},
    models::*,
};
use ipnet::{Ipv4Net, Ipv6Net};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::{
    collections::HashMap,
    fs::File,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod access_requests;
mod connections;
mod devices;
mod network_map;
mod policy;
mod schema;
mod users;
mod validate;

pub(crate) use connections::ConnectionContext;
use devices::{authenticated_device, device};
use policy::policy;
use users::{authenticated_user, user};
use validate::{endpoints, name, public_key};

const USER_COLUMNS: &str = "id,name,is_admin,created_at";
const DEVICE_COLUMNS: &str = "id,owner_user_id,name,public_key,ipv4,ipv6,endpoints,created_at";
const PRESENCE_TIMEOUT_SECONDS: u64 = 90;

fn is_online(last_seen: u64, timestamp: u64, lease_seconds: u64) -> bool {
    last_seen > 0
        && timestamp.saturating_sub(last_seen) <= PRESENCE_TIMEOUT_SECONDS.min(lease_seconds)
}

pub(crate) struct Store {
    connection: Connection,
    pub(crate) relay: Option<crate::relay::Shared>,
    synced_relay_revision: Option<u64>,
    services: HashMap<String, (std::time::Instant, ServicePorts)>,
    exits: HashMap<String, (std::time::Instant, PublishExit)>,
    ipv4: Ipv4Net,
    ipv6: Ipv6Net,
    _directory_lock: File,
}

impl Drop for Store {
    fn drop(&mut self) {
        if let Some(relay) = &self.relay {
            relay.lock().update_policy(None);
        }
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64 - 3600) as i64
}

fn counter(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    value.try_into().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(e),
        )
    })
}

fn bump(db: &Connection) -> Result<()> {
    db.execute("UPDATE network SET revision=revision+1 WHERE id=1", [])?;
    Ok(())
}

impl Store {
    pub fn open(config: &Config) -> std::result::Result<Self, String> {
        credentials::prepare_directory(&config.state_dir).map_err(|e| e.to_string())?;
        let directory_lock =
            credentials::lock_directory(&config.state_dir).map_err(|e| e.to_string())?;
        let path = config.state_dir.join("network.sqlite3");
        let admin =
            credentials::admin_key(&config.state_dir, path.exists()).map_err(|e| e.to_string())?;
        match credentials::create_private(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
        credentials::check_private(&path, false).map_err(|e| e.to_string())?;
        let mut db = Connection::open(path).map_err(|e| e.to_string())?;
        db.busy_timeout(Duration::from_secs(2))
            .map_err(|e| e.to_string())?;
        db.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| e.to_string())?;
        schema::initialize(&mut db, config, admin)?;
        Ok(Self {
            connection: db,
            relay: None,
            synced_relay_revision: None,
            services: HashMap::new(),
            exits: HashMap::new(),
            ipv4: config.ipv4_network,
            ipv6: config.ipv6_network,
            _directory_lock: directory_lock,
        })
    }

    pub fn sync_relay(&mut self) {
        let Some(relay) = &self.relay else {
            return;
        };
        let Ok(revision) = self.revision() else {
            self.synced_relay_revision = None;
            relay.lock().update_policy(None);
            return;
        };
        if self.synced_relay_revision == Some(revision) {
            return;
        }
        let policy = self.relay_policy(revision);
        self.synced_relay_revision = policy.as_ref().map(|p| p.revision);
        relay.lock().update_policy(policy);
    }

    fn relay_policy(&self, revision: u64) -> Option<crate::relay::Policy> {
        let generation = self
            .connection
            .query_row("SELECT generation FROM network WHERE id=1", [], |row| {
                row.get(0)
            })
            .ok()?;
        let mut query = self
            .connection
            .prepare("SELECT public_key,token_hash,permissions FROM devices WHERE revoked=0")
            .ok()?;
        let mut rows = query.query([]).ok()?;
        let mut devices = HashMap::new();
        while let Some(row) = rows.next().ok()? {
            let hash: Vec<u8> = row.get(1).ok()?;
            let permissions: String = row.get(2).ok()?;
            devices.insert(
                row.get(0).ok()?,
                crate::relay::PolicyDevice {
                    token_hash: hash.try_into().ok()?,
                    permissions: serde_json::from_str(&permissions).ok()?,
                },
            );
        }
        Some(crate::relay::Policy {
            revision,
            generation,
            devices,
        })
    }

    pub fn relay_session(&self, credential: Credential) -> Result<relay_protocol::Session> {
        let relay = self.relay.as_ref().ok_or_else(Error::not_found)?;
        let device = authenticated_device(&self.connection, credential)?;
        let key =
            portal_net::validate::public_key(&device.public_key).map_err(|_| Error::internal())?;
        relay.lock().issue(key, credential.hash)
    }

    pub fn revision(&self) -> Result<u64> {
        Ok(self
            .connection
            .query_row("SELECT revision FROM network WHERE id=1", [], |r| {
                counter(r, 0)
            })?)
    }
}
