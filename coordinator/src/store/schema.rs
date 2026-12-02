use super::*;

const SCHEMA_VERSION: i64 = 9;

pub(super) fn initialize(
    db: &mut Connection,
    config: &Config,
    admin: Credential,
) -> std::result::Result<(), String> {
    let version: i64 = db
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| e.to_string())?;
    if !matches!(version, 0 | SCHEMA_VERSION) {
        return Err(
            "unsupported coordinator database schema; explicit migration is required".into(),
        );
    }
    if version == 0
        && db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table')",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|error| error.to_string())?
    {
        return Err("unsupported unversioned coordinator database schema".into());
    }
    db.pragma_update(None, "journal_mode", "WAL")
        .map_err(|e| e.to_string())?;
    db.pragma_update(None, "synchronous", "FULL")
        .map_err(|e| e.to_string())?;
    let tx = db.transaction().map_err(|e| e.to_string())?;
    if version == 0 {
        tx.execute_batch("
            CREATE TABLE network(
                id INTEGER PRIMARY KEY CHECK(id=1), network_id TEXT NOT NULL, generation TEXT NOT NULL,
                revision INTEGER NOT NULL CHECK(revision>=0), next_slot INTEGER NOT NULL,
                ipv4 TEXT NOT NULL, ipv6 TEXT NOT NULL);
            CREATE TABLE users(
                id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                is_admin INTEGER NOT NULL DEFAULT 0 CHECK(is_admin IN (0,1)),
                token_hash BLOB NOT NULL UNIQUE, created_at INTEGER NOT NULL CHECK(created_at>=0));
            CREATE TABLE devices(
                id TEXT PRIMARY KEY, owner_user_id TEXT NOT NULL REFERENCES users(id), name TEXT NOT NULL,
                public_key TEXT NOT NULL UNIQUE, token_hash BLOB NOT NULL UNIQUE,
                ipv4 TEXT NOT NULL UNIQUE, ipv6 TEXT NOT NULL UNIQUE, endpoints TEXT NOT NULL,
                created_at INTEGER NOT NULL CHECK(created_at>=0), revoked INTEGER NOT NULL DEFAULT 0,
                last_seen INTEGER NOT NULL DEFAULT 0 CHECK(last_seen>=0),
                policy_revision INTEGER NOT NULL DEFAULT 0 CHECK(policy_revision>=0),
                permissions TEXT NOT NULL DEFAULT '{}');
            CREATE INDEX device_owner ON devices(owner_user_id);
            CREATE TABLE desired_policies(
                device_id TEXT PRIMARY KEY REFERENCES devices(id),
                revision INTEGER NOT NULL CHECK(revision>=0), permissions TEXT NOT NULL,
                applied_revision INTEGER NOT NULL CHECK(applied_revision>=0));
            CREATE TABLE access_requests(
                id TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES devices(id),
                target_id TEXT NOT NULL REFERENCES devices(id), tcp TEXT NOT NULL,
                services TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                policy_revision INTEGER);
            CREATE INDEX access_request_target ON access_requests(target_id,status);
            CREATE INDEX access_request_source ON access_requests(source_id,status);
        ").map_err(|e| e.to_string())?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(|error| error.to_string())?;
        tx.execute(
            "INSERT INTO network VALUES(1,?,?,0,1,?,?)",
            params![
                credentials::random_hex(16),
                credentials::random_hex(16),
                config.ipv4_network.to_string(),
                config.ipv6_network.to_string(),
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO users(id,name,is_admin,token_hash,created_at) VALUES(?,'admin',1,?,?)",
            params![
                format!("u_{}", credentials::random_hex(16)),
                admin.hash.as_slice(),
                now()
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    let pools: (String, String) = tx
        .query_row("SELECT ipv4,ipv6 FROM network WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(|e| e.to_string())?;
    if pools
        != (
            config.ipv4_network.to_string(),
            config.ipv6_network.to_string(),
        )
    {
        return Err(
            "address pools differ from persisted state; explicit migration is required".into(),
        );
    }
    let admin_user = authenticated_user(&tx, admin)
        .map_err(|_| "admin.token does not match the administrator account".to_owned())?;
    if !admin_user.is_admin {
        return Err("admin.token does not belong to the administrator".into());
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}
