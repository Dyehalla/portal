use super::*;

impl Store {
    pub fn publish_services(&mut self, credential: Credential, ports: ServicePorts) -> Result<()> {
        portal_net::validate::validate_service_ports(&ports).map_err(Error::bad_request)?;
        let own = authenticated_device(&self.connection, credential)?;
        let now_instant = std::time::Instant::now();
        // Live state belongs to this coordinator process and is never restored from disk.
        self.services
            .retain(|_, (expires, _)| *expires > now_instant);
        let previous = self.services.get(&own.id);
        if previous.map(|(_, report)| report) != (!ports.is_empty()).then_some(&ports) {
            bump(&self.connection)?;
        }
        let expires = now_instant + Duration::from_secs(SERVICE_TTL_SECONDS);
        if let Some(relay) = &self.relay {
            relay
                .lock()
                .advertise(own.public_key.clone(), ports.clone(), expires);
        }
        if ports.is_empty() {
            self.services.remove(&own.id);
        } else {
            self.services.insert(own.id, (expires, ports));
        }
        Ok(())
    }

    pub fn publish_exit(&mut self, credential: Credential, exit: PublishExit) -> Result<()> {
        portal_net::validate::validate_exit_dns(&exit.dns).map_err(Error::bad_request)?;
        let own = authenticated_device(&self.connection, credential)?;
        let now_instant = std::time::Instant::now();
        self.exits.retain(|_, (expires, _)| *expires > now_instant);
        let enabled = exit.is_enabled();
        let previous = self.exits.get(&own.id);
        if previous.map(|(_, report)| report) != enabled.then_some(&exit) {
            bump(&self.connection)?;
        }
        let expires = now_instant + Duration::from_secs(SERVICE_TTL_SECONDS);
        if let Some(relay) = &self.relay {
            relay
                .lock()
                .advertise_exit(own.public_key.clone(), enabled, expires);
        }
        if !enabled {
            self.exits.remove(&own.id);
        } else {
            self.exits.insert(own.id, (expires, exit));
        }
        Ok(())
    }

    pub fn network_map(
        &mut self,
        credential: Credential,
        lease_seconds: u64,
    ) -> Result<(NetworkMap, std::time::Instant)> {
        let tx = self.connection.transaction()?;
        let mut own = authenticated_device(&tx, credential)?;
        let timestamp = now() as u64;
        tx.execute(
            "UPDATE devices SET last_seen=? WHERE id=?",
            params![
                i64::try_from(timestamp).map_err(|_| Error::internal())?,
                &own.id
            ],
        )?;
        own.online = true;
        let owner = tx.query_row(
            &format!("SELECT {USER_COLUMNS} FROM users WHERE id=?"),
            [&own.owner_user_id],
            user,
        )?;
        let own_policy = policy(&tx, &own.id)?;
        let desired_policy = super::policy::desired(&tx, &own.id)?;
        let now_instant = std::time::Instant::now();
        let mut peers = Vec::new();
        {
            let mut query = tx.prepare(&format!(
                "SELECT {DEVICE_COLUMNS},policy_revision,permissions,last_seen FROM devices WHERE id!=? AND revoked=0 ORDER BY id"
            ))?;
            let rows = query.query_map([&own.id], |row| {
                let candidate = device(row)?;
                let policy_revision = counter(row, 8)?;
                let permissions_json: String = row.get(9)?;
                let last_seen = counter(row, 10)?;
                Ok((candidate, policy_revision, permissions_json, last_seen))
            })?;
            for entry in rows {
                let (candidate, policy_revision, permissions_json, last_seen) = entry?;
                let candidate_permissions: Permissions =
                    serde_json::from_str(&permissions_json).map_err(|_| Error::internal())?;
                let incoming = own_policy
                    .permissions
                    .get(&candidate.public_key)
                    .cloned()
                    .unwrap_or_default();
                let outgoing = candidate_permissions
                    .get(&own.public_key)
                    .cloned()
                    .unwrap_or_default();
                if !incoming.is_empty() || !outgoing.is_empty() {
                    peers.push((candidate, policy_revision, last_seen, incoming, outgoing));
                }
            }
        }
        let (network_id, generation, revision) = tx.query_row(
            "SELECT network_id,generation,revision FROM network WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, counter(r, 2)?)),
        )?;
        let generated_at = now() as u64;
        let peers = peers
            .into_iter()
            .map(|(candidate, policy_revision, last_seen, incoming, outgoing)| {
                let services = self
                    .services
                    .get(&candidate.id)
                    .and_then(|(expires, ports)| {
                        let remaining = expires.checked_duration_since(now_instant)?.as_secs();
                        (remaining > 0).then(|| ServiceAdvertisement {
                            ports: ports.clone(),
                            expires_at: generated_at
                                + remaining.min(SERVICE_TTL_SECONDS),
                        })
                    });
                let exit = self.exits.get(&candidate.id).and_then(|(expires, report)| {
                    let remaining = expires.checked_duration_since(now_instant)?.as_secs();
                    (remaining > 0 && report.is_enabled()).then(|| ExitAdvertisement {
                        ipv4: report.ipv4,
                        ipv6: report.ipv6,
                        dns: report.dns.clone(),
                        expires_at: generated_at + remaining.min(SERVICE_TTL_SECONDS),
                    })
                });
                let online = is_online(last_seen, timestamp, lease_seconds);
                let mut candidate = candidate;
                candidate.online = online;
                Peer {
                    services,
                    exit,
                    device: candidate,
                    online,
                    policy_revision,
                    incoming,
                    outgoing,
                }
            })
            .collect();
        tx.commit()?;
        Ok((
            NetworkMap {
                protocol_version: PROTOCOL_VERSION,
                network_id,
                generation,
                revision,
                stun: None,
                relay: None,
                generated_at,
                expires_at: generated_at + lease_seconds,
                user: owner,
                device: own,
                policy: own_policy,
                desired_policy,
                peers,
            },
            std::time::Instant::now() + Duration::from_secs(lease_seconds),
        ))
    }
}
