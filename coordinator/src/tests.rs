use crate::{Coordinator, config::Config};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use std::{fs, sync::Arc, time::Duration};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};
use tower::ServiceExt;

struct Fixture {
    directory: TempDir,
    config: Config,
    certificate: rustls::pki_types::CertificateDer<'static>,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = directory.path().join("cert.pem");
        let key_path = directory.path().join("key.pem");
        fs::write(&cert_path, certified.cert.pem()).unwrap();
        fs::write(&key_path, certified.key_pair.serialize_pem()).unwrap();
        let config: Config = serde_json::from_value(json!({
            "listen":"127.0.0.1:0",
            "state_dir": directory.path().join("state"),
            "tls": {"cert_file":cert_path, "key_file":key_path}
        }))
        .unwrap();
        Self {
            directory,
            config,
            certificate: certified.cert.der().clone(),
        }
    }

    async fn open(&self) -> Coordinator {
        Coordinator::open(self.config.clone()).await.unwrap()
    }

    fn admin_token(&self) -> String {
        fs::read_to_string(self.config.state_dir.join("admin.token"))
            .unwrap()
            .trim()
            .to_owned()
    }
}

async fn request(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&body).unwrap())
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
    };
    (status, value)
}

async fn user(app: &Router, name: &str) -> Value {
    let (status, body) = request(app, "POST", "/api/v1/users", None, json!({"name":name})).await;
    assert_eq!(status, StatusCode::CREATED);
    body
}

fn token(value: &Value) -> &str {
    value["access_token"].as_str().unwrap()
}

#[tokio::test]
async fn shared_registry_access_requests_require_owner_approval_and_device_ack() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "request-alice").await;
    let bob = user(&app, "request-bob").await;
    let eve = user(&app, "request-eve").await;
    let a = device(&app, token(&alice), 51).await;
    let b = device(&app, token(&bob), 52).await;
    let other = device(&app, token(&bob), 53).await;
    let (status, registry) = request(
        &app,
        "GET",
        "/api/v1/devices",
        Some(token(&alice)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(registry.as_array().unwrap().len(), 3);
    assert!(!registry.to_string().contains("access_token"));
    assert!(map(&app, &a).await["peers"].as_array().unwrap().is_empty());
    let path = "/api/v1/access-requests";
    let body = json!({"source_device_id":id(&a),"target_device_id":id(&b),"permission":{"tcp":[443,22,443],"services":["logs"]}});
    for credential in [None, Some(token(&a))] {
        assert_eq!(
            request(&app, "GET", "/api/v1/devices", credential, Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(&app, "POST", path, credential, body.clone())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        request(&app, "POST", path, Some(token(&eve)), body.clone())
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (status, pending) = request(&app, "POST", path, Some(token(&alice)), body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        pending["permission"],
        json!({"tcp": [22, 443], "services": ["logs"]})
    );
    assert_eq!(pending["status"], "pending");
    let duplicate = request(&app, "POST", path, Some(token(&alice)), body)
        .await
        .1;
    assert_eq!(duplicate["id"], pending["id"]);
    for (credential, count) in [(token(&alice), 1), (token(&bob), 1), (token(&eve), 0)] {
        let (status, requests) = request(&app, "GET", path, Some(credential), Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(requests.as_array().unwrap().len(), count);
    }
    let response = format!("{path}/{}/response", pending["id"].as_str().unwrap());
    for credential in [token(&alice), token(&eve), fixture.admin_token().as_str()] {
        assert_eq!(
            request(
                &app,
                "POST",
                &response,
                Some(credential),
                json!({"accept":true})
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
    }
    let (status, accepted) = request(
        &app,
        "POST",
        &response,
        Some(token(&bob)),
        json!({"accept":true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(accepted["status"], "accepted");
    let repeated = request(
        &app,
        "POST",
        &response,
        Some(token(&bob)),
        json!({"accept":true}),
    )
    .await
    .1;
    assert_eq!(repeated["policy_revision"], accepted["policy_revision"]);
    assert_eq!(
        request(
            &app,
            "POST",
            &response,
            Some(token(&bob)),
            json!({"accept":false})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    // Owner approval creates desired policy, not effective access before the agent ACK.
    assert!(map(&app, &a).await["peers"].as_array().unwrap().is_empty());
    let desired = request(
        &app,
        "GET",
        "/api/v1/device/desired-policy",
        Some(token(&b)),
        Value::Null,
    )
    .await
    .1;
    assert_eq!(
        desired["permissions"][a["device"]["public_key"].as_str().unwrap()],
        json!({"tcp": [22, 443], "services": ["logs"]})
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/device/policy-ack",
            Some(token(&b)),
            json!({"revision":desired["revision"]})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        map(&app, &a).await["peers"][0]["outgoing"],
        json!({"tcp": [22, 443], "services": ["logs"]})
    );
    assert!(
        map(&app, &other).await["peers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // Declining a separate request never changes permissions on that destination.
    let pending = request(
        &app,
        "POST",
        path,
        Some(token(&alice)),
        json!({"source_device_id":id(&a),"target_device_id":id(&other),"permission":{"tcp":[8080]}}),
    )
    .await
    .1;
    let response = format!("{path}/{}/response", pending["id"].as_str().unwrap());
    assert_eq!(
        request(
            &app,
            "POST",
            &response,
            Some(token(&bob)),
            json!({"accept":false})
        )
        .await
        .1["status"],
        "declined"
    );
    assert!(
        request(
            &app,
            "GET",
            "/api/v1/device/desired-policy",
            Some(token(&other)),
            Value::Null
        )
        .await
        .1
        .is_null()
    );
    drop(app);
    drop(coordinator);
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let history = request(&app, "GET", path, Some(token(&bob)), Value::Null)
        .await
        .1;
    assert_eq!(history.as_array().unwrap().len(), 2);
    assert!(
        history
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["status"] == "accepted")
    );
    // Revoked devices disappear from the common registry.
    request(
        &app,
        "DELETE",
        &format!("/api/v1/devices/{}", id(&other)),
        Some(token(&bob)),
        Value::Null,
    )
    .await;
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/devices",
            Some(token(&alice)),
            Value::Null
        )
        .await
        .1
        .as_array()
        .unwrap()
        .len(),
        2
    );
}
fn id(value: &Value) -> &str {
    value["device"]["id"].as_str().unwrap()
}

async fn device(app: &Router, owner_token: &str, key_seed: u8) -> Value {
    let key = x25519_dalek::x25519([key_seed; 32], x25519_dalek::X25519_BASEPOINT_BYTES);
    let key: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let (status, body) = request(
        app,
        "POST",
        "/api/v1/devices",
        Some(owner_token),
        json!({"name":format!("device-{key_seed}"),"public_key":key}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    body
}

async fn map(app: &Router, device: &Value) -> Value {
    let (status, body) = request(
        app,
        "GET",
        "/api/v1/network-map",
        Some(token(device)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body
}

fn tcp_permissions(source: &Value, ports: &[u16]) -> Value {
    json!({(source["device"]["public_key"].as_str().unwrap()): {"tcp": ports}})
}

async fn publish(
    app: &Router,
    target: &Value,
    base_revision: u64,
    permissions: Value,
) -> (StatusCode, Value) {
    request(
        app,
        "PUT",
        "/api/v1/device/policy",
        Some(token(target)),
        json!({"base_revision":base_revision,"permissions":permissions}),
    )
    .await
}

fn poll_uri(map: &Value, seconds: u64) -> String {
    format!(
        "/api/v1/network-map?after={}&generation={}&wait_seconds={seconds}",
        map["revision"],
        map["generation"].as_str().unwrap()
    )
}

async fn pending_poll(
    app: &Router,
    device: &Value,
    snapshot: &Value,
) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let app = app.clone();
    let credential = token(device).to_owned();
    let uri = poll_uri(snapshot, 25);
    let mut task =
        tokio::spawn(
            async move { request(&app, "GET", &uri, Some(&credential), Value::Null).await },
        );
    assert!(
        timeout(Duration::from_millis(80), &mut task).await.is_err(),
        "unchanged map must wait"
    );
    task
}

#[tokio::test]
async fn live_service_inventory_is_scoped_to_its_device_and_updates_waiting_maps() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let owner = user(&app, "service-owner").await;
    let sender = device(&app, token(&owner), 101).await;
    let receiver = device(&app, token(&owner), 102).await;
    let unrelated = device(&app, token(&owner), 103).await;
    assert_eq!(
        publish(&app, &sender, 0, tcp_permissions(&receiver, &[443]))
            .await
            .0,
        StatusCode::OK
    );
    let previous = map(&app, &receiver).await;
    assert!(previous["peers"][0]["services"].is_null());

    let endpoint = "/api/v1/device/services";
    let inventory = json!({"future-service":9443,"files":32223});
    assert_eq!(
        request(
            &app,
            "PUT",
            endpoint,
            Some(token(&owner)),
            inventory.clone()
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            "PUT",
            endpoint,
            Some(token(&sender)),
            json!({"files":0})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let poll = pending_poll(&app, &receiver, &previous).await;
    assert_eq!(
        request(
            &app,
            "PUT",
            endpoint,
            Some(token(&sender)),
            inventory.clone()
        )
        .await
        .0,
        StatusCode::OK
    );
    let (status, current) = timeout(Duration::from_secs(2), poll)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current["peers"][0]["device"]["id"], id(&sender));
    assert_eq!(current["peers"][0]["services"]["ports"], inventory);
    assert!(
        map(&app, &unrelated).await["peers"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    assert_eq!(
        request(&app, "PUT", endpoint, Some(token(&sender)), inventory)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(map(&app, &receiver).await["revision"], current["revision"]);
    assert_eq!(
        request(&app, "PUT", endpoint, Some(token(&sender)), json!({}))
            .await
            .0,
        StatusCode::OK
    );
    assert!(map(&app, &receiver).await["peers"][0]["services"].is_null());
}

#[tokio::test]
async fn bootstrap_admin_is_persistent_and_has_no_access_to_foreign_devices() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let admin = fixture.admin_token();
    let (status, initial_admin) =
        request(&app, "GET", "/api/v1/me", Some(&admin), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial_admin["name"], "admin");
    assert_eq!(initial_admin["is_admin"], true);
    let (status, _) = request(&app, "POST", "/api/v1/users", None, json!({"name":"ADMIN"})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let alice = user(&app, "alice").await;
    assert_eq!(alice["user"]["is_admin"], false);
    let alice_device = device(&app, token(&alice), 1).await;
    let admin_device = device(&app, &admin, 2).await;
    assert!(
        map(&app, &admin_device).await["peers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (status, _) = request(
        &app,
        "DELETE",
        &format!("/api/v1/devices/{}", id(&alice_device)),
        Some(&admin),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let before = map(&app, &alice_device).await;
    assert!(
        Coordinator::open(fixture.config.clone()).await.is_err(),
        "state directory must have a single writer"
    );
    drop(app);
    drop(coordinator);
    let reopened = fixture.open().await;
    assert_eq!(fixture.admin_token(), admin);
    let app = reopened.test_router();
    let (_, restored_admin) = request(&app, "GET", "/api/v1/me", Some(&admin), Value::Null).await;
    assert_eq!(initial_admin, restored_admin);
    let after = map(&app, &alice_device).await;
    for field in [
        "network_id",
        "generation",
        "revision",
        "device",
        "policy",
        "peers",
    ] {
        assert_eq!(before[field], after[field], "persistent field {field}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&fixture.config.state_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        for path in ["admin.token", "network.sqlite3"] {
            assert_eq!(
                fs::metadata(fixture.config.state_dir.join(path))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
}

#[tokio::test]
async fn permissions_are_explicit_per_source_and_destination_without_owner_inheritance() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let a1 = device(&app, token(&alice), 3).await;
    let a2 = device(&app, token(&alice), 4).await;
    let server = device(&app, token(&bob), 5).await;
    let phone = device(&app, token(&bob), 6).await;
    for d in [&a1, &a2, &server, &phone] {
        assert!(map(&app, d).await["peers"].as_array().unwrap().is_empty());
    }
    let (status, policy) = publish(&app, &server, 0, tcp_permissions(&a1, &[443, 80, 80])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(policy["revision"], 1);
    let key = a1["device"]["public_key"].as_str().unwrap();
    assert_eq!(policy["permissions"][key]["tcp"], json!([80, 443]));
    let a_map = map(&app, &a1).await;
    assert_eq!(a_map["protocol_version"], 3);
    assert_eq!(a_map["peers"].as_array().unwrap().len(), 1);
    assert_eq!(a_map["peers"][0]["device"]["id"], id(&server));
    assert_eq!(a_map["peers"][0]["incoming"]["tcp"], json!([]));
    assert_eq!(a_map["peers"][0]["outgoing"]["tcp"], json!([80, 443]));
    assert!(a_map["peers"][0].get("allow_same_owner").is_none());
    let b_map = map(&app, &server).await;
    assert_eq!(b_map["peers"].as_array().unwrap().len(), 1);
    assert_eq!(b_map["peers"][0]["device"]["id"], id(&a1));
    assert_eq!(b_map["peers"][0]["incoming"]["tcp"], json!([80, 443]));
    assert_eq!(b_map["peers"][0]["outgoing"]["tcp"], json!([]));
    assert!(map(&app, &a2).await["peers"].as_array().unwrap().is_empty());
    assert!(
        map(&app, &phone).await["peers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let a3 = device(&app, token(&alice), 7).await;
    assert!(map(&app, &a3).await["peers"].as_array().unwrap().is_empty());
    assert_eq!(
        map(&app, &server).await["peers"].as_array().unwrap().len(),
        1
    );

    // A UI bulk action is a snapshot of concrete keys; ports can differ for each key.
    let mut copied = tcp_permissions(&a1, &[80, 443]);
    copied
        .as_object_mut()
        .unwrap()
        .extend(tcp_permissions(&a2, &[22]).as_object().unwrap().clone());
    assert_eq!(
        publish(&app, &server, 1, copied.clone()).await.0,
        StatusCode::OK
    );
    let b_map = map(&app, &server).await;
    assert_eq!(b_map["peers"].as_array().unwrap().len(), 2);
    assert_eq!(
        map(&app, &a2).await["peers"][0]["outgoing"]["tcp"],
        json!([22])
    );
    assert!(map(&app, &a3).await["peers"].as_array().unwrap().is_empty());
    let unchanged = publish(&app, &server, 2, copied).await;
    assert_eq!(unchanged.1["revision"], 2);
    assert_eq!(map(&app, &server).await["revision"], b_map["revision"]);
    assert_eq!(
        publish(&app, &server, 1, json!({})).await.0,
        StatusCode::CONFLICT
    );
    let poll = pending_poll(&app, &a1, &map(&app, &a1).await).await;
    assert_eq!(
        publish(&app, &server, 2, tcp_permissions(&a2, &[22]))
            .await
            .0,
        StatusCode::OK
    );
    let (status, withdrawn) = timeout(Duration::from_secs(2), poll)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(withdrawn["peers"].as_array().unwrap().is_empty());
    assert_eq!(
        map(&app, &a2).await["peers"][0]["outgoing"]["tcp"],
        json!([22])
    );
    assert_eq!(
        request(
            &app,
            "DELETE",
            &format!("/api/v1/devices/{}", id(&a2)),
            Some(token(&alice)),
            Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert!(
        map(&app, &server).await["peers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn long_poll_observes_updates_revocation_and_cancellation() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let a1 = device(&app, token(&alice), 8).await;
    let a2 = device(&app, token(&alice), 9).await;
    assert_eq!(
        publish(&app, &a2, 0, tcp_permissions(&a1, &[22])).await.0,
        StatusCode::OK
    );
    let current = map(&app, &a1).await;
    let poll = pending_poll(&app, &a1, &current).await;
    let (status, _) = request(
        &app,
        "PUT",
        "/api/v1/device/endpoints",
        Some(token(&a2)),
        json!({"endpoints":["198.51.100.1:51820"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, updated) = timeout(Duration::from_secs(2), poll)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(updated["revision"].as_u64().unwrap() > current["revision"].as_u64().unwrap());
    assert_eq!(
        updated["peers"][0]["device"]["endpoints"][0],
        "198.51.100.1:51820"
    );
    let poll = pending_poll(&app, &a1, &updated).await;
    let (status, _) = request(
        &app,
        "GET",
        &poll_uri(&updated, 25),
        Some(token(&a1)),
        Value::Null,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "one pending poll per token"
    );
    poll.abort();
    let _ = poll.await;
    let poll = pending_poll(&app, &a1, &updated).await;
    let (status, _) = request(
        &app,
        "DELETE",
        &format!("/api/v1/devices/{}", id(&a1)),
        Some(token(&alice)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = timeout(Duration::from_secs(2), poll)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(map(&app, &a2).await["peers"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn unchanged_map_renews_lease_and_wrong_cursor_resynchronizes() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let a = device(&app, token(&alice), 10).await;
    let before = map(&app, &a).await;
    let (status, after) = timeout(
        Duration::from_secs(3),
        request(
            &app,
            "GET",
            &poll_uri(&before, 1),
            Some(token(&a)),
            Value::Null,
        ),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before["revision"], after["revision"]);
    assert!(after["expires_at"].as_u64().unwrap() > before["expires_at"].as_u64().unwrap());
    for uri in [
        "/api/v1/network-map?after=999999&generation=other",
        "/api/v1/network-map?after=0",
    ] {
        let (status, snapshot) = timeout(
            Duration::from_millis(500),
            request(&app, "GET", uri, Some(token(&a)), Value::Null),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(snapshot["revision"], after["revision"]);
    }
}

#[tokio::test]
async fn authentication_and_validation_do_not_allow_foreign_mutations() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let a = device(&app, token(&alice), 11).await;
    let b = device(&app, token(&bob), 12).await;
    let before = map(&app, &a).await;
    let cases = [
        (
            "GET",
            "/api/v1/me".to_owned(),
            Some(token(&a)),
            Value::Null,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "GET",
            "/api/v1/network-map".to_owned(),
            Some(token(&alice)),
            Value::Null,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "PUT",
            "/api/v1/device/policy".to_owned(),
            Some(token(&alice)),
            json!({"base_revision":0,"permissions":{}}),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "DELETE",
            format!("/api/v1/devices/{}", id(&b)),
            Some(token(&alice)),
            Value::Null,
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            format!("/api/v1/devices/{}/token", id(&b)),
            Some(token(&alice)),
            Value::Null,
            StatusCode::NOT_FOUND,
        ),
        (
            "PUT",
            "/api/v1/device/endpoints".to_owned(),
            Some(token(&a)),
            json!({"endpoints":["0.0.0.0:0"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "PUT",
            "/api/v1/device/policy".to_owned(),
            Some(token(&a)),
            json!({"base_revision":0,"permissions":tcp_permissions(&b, &[0])}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "PUT",
            "/api/v1/device/policy".to_owned(),
            Some(token(&a)),
            json!({"base_revision":0,"permissions":{"unknown":{"tcp":[80]}}}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/v1/devices".to_owned(),
            Some(token(&alice)),
            json!({"name":"forged","public_key":a["device"]["public_key"],"owner_user_id":bob["user"]["id"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "POST",
            "/api/v1/users".to_owned(),
            None,
            json!({"name":"evil","is_admin":true}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "GET",
            "/api/v1/me".to_owned(),
            None,
            Value::Null,
            StatusCode::UNAUTHORIZED,
        ),
    ];
    for (method, uri, credential, body, expected) in cases {
        let (status, _) = request(&app, method, &uri, credential, body).await;
        assert_eq!(status, expected, "{method} {uri}");
    }
    for key in ["00".repeat(32), "ff".repeat(32), "not-a-key".into()] {
        let (status, _) = request(
            &app,
            "POST",
            "/api/v1/devices",
            Some(token(&alice)),
            json!({"name":"invalid","public_key":key}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/devices",
        Some(token(&alice)),
        json!({"name":"duplicate","public_key":a["device"]["public_key"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = request(
        &app,
        "POST",
        "/api/v1/users",
        None,
        json!({"name":"x".repeat(65536)}),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(before["revision"], map(&app, &a).await["revision"]);
    let (status, found) = request(
        &app,
        "GET",
        "/api/v1/users?name=BOB",
        Some(token(&alice)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(found["id"], bob["user"]["id"]);
}

#[tokio::test]
async fn token_rotation_invalidates_waiters_and_preserves_device_identity() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let a = device(&app, token(&alice), 13).await;
    let current = map(&app, &a).await;
    let poll = pending_poll(&app, &a, &current).await;
    let (status, new_token) = request(
        &app,
        "POST",
        &format!("/api/v1/devices/{}/token", id(&a)),
        Some(token(&alice)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        timeout(Duration::from_secs(2), poll)
            .await
            .unwrap()
            .unwrap()
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "GET", "/api/v1/device", Some(token(&a)), Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, restored) = request(
        &app,
        "GET",
        "/api/v1/device",
        Some(token(&new_token)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(restored, a["device"]);
}

#[tokio::test]
async fn pool_exhaustion_rolls_back_and_configuration_changes_are_rejected() {
    let mut fixture = Fixture::new();
    fixture.config.ipv4_network = "10.77.0.0/30".parse().unwrap();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let a = device(&app, token(&alice), 14).await;
    let b = device(&app, token(&alice), 15).await;
    assert_ne!(a["device"]["ipv4"], b["device"]["ipv4"]);
    assert_ne!(a["device"]["ipv6"], b["device"]["ipv6"]);
    let before = map(&app, &a).await;
    let key = x25519_dalek::x25519([16; 32], x25519_dalek::X25519_BASEPOINT_BYTES);
    let key: String = key.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/devices",
            Some(token(&alice)),
            json!({"name":"overflow","public_key":key})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(before["revision"], map(&app, &a).await["revision"]);
    drop(app);
    drop(coordinator);
    fixture.config.ipv4_network = "10.78.0.0/30".parse().unwrap();
    assert!(Coordinator::open(fixture.config.clone()).await.is_err());
    fixture.config.ipv4_network = "10.77.0.0/30".parse().unwrap();
    let coordinator = fixture.open().await;
    let mut expected = a["device"].clone();
    expected["online"] = json!(true);
    assert_eq!(map(&coordinator.test_router(), &a).await["device"], expected);
}

#[tokio::test]
async fn policy_and_revocation_survive_restart_and_missing_admin_secret_is_not_replaced() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let a = device(&app, token(&alice), 17).await;
    let b = device(&app, token(&bob), 18).await;
    request(
        &app,
        "PUT",
        "/api/v1/device/policy",
        Some(token(&b)),
        json!({"base_revision":0,"permissions":tcp_permissions(&a, &[22])}),
    )
    .await;
    let before = map(&app, &a).await;
    assert_eq!(before["peers"].as_array().unwrap().len(), 1);
    drop(app);
    drop(coordinator);
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let after = map(&app, &a).await;
    assert_eq!(before["peers"], after["peers"]);
    assert_eq!(before["revision"], after["revision"]);
    request(
        &app,
        "DELETE",
        &format!("/api/v1/devices/{}", id(&b)),
        Some(token(&bob)),
        Value::Null,
    )
    .await;
    drop(app);
    drop(coordinator);
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    assert!(map(&app, &a).await["peers"].as_array().unwrap().is_empty());
    assert_eq!(
        request(&app, "GET", "/api/v1/device", Some(token(&b)), Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    drop(app);
    drop(coordinator);
    fs::remove_file(fixture.config.state_dir.join("admin.token")).unwrap();
    assert!(Coordinator::open(fixture.config.clone()).await.is_err());
    assert!(!fixture.config.state_dir.join("admin.token").exists());
}

async fn https_request(
    address: std::net::SocketAddr,
    roots: rustls::RootCertStore,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, Value) {
    https_authorized_request(address, roots, method, path, body, None).await
}

async fn https_authorized_request(
    address: std::net::SocketAddr,
    roots: rustls::RootCertStore,
    method: &str,
    path: &str,
    body: &str,
    credential: Option<&str>,
) -> (u16, Value) {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let stream = TcpStream::connect(address).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            stream,
        )
        .await
        .unwrap();
    let authorization = credential
        .map(|value| format!("Authorization: Bearer {value}\r\n"))
        .unwrap_or_default();
    tls.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n{authorization}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    let mut reader = BufReader::new(tls);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let status = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut length = None;
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = Some(value.trim().parse::<usize>().unwrap());
        }
    }
    let mut bytes = vec![0; length.unwrap()];
    reader.read_exact(&mut bytes).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn real_https_validates_certificate_serves_api_and_rejects_plaintext() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let handle = axum_server::Handle::new();
    let server = tokio::spawn(coordinator.serve(handle.clone()));
    let address = match timeout(Duration::from_secs(3), handle.listening())
        .await
        .unwrap()
    {
        Some(address) => address,
        None => panic!("HTTPS listener failed: {:?}", server.await.unwrap()),
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(fixture.certificate.clone()).unwrap();
    let (status, health) = timeout(
        Duration::from_secs(3),
        https_request(address, roots.clone(), "GET", "/health", ""),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(health["status"], "ok");
    let (status, user) = https_request(
        address,
        roots,
        "POST",
        "/api/v1/users",
        r#"{"name":"alice"}"#,
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(user["user"]["is_admin"], false);
    let untrusted = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let stream = TcpStream::connect(address).await.unwrap();
    assert!(
        tokio_rustls::TlsConnector::from(Arc::new(untrusted))
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                stream
            )
            .await
            .is_err()
    );
    let mut plain = TcpStream::connect(address).await.unwrap();
    plain
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut reply = [0; 8];
    if let Ok(Ok(length)) = timeout(Duration::from_secs(1), plain.read(&mut reply)).await {
        assert!(!reply[..length].starts_with(b"HTTP/"));
    }
    handle.graceful_shutdown(Some(Duration::from_secs(1)));
    timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[test]
fn configuration_requires_tls_and_resolves_relative_paths() {
    let fixture = Fixture::new();
    let path = fixture.directory.path().join("coordinator.json");
    fs::write(&path, r#"{"listen":"127.0.0.1:8443","state_dir":"state","tls":{"cert_file":"cert.pem","key_file":"key.pem"}}"#).unwrap();
    let config = Config::load(&path).unwrap();
    assert_eq!(config.state_dir, fixture.config.state_dir);
    assert_eq!(config.tls.cert_file, fixture.config.tls.cert_file);
    fs::write(&path, r#"{"listen":"127.0.0.1:8443","state_dir":"state"}"#).unwrap();
    assert!(Config::load(&path).is_err());
}

#[tokio::test]
async fn peer_permission_validation_is_atomic_and_empty_ports_do_not_grant_access() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let a = device(&app, token(&alice), 30).await;
    let b = device(&app, token(&alice), 31).await;
    let b_key = b["device"]["public_key"].as_str().unwrap();
    let (status, policy) = publish(
        &app,
        &a,
        0,
        json!({(b_key.to_uppercase()):{"tcp":[65535,443,22,443]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(policy["permissions"][b_key]["tcp"], json!([22, 443, 65535]));
    let before = map(&app, &a).await;
    let unknown_key: String = x25519_dalek::x25519([44; 32], x25519_dalek::X25519_BASEPOINT_BYTES)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for invalid in [
        tcp_permissions(&b, &[0]),
        tcp_permissions(&a, &[80]),
        json!({"invalid-key":{"tcp":[80]}}),
        json!({(unknown_key):{"tcp":[80]}}),
        json!({(b_key):{"tcp":[80]}, (b_key.to_uppercase()):{"tcp":[443]}}),
        tcp_permissions(&b, &[80; 1025]),
    ] {
        assert_eq!(
            publish(&app, &a, 1, invalid).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    for invalid_body in [
        json!({"base_revision":1,"rules":[]}),
        json!({"base_revision":1,"permissions":{(b_key):{"tcp":[],"terminal":true}}}),
        json!({"base_revision":1,"permissions":{(b_key):{"tcp":[],"files":true}}}),
        json!({"base_revision":1,"permissions":{(b_key):{"tcp":[80],"udp":[53]}}}),
        json!({"base_revision":1,"permissions":{(b_key):{"tcp":[65536]}}}),
    ] {
        assert_eq!(
            request(
                &app,
                "PUT",
                "/api/v1/device/policy",
                Some(token(&a)),
                invalid_body
            )
            .await
            .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    let unchanged = map(&app, &a).await;
    assert_eq!(before["revision"], unchanged["revision"]);
    assert_eq!(before["policy"], unchanged["policy"]);
    assert_eq!(
        publish(&app, &a, 1, tcp_permissions(&b, &[])).await.1["permissions"],
        json!({})
    );
    assert!(map(&app, &a).await["peers"].as_array().unwrap().is_empty());
    request(
        &app,
        "DELETE",
        &format!("/api/v1/devices/{}", id(&b)),
        Some(token(&alice)),
        Value::Null,
    )
    .await;
    assert_eq!(
        publish(&app, &a, 2, tcp_permissions(&b, &[80])).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn refuses_old_database_without_changing_its_contents() {
    let fixture = Fixture::new();
    drop(fixture.open().await);
    let path = fixture.config.state_dir.join("network.sqlite3");
    rusqlite::Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 8)
        .unwrap();
    let before = fs::read(&path).unwrap();

    let error = Coordinator::open(fixture.config.clone())
        .await
        .err()
        .unwrap();
    assert!(error.contains("unsupported coordinator database schema"));
    assert_eq!(fs::read(path).unwrap(), before);
}

async fn set_endpoints(app: &Router, d: &Value, endpoint: &str) {
    assert_eq!(
        request(
            app,
            "PUT",
            "/api/v1/device/endpoints",
            Some(token(d)),
            json!({"endpoints":[endpoint]})
        )
        .await
        .0,
        StatusCode::OK
    );
}

async fn p2p_pair(app: &Router) -> (Value, Value, Value, Value) {
    let alice = user(app, "alice").await;
    let bob = user(app, "bob").await;
    let a = device(app, token(&alice), 50).await;
    let b = device(app, token(&bob), 51).await;
    set_endpoints(app, &a, "198.51.100.10:51820").await;
    set_endpoints(app, &b, "198.51.100.20:51820").await;
    assert_eq!(
        publish(app, &b, 0, tcp_permissions(&a, &[80, 443])).await.0,
        StatusCode::OK
    );
    (alice, bob, a, b)
}

async fn start_connection(
    app: &Router,
    a: &Value,
    b: &Value,
) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let app = app.clone();
    let credential = token(a).to_owned();
    let target = id(b).to_owned();
    let mut task = tokio::spawn(async move {
        request(
            &app,
            "POST",
            "/api/v1/p2p/requests",
            Some(&credential),
            json!({"peer_device_id":target}),
        )
        .await
    });
    assert!(
        timeout(Duration::from_millis(80), &mut task).await.is_err(),
        "request must wait for the destination agent"
    );
    task
}

async fn incoming(app: &Router, d: &Value) -> Value {
    let (status, body) = request(
        app,
        "GET",
        "/api/v1/p2p/requests?wait_seconds=0",
        Some(token(d)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body
}

async fn respond(app: &Router, d: &Value, offer: &Value, accept: bool) -> (StatusCode, Value) {
    request(
        app,
        "POST",
        &format!(
            "/api/v1/p2p/requests/{}/response",
            offer["request_id"].as_str().unwrap()
        ),
        Some(token(d)),
        json!({"accept":accept}),
    )
    .await
}

#[tokio::test]
async fn p2p_notifies_target_and_waits_for_ack_before_returning_peer_information() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let (_, bob, a, b) = p2p_pair(&app).await;
    let c = device(&app, token(&bob), 52).await;
    let before = map(&app, &a).await;
    let poll_app = app.clone();
    let target_token = token(&b).to_owned();
    let mut poll = tokio::spawn(async move {
        request(
            &poll_app,
            "GET",
            "/api/v1/p2p/requests",
            Some(&target_token),
            Value::Null,
        )
        .await
    });
    assert!(timeout(Duration::from_millis(80), &mut poll).await.is_err());
    let connecting = start_connection(&app, &a, &b).await;
    let (status, offers) = timeout(Duration::from_secs(2), poll)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(offers["requests"].as_array().unwrap().len(), 1);
    let offer = &offers["requests"][0];
    assert_eq!(offer["peer"]["id"], id(&a));
    assert_eq!(offer["peer"]["public_key"], a["device"]["public_key"]);
    assert_eq!(offer["peer"]["endpoints"], json!(["198.51.100.10:51820"]));
    assert_eq!(offer["permissions"]["tcp"], json!([80, 443]));
    assert!(
        !connecting.is_finished(),
        "queueing/delivery alone is not a successful rendezvous"
    );
    assert_eq!(
        respond(&app, &c, offer, true).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        respond(&app, &bob, offer, true).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, confirmed) = respond(&app, &b, offer, true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(confirmed["peer"]["id"], id(&a));
    let (status, ready) = timeout(Duration::from_secs(2), connecting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ready["request_id"], offer["request_id"]);
    assert_eq!(ready["peer"]["id"], id(&b));
    assert_eq!(ready["peer"]["public_key"], b["device"]["public_key"]);
    assert_eq!(ready["peer"]["endpoints"], json!(["198.51.100.20:51820"]));
    assert_eq!(ready["permissions"]["tcp"], json!([80, 443]));
    assert_eq!(ready["network_id"], before["network_id"]);
    assert_eq!(ready["target_policy_revision"], 1);
    assert_eq!(before["revision"], map(&app, &a).await["revision"]);
    assert!(
        map(&app, &a).await["policy"]["permissions"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    assert!(
        incoming(&app, &b).await["requests"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        respond(&app, &b, offer, true).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn p2p_rejects_missing_permissions_candidates_and_forged_identity() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let (alice, _, a, b) = p2p_pair(&app).await;
    for (credential, target, status) in [
        (token(&alice), id(&b), StatusCode::UNAUTHORIZED),
        (token(&a), id(&a), StatusCode::BAD_REQUEST),
        (token(&b), id(&a), StatusCode::FORBIDDEN),
        (token(&a), "unknown", StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            request(
                &app,
                "POST",
                "/api/v1/p2p/requests",
                Some(credential),
                json!({"peer_device_id":target})
            )
            .await
            .0,
            status
        );
    }
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/p2p/requests",
            Some(token(&a)),
            json!({"peer_device_id":id(&b),"source_device_id":id(&b)})
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    request(
        &app,
        "PUT",
        "/api/v1/device/endpoints",
        Some(token(&a)),
        json!({"endpoints":[]}),
    )
    .await;
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/p2p/requests",
            Some(token(&a)),
            json!({"peer_device_id":id(&b)})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    set_endpoints(&app, &a, "198.51.100.10:51820").await;
    request(
        &app,
        "PUT",
        "/api/v1/device/endpoints",
        Some(token(&b)),
        json!({"endpoints":[]}),
    )
    .await;
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/p2p/requests",
            Some(token(&a)),
            json!({"peer_device_id":id(&b)})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    set_endpoints(&app, &b, "198.51.100.20:51820").await;
    assert_eq!(publish(&app, &b, 1, json!({})).await.0, StatusCode::OK);
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/p2p/requests",
            Some(token(&a)),
            json!({"peer_device_id":id(&b)})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert!(
        incoming(&app, &b).await["requests"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn p2p_decline_redelivery_and_cancellation_release_pending_requests() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let (_, _, a, b) = p2p_pair(&app).await;
    let task = start_connection(&app, &a, &b).await;
    let offers = incoming(&app, &b).await;
    assert_eq!(
        incoming(&app, &b).await,
        offers,
        "unacknowledged offers are redelivered"
    );
    assert_eq!(
        respond(&app, &b, &offers["requests"][0], false).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .0,
        StatusCode::FORBIDDEN
    );
    let task = start_connection(&app, &a, &b).await;
    let offer = incoming(&app, &b).await["requests"][0].clone();
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/p2p/requests",
            Some(token(&a)),
            json!({"peer_device_id":id(&b)})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    task.abort();
    let _ = task.await;
    assert!(
        incoming(&app, &b).await["requests"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        respond(&app, &b, &offer, true).await.0,
        StatusCode::NOT_FOUND
    );
    let task = start_connection(&app, &a, &b).await;
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn p2p_uses_fresh_candidates_when_delivering_and_acknowledging() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let (_, _, a, b) = p2p_pair(&app).await;
    let task = start_connection(&app, &a, &b).await;
    set_endpoints(&app, &a, "198.51.100.11:51821").await;
    let offers = incoming(&app, &b).await;
    assert_eq!(
        offers["requests"][0]["peer"]["endpoints"],
        json!(["198.51.100.11:51821"])
    );
    set_endpoints(&app, &a, "198.51.100.12:51822").await;
    set_endpoints(&app, &b, "198.51.100.21:51823").await;
    let (status, confirmed) = respond(&app, &b, &offers["requests"][0], true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        confirmed["peer"]["endpoints"],
        json!(["198.51.100.12:51822"])
    );
    let (status, ready) = timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ready["peer"]["endpoints"], json!(["198.51.100.21:51823"]));
}

#[tokio::test]
async fn p2p_inflight_request_is_cancelled_when_access_or_identity_is_revoked() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let (alice, bob, a, b) = p2p_pair(&app).await;
    let task = start_connection(&app, &a, &b).await;
    let offer = incoming(&app, &b).await["requests"][0].clone();
    assert_eq!(publish(&app, &b, 1, json!({})).await.0, StatusCode::OK);
    assert_eq!(
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        respond(&app, &b, &offer, true).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        publish(&app, &b, 2, tcp_permissions(&a, &[443])).await.0,
        StatusCode::OK
    );
    let task = start_connection(&app, &a, &b).await;
    let (status, new_credential) = request(
        &app,
        "POST",
        &format!("/api/v1/devices/{}/token", id(&a)),
        Some(token(&alice)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .0,
        StatusCode::UNAUTHORIZED
    );
    let new_a = json!({"device":a["device"],"access_token":new_credential["access_token"]});
    let task = start_connection(&app, &new_a, &b).await;
    assert_eq!(
        request(
            &app,
            "DELETE",
            &format!("/api/v1/devices/{}", id(&b)),
            Some(token(&bob)),
            Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn p2p_incoming_poll_reauthenticates_and_limits_duplicate_waiters() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let (_, bob, _, b) = p2p_pair(&app).await;
    let poll_app = app.clone();
    let target_token = token(&b).to_owned();
    let mut poll = tokio::spawn(async move {
        request(
            &poll_app,
            "GET",
            "/api/v1/p2p/requests",
            Some(&target_token),
            Value::Null,
        )
        .await
    });
    assert!(timeout(Duration::from_millis(80), &mut poll).await.is_err());
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/p2p/requests",
            Some(token(&b)),
            Value::Null
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (status, new_token) = request(
        &app,
        "POST",
        &format!("/api/v1/devices/{}/token", id(&b)),
        Some(token(&bob)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        timeout(Duration::from_secs(2), poll)
            .await
            .unwrap()
            .unwrap()
            .0,
        StatusCode::UNAUTHORIZED
    );
    let new_b = json!({"device":b["device"],"access_token":new_token["access_token"]});
    assert!(
        incoming(&app, &new_b).await["requests"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/p2p/requests?wait_seconds=26",
            Some(token(&new_b)),
            Value::Null
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn p2p_pending_request_capacity_is_bounded_per_source() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let (alice, _, a, b) = p2p_pair(&app).await;
    let mut targets = vec![b];
    for seed in 53..57 {
        let d = device(&app, token(&alice), seed).await;
        set_endpoints(&app, &d, "198.51.100.30:51820").await;
        assert_eq!(
            publish(&app, &d, 0, tcp_permissions(&a, &[443])).await.0,
            StatusCode::OK
        );
        targets.push(d);
    }
    let mut tasks = Vec::new();
    for target in &targets[..4] {
        tasks.push(start_connection(&app, &a, target).await);
    }
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/p2p/requests",
            Some(token(&a)),
            json!({"peer_device_id":id(&targets[4])})
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    assert!(
        incoming(&app, &targets[0]).await["requests"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn p2p_offline_peer_times_out_and_leaves_no_deliverable_signal() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let (_, _, a, b) = p2p_pair(&app).await;
    let (status, body) = timeout(
        Duration::from_secs(12),
        request(
            &app,
            "POST",
            "/api/v1/p2p/requests",
            Some(token(&a)),
            json!({"peer_device_id":id(&b)}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert!(body["error"].as_str().unwrap().contains("expired"));
    assert!(
        incoming(&app, &b).await["requests"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn real_https_p2p_request_delivery_and_response() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let (_, _, a, b) = p2p_pair(&app).await;
    let handle = axum_server::Handle::new();
    let server = tokio::spawn(coordinator.serve(handle.clone()));
    let address = timeout(Duration::from_secs(3), handle.listening())
        .await
        .unwrap()
        .expect("HTTPS listener");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(fixture.certificate.clone()).unwrap();
    let source_roots = roots.clone();
    let source_token = token(&a).to_owned();
    let target_id = id(&b).to_owned();
    let task = tokio::spawn(async move {
        https_authorized_request(
            address,
            source_roots,
            "POST",
            "/api/v1/p2p/requests",
            &json!({"peer_device_id":target_id}).to_string(),
            Some(&source_token),
        )
        .await
    });
    let (status, offers) = timeout(
        Duration::from_secs(3),
        https_authorized_request(
            address,
            roots.clone(),
            "GET",
            "/api/v1/p2p/requests",
            "",
            Some(token(&b)),
        ),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        offers["requests"][0]["peer"]["public_key"],
        a["device"]["public_key"]
    );
    assert!(!task.is_finished());
    let uri = format!(
        "/api/v1/p2p/requests/{}/response",
        offers["requests"][0]["request_id"].as_str().unwrap()
    );
    let (status, confirmed) = https_authorized_request(
        address,
        roots,
        "POST",
        &uri,
        r#"{"accept":true}"#,
        Some(token(&b)),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(confirmed["peer"]["id"], id(&a));
    let (status, ready) = timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(ready["peer"]["public_key"], b["device"]["public_key"]);
    assert_eq!(ready["request_id"], offers["requests"][0]["request_id"]);
    handle.graceful_shutdown(Some(Duration::from_secs(1)));
    timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn auth_extractor_rejects_ambiguous_headers_and_poll_bounds_are_shared() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let a = device(&app, token(&alice), 60).await;
    for authorization in [
        "Bearer invalid".to_owned(),
        format!("Basic {}", token(&alice)),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/me")
                    .header("authorization", authorization)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/me")
                .header("authorization", format!("Bearer {}", token(&alice)))
                .header("authorization", format!("Bearer {}", token(&alice)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    for route in ["network-map", "p2p/requests"] {
        assert_eq!(
            request(
                &app,
                "GET",
                &format!("/api/v1/{route}?wait_seconds=26"),
                Some(token(&a)),
                Value::Null
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        let (status, _) = timeout(
            Duration::from_secs(1),
            request(
                &app,
                "GET",
                &format!("/api/v1/{route}?wait_seconds=0"),
                Some(token(&a)),
                Value::Null,
            ),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK);
    }
}

#[tokio::test]
async fn map_uses_configured_lease_and_preserves_current_permissions_after_restart() {
    let mut fixture = Fixture::new();
    fixture.config.lease_seconds = 30;
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let alice = user(&app, "alice").await;
    let a = device(&app, token(&alice), 61).await;
    let b = device(&app, token(&alice), 62).await;
    assert_eq!(
        publish(&app, &b, 0, tcp_permissions(&a, &[443])).await.0,
        StatusCode::OK
    );
    let before = map(&app, &a).await;
    assert_eq!(
        before["expires_at"].as_u64().unwrap() - before["generated_at"].as_u64().unwrap(),
        30
    );
    drop(app);
    drop(coordinator);
    let coordinator = fixture.open().await;
    let after = map(&coordinator.test_router(), &a).await;
    for field in ["device", "peers", "policy", "generation", "revision"] {
        assert_eq!(before[field], after[field], "restart preserves {field}");
    }
}

#[tokio::test]
async fn integrated_stun_is_advertised_over_https_and_stops_with_coordinator() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let stun_address = coordinator.stun_addr().unwrap();
    let app = coordinator.test_router();
    let device = device(&app, &fixture.admin_token(), 42).await;
    drop(app);
    let handle = axum_server::Handle::new();
    let task = tokio::spawn(coordinator.serve(handle.clone()));
    let address = timeout(Duration::from_secs(2), handle.listening())
        .await
        .unwrap()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(fixture.certificate.clone()).unwrap();
    let (status, map) = https_authorized_request(
        address,
        roots,
        "GET",
        "/api/v1/network-map?wait_seconds=0",
        "",
        Some(token(&device)),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(map["stun"]["port"], stun_address.port());
    assert_eq!(map["stun"]["endpoints"], json!([]));
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = [
        0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];
    client.send_to(&request, stun_address).await.unwrap();
    let mut buffer = [0; 512];
    let (length, source) = timeout(Duration::from_secs(1), client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source, stun_address);
    assert_eq!(length, 32);
    assert_eq!(&buffer[8..20], &request[8..]);
    assert_eq!(
        u16::from_be_bytes(buffer[26..28].try_into().unwrap()) ^ 0x2112,
        client.local_addr().unwrap().port()
    );
    handle.graceful_shutdown(Some(Duration::from_secs(1)));
    timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(tokio::net::UdpSocket::bind(stun_address).await.is_ok());
}

#[tokio::test]
async fn stun_bind_failure_precedes_state_creation_and_disabled_service_has_no_descriptor() {
    let mut fixture = Fixture::new();
    let occupied = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    fixture.config.stun.listen = Some(occupied.local_addr().unwrap());
    let result = Coordinator::open(fixture.config.clone()).await;
    assert!(result.err().unwrap().contains("STUN UDP"));
    assert!(!fixture.config.state_dir.exists());
    fixture.config.stun.enabled = false;
    fixture.config.stun.listen = None;
    let coordinator = fixture.open().await;
    assert!(coordinator.stun_addr().is_none());
    let app = coordinator.test_router();
    let device = device(&app, &fixture.admin_token(), 43).await;
    assert!(map(&app, &device).await["stun"].is_null());
}

#[tokio::test]
async fn stun_external_endpoints_are_validated_and_published() {
    let mut fixture = Fixture::new();
    fixture.config.stun.endpoints = vec!["198.51.100.7:3478".parse().unwrap()];
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let device = device(&app, &fixture.admin_token(), 44).await;
    assert_eq!(
        map(&app, &device).await["stun"]["endpoints"],
        json!(["198.51.100.7:3478"])
    );
    for endpoint in ["0.0.0.0:3478", "224.0.0.1:3478", "192.0.2.1:0"] {
        fixture.config.stun.endpoints = vec![endpoint.parse().unwrap()];
        assert!(fixture.config.validate().is_err());
    }
    fixture.config.stun.endpoints = vec![];
    fixture.config.stun.enabled = false;
    fixture.config.stun.listen = Some("0.0.0.0:3478".parse().unwrap());
    assert!(fixture.config.validate().is_err());
}

#[tokio::test]
async fn retryable_registration_and_enrollment_preserve_identity_and_credentials() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let user_secret = format!("usr_{}", "a".repeat(64));
    let (status, first) = request(
        &app,
        "POST",
        "/api/v1/registration",
        Some(&user_secret),
        json!({"name":"Лена"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, second) = request(
        &app,
        "POST",
        "/api/v1/registration",
        Some(&user_secret),
        json!({"name":"Лена"}),
    )
    .await;
    assert_eq!(first, second);
    assert_eq!(token(&first), user_secret);
    let key = x25519_dalek::x25519([19; 32], x25519_dalek::X25519_BASEPOINT_BYTES);
    let key: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let device_secret = format!("dev_{}", "b".repeat(64));
    let body =
        json!({"device":{"name":"device-test","public_key":key},"access_token":device_secret});
    let (status, a) = request(
        &app,
        "POST",
        "/api/v1/enrollment",
        Some(&user_secret),
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, b) = request(
        &app,
        "POST",
        "/api/v1/enrollment",
        Some(&user_secret),
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(a, b);
    let other = user(&app, "Другой").await;
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/enrollment",
            Some(token(&other)),
            body
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/devices",
            Some(&user_secret),
            Value::Null
        )
        .await
        .1
        .as_array()
        .unwrap()
        .len(),
        1
    );
    let (_, me) = request(&app, "GET", "/api/v1/me", Some(&user_secret), Value::Null).await;
    assert_eq!(me, first["user"]);
}

#[tokio::test]
async fn owner_policy_requires_target_ack_and_detects_conflicts_and_foreign_mutations() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let owner = user(&app, "Owner").await;
    let other = user(&app, "Other").await;
    let a = device(&app, token(&owner), 41).await;
    let b = device(&app, token(&owner), 42).await;
    let source = a["device"]["public_key"].as_str().unwrap();
    let uri = format!("/api/v1/devices/{}/policy", id(&b));
    let body = json!({"base_revision":0,"permissions":{source:{"tcp":[443,8080]}}});
    assert_eq!(
        request(&app, "PUT", &uri, Some(token(&other)), body.clone())
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "PUT", &uri, Some(token(&a)), body.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, pending) = request(&app, "PUT", &uri, Some(token(&owner)), body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pending["revision"], 1);
    assert_eq!(pending["applied_revision"], 0);
    assert_eq!(
        request(&app, "PUT", &uri, Some(token(&owner)), body.clone())
            .await
            .0,
        StatusCode::CONFLICT
    );
    let (_, map) = request(
        &app,
        "GET",
        "/api/v1/network-map",
        Some(token(&a)),
        Value::Null,
    )
    .await;
    assert!(map["peers"].as_array().unwrap().is_empty());
    assert_eq!(
        request(&app, "PUT", "/api/v1/device/policy", Some(token(&b)), body)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/device/policy-ack",
            Some(token(&b)),
            json!({"revision":0})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, applied) = request(
        &app,
        "POST",
        "/api/v1/device/policy-ack",
        Some(token(&b)),
        json!({"revision":1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(applied["applied_revision"], 1);
    let (_, map) = request(
        &app,
        "GET",
        "/api/v1/network-map",
        Some(token(&a)),
        Value::Null,
    )
    .await;
    assert_eq!(map["peers"][0]["outgoing"]["tcp"], json!([443, 8080]));
    let (_, revoke) = request(
        &app,
        "PUT",
        &uri,
        Some(token(&owner)),
        json!({"base_revision":1,"permissions":{}}),
    )
    .await;
    assert_eq!(revoke["revision"], 2);
    assert_eq!(revoke["applied_revision"], 1);
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/device/policy-ack",
            Some(token(&b)),
            json!({"revision":1})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    request(
        &app,
        "POST",
        "/api/v1/device/policy-ack",
        Some(token(&b)),
        json!({"revision":2}),
    )
    .await;
    let (_, map) = request(
        &app,
        "GET",
        "/api/v1/network-map",
        Some(token(&a)),
        Value::Null,
    )
    .await;
    assert!(map["peers"].as_array().unwrap().is_empty());
    let rename = format!("/api/v1/devices/{}/name", id(&b));
    assert_eq!(
        request(
            &app,
            "PUT",
            &rename,
            Some(token(&other)),
            json!({"name":"forged"})
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            &app,
            "PUT",
            &rename,
            Some(token(&owner)),
            json!({"name":"Сервер"})
        )
        .await
        .1["name"],
        "Сервер"
    );
}

#[tokio::test]
async fn relay_udp_registration_forwarding_and_policy_commit() {
    use relay_protocol::{Frame, Kind, MAX_DATAGRAM, NONCE, PROBE_BODY, Sender, Session};
    use tokio::net::UdpSocket;

    struct Agent {
        socket: UdpSocket,
        relay: std::net::SocketAddr,
        session: Session,
        sender: Sender,
    }

    impl Agent {
        fn frame(&mut self, kind: Kind, body: &[&[u8]]) -> Vec<u8> {
            self.sender
                .frame(
                    &self.session.uplink,
                    self.session.id,
                    kind,
                    body,
                    &mut [0; MAX_DATAGRAM],
                )
                .unwrap()
                .to_vec()
        }
        async fn send(&self, bytes: &[u8]) {
            self.socket.send_to(bytes, self.relay).await.unwrap();
        }
        async fn receive(&self) -> Vec<u8> {
            let mut out = vec![0; MAX_DATAGRAM];
            let (len, source) = timeout(Duration::from_secs(2), self.socket.recv_from(&mut out))
                .await
                .expect("relay did not reply")
                .unwrap();
            assert_eq!(source, self.relay);
            out.truncate(len);
            let frame = Frame::parse(&out).unwrap();
            assert!(frame.authenticate(&self.session.downlink));
            assert_eq!(frame.session, self.session.id);
            out
        }
        async fn register(&mut self, kind: Kind) {
            let request = self.frame(kind, &[&[0; NONCE]]);
            self.send(&request).await;
            let response = self.receive().await;
            let challenge = Frame::parse(&response).unwrap();
            assert!(challenge.kind == Kind::Challenge);
            assert!(response.len() <= request.len());
            let mut probe = [0; PROBE_BODY];
            probe[..NONCE].copy_from_slice(challenge.body);
            let request = self.frame(Kind::Confirm, &[&probe]);
            self.send(&request).await;
            let response = self.receive().await;
            let ack = Frame::parse(&response).unwrap();
            assert!(ack.kind == Kind::Registered);
            assert_eq!(ack.body, probe);
        }
        async fn silent(&self) {
            assert!(
                timeout(
                    Duration::from_millis(100),
                    self.socket.recv_from(&mut [0; MAX_DATAGRAM])
                )
                .await
                .is_err()
            );
        }
    }

    async fn agent(app: &Router, device: &Value, relay: std::net::SocketAddr) -> Agent {
        let path = "/api/v1/relay/session";
        assert_eq!(
            request(app, "POST", path, Some(token(device)), Value::Null)
                .await
                .0,
            StatusCode::CONFLICT
        );
        let map = map(app, device).await;
        assert_eq!(map["relay"]["port"], relay.port());
        let (status, session) = request(app, "POST", path, Some(token(device)), Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        let session: Session = serde_json::from_value(session).unwrap();
        assert_ne!(session.uplink, session.downlink);
        assert!(session.valid_for_ms <= 30_000);
        Agent {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            relay,
            session,
            sender: Sender::default(),
        }
    }

    let mut fixture = Fixture::new();
    fixture.config.lease_seconds = 30;
    fixture.config.relay.enabled = true;
    fixture.config.relay.listen = Some("127.0.0.1:0".parse().unwrap());
    let coordinator = fixture.open().await;
    let relay = coordinator.relay_addr().unwrap();
    let app = coordinator.test_router();
    let handle = axum_server::Handle::new();
    let server = tokio::spawn(coordinator.serve(handle.clone()));
    assert!(handle.listening().await.is_some());
    let owner = user(&app, "relay-owner").await;
    assert_eq!(
        request(
            &app,
            "POST",
            "/api/v1/relay/session",
            Some(token(&owner)),
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let a = device(&app, token(&owner), 71).await;
    let b = device(&app, token(&owner), 72).await;
    let a_key =
        portal_net::validate::public_key(a["device"]["public_key"].as_str().unwrap()).unwrap();
    let b_key =
        portal_net::validate::public_key(b["device"]["public_key"].as_str().unwrap()).unwrap();
    let mut wa = agent(&app, &a, relay).await;
    let mut wb = agent(&app, &b, relay).await;
    wa.register(Kind::Register).await;
    wb.register(Kind::Register).await;
    let packet = [17; 32];
    let frame = wa.frame(Kind::Data, &[&b_key, &packet]);
    wa.send(&frame).await;
    wb.silent().await;
    assert_eq!(
        publish(&app, &b, 0, tcp_permissions(&a, &[22])).await.0,
        StatusCode::OK
    );

    let signal = {
        let app = app.clone();
        let credential = token(&a).to_owned();
        let destination = id(&b).to_owned();
        tokio::spawn(async move {
            request(
                &app,
                "POST",
                "/api/v1/p2p/requests",
                Some(&credential),
                json!({"peer_device_id":destination}),
            )
            .await
        })
    };
    let (status, batch) = request(
        &app,
        "GET",
        "/api/v1/p2p/requests",
        Some(token(&b)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let incoming = &batch["requests"][0];
    assert_eq!(incoming["relay_ready"], true);
    assert_eq!(incoming["peer"]["endpoints"], json!([]));
    let path = format!(
        "/api/v1/p2p/requests/{}/response",
        incoming["request_id"].as_str().unwrap()
    );
    assert_eq!(
        request(&app, "POST", &path, Some(token(&b)), json!({"accept":true}))
            .await
            .0,
        StatusCode::OK
    );
    let (status, response) = signal.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["relay_ready"], true);

    let frame = wa.frame(Kind::Data, &[&b_key, &packet]);
    let mut bad_mac = frame.clone();
    *bad_mac.last_mut().unwrap() ^= 1;
    wa.send(&bad_mac).await;
    wb.silent().await;
    wa.send(&frame).await;
    let result = wb.receive().await;
    assert_eq!(
        Frame::parse(&result).unwrap().data(),
        Some((a_key, packet.as_slice()))
    );
    wa.send(&frame).await;
    wb.silent().await;
    let frame = wb.frame(Kind::Data, &[&a_key, &packet]);
    wb.send(&frame).await;
    let result = wa.receive().await;
    assert_eq!(
        Frame::parse(&result).unwrap().data(),
        Some((b_key, packet.as_slice()))
    );

    let spoof = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let frame = wa.frame(Kind::Data, &[&b_key, &packet]);
    spoof.send_to(&frame, relay).await.unwrap();
    wb.silent().await;
    wa.send(&frame).await;
    wb.receive().await;
    wa.socket = spoof;
    wa.register(Kind::Keepalive).await;
    let frame = wa.frame(Kind::Data, &[&b_key, &packet]);
    wa.send(&frame).await;
    wb.receive().await;

    // A grant limited to a service needs a current advertisement. Withdrawing
    // it closes forwarding without changing the registered UDP addresses.
    let permissions =
        json!({(a["device"]["public_key"].as_str().unwrap()): {"tcp":[],"services":["files"]}});
    assert_eq!(publish(&app, &b, 1, permissions).await.0, StatusCode::OK);
    let frame = wa.frame(Kind::Data, &[&b_key, &packet]);
    wa.send(&frame).await;
    wb.silent().await;
    let services = "/api/v1/device/services";
    assert_eq!(
        request(
            &app,
            "PUT",
            services,
            Some(token(&b)),
            json!({"files": 8080})
        )
        .await
        .0,
        StatusCode::OK
    );
    let frame = wa.frame(Kind::Data, &[&b_key, &packet]);
    wa.send(&frame).await;
    wb.receive().await;
    let unknown = wa.frame(Kind::Data, &[&[0; 32], &packet]);
    wa.send(&unknown).await;
    wb.silent().await;
    let max_datagram = [0; PROBE_BODY - 32];
    let mut oversized = wa.frame(Kind::Data, &[&b_key, &max_datagram]);
    oversized.push(0);
    wa.send(&oversized).await;
    wb.silent().await;

    // Keep delivering via the old registration until the new session is bound.
    tokio::time::sleep(Duration::from_secs(2)).await;
    map(&app, &a).await;
    let (status, session) = request(
        &app,
        "POST",
        "/api/v1/relay/session",
        Some(token(&a)),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mut renewed = Agent {
        socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        relay,
        session: serde_json::from_value(session).unwrap(),
        sender: Sender::default(),
    };
    assert_ne!(renewed.session.id, wa.session.id);
    let frame = wb.frame(Kind::Data, &[&a_key, &packet]);
    wb.send(&frame).await;
    wa.receive().await;
    renewed.register(Kind::Register).await;
    let frame = wb.frame(Kind::Data, &[&a_key, &packet]);
    wb.send(&frame).await;
    renewed.receive().await;
    let frame = wa.frame(Kind::Data, &[&b_key, &packet]);
    wa.send(&frame).await;
    wb.receive().await;

    assert_eq!(
        request(&app, "PUT", services, Some(token(&b)), json!({}))
            .await
            .0,
        StatusCode::OK
    );
    let frame = renewed.frame(Kind::Data, &[&b_key, &packet]);
    renewed.send(&frame).await;
    wb.silent().await;
    assert_eq!(publish(&app, &b, 2, json!({})).await.0, StatusCode::OK);
    let frame = wa.frame(Kind::Data, &[&b_key, &packet]);
    wa.send(&frame).await;
    wb.silent().await;
    let path = format!("/api/v1/devices/{}/token", id(&a));
    assert_eq!(
        request(&app, "POST", &path, Some(token(&owner)), Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    let heartbeat = wa.frame(Kind::Keepalive, &[&[0; NONCE]]);
    wa.send(&heartbeat).await;
    wa.silent().await;
    let (_, health) = request(&app, "GET", "/health", None, Value::Null).await;
    assert_eq!(health["relay"]["sessions"], 1);
    assert_eq!(health["relay"]["drops"]["invalid_mac"], 1);
    assert_eq!(health["relay"]["drops"]["replay"], 1);
    assert_eq!(health["relay"]["drops"]["malformed"], 1);
    handle.shutdown();
    server.await.unwrap().unwrap();
    let (_, health) = request(&app, "GET", "/health", None, Value::Null).await;
    assert_eq!(health["relay"]["sessions"], 0);
}

#[tokio::test]
async fn relay_rate_limiting_preserves_https_and_stun() {
    use relay_protocol::{Kind, MAX_DATAGRAM, NONCE, Sender};
    use std::net::UdpSocket;

    let mut fixture = Fixture::new();
    fixture.config.relay.enabled = true;
    fixture.config.relay.listen = Some("127.0.0.1:0".parse().unwrap());
    let coordinator = fixture.open().await;
    let relay = coordinator.relay_addr().unwrap();
    let stun = coordinator.stun_addr().unwrap();
    let handle = axum_server::Handle::new();
    let server = tokio::spawn(coordinator.serve(handle.clone()));
    let https = handle.listening().await.unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(fixture.certificate.clone()).unwrap();
    let (started, waiting) = tokio::sync::oneshot::channel();
    let traffic = tokio::task::spawn_blocking(move || {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut buf = [0; MAX_DATAGRAM];
        let frame = Sender::default()
            .frame(&[0; 32], [0; 16], Kind::Register, &[&[0; NONCE]], &mut buf)
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        for _ in 0..15_000 {
            socket.send_to(frame, relay).unwrap();
        }
        let _ = started.send(());
        while std::time::Instant::now() < deadline {
            socket.send_to(frame, relay).unwrap();
        }
    });
    waiting.await.unwrap();
    assert_eq!(
        timeout(
            Duration::from_secs(2),
            https_request(https, roots.clone(), "GET", "/health", "")
        )
        .await
        .unwrap()
        .0,
        200
    );
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let binding = [
        0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];
    client.send_to(&binding, stun).await.unwrap();
    let mut response = [0; 128];
    let (len, from) = timeout(Duration::from_secs(2), client.recv_from(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, stun);
    assert_eq!(len, 32);
    assert_eq!(response[8..20], binding[8..]);
    traffic.await.unwrap();
    let (_, health) = https_request(https, roots, "GET", "/health", "").await;
    assert_eq!(health["relay"]["sessions"], 0);
    assert!(health["relay"]["drops"]["rate_limited"].as_u64().unwrap() > 0);
    handle.shutdown();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn exit_advertisement_is_published_to_authorized_peers_and_cleared_on_disable() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let owner = user(&app, "exit-owner").await;
    let client = device(&app, token(&owner), 141).await;
    let exit_node = device(&app, token(&owner), 142).await;

    // Grant ONLY `exit` service (no TCP ports, no files/terminal).
    let grant = json!({
        (client["device"]["public_key"].as_str().unwrap()): {
            "tcp": [],
            "services": ["exit"]
        }
    });
    assert_eq!(publish(&app, &exit_node, 0, grant).await.0, StatusCode::OK);

    // Initially no exit advertisement is present.
    let initial = map(&app, &client).await;
    assert_eq!(initial["peers"].as_array().unwrap().len(), 1);
    assert!(initial["peers"][0]["exit"].is_null());
    assert_eq!(initial["peers"][0]["outgoing"]["services"], json!(["exit"]));

    // Reject invalid DNS (loopback).
    assert_eq!(
        request(
            &app,
            "PUT",
            "/api/v1/device/exit",
            Some(token(&exit_node)),
            json!({"ipv4": true, "ipv6": false, "dns": ["127.0.0.1"]})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Publish valid IPv4 exit readiness.
    assert_eq!(
        request(
            &app,
            "PUT",
            "/api/v1/device/exit",
            Some(token(&exit_node)),
            json!({"ipv4": true, "ipv6": false, "dns": ["1.1.1.1", "9.9.9.9"]})
        )
        .await
        .0,
        StatusCode::OK
    );

    let updated = map(&app, &client).await;
    assert!(updated["revision"].as_u64().unwrap() > initial["revision"].as_u64().unwrap());
    let adv = &updated["peers"][0]["exit"];
    assert_eq!(adv["ipv4"], true);
    assert_eq!(adv["ipv6"], false);
    assert_eq!(adv["dns"], json!(["1.1.1.1", "9.9.9.9"]));
    assert!(adv["expires_at"].as_u64().unwrap() > updated["generated_at"].as_u64().unwrap());

    // Disable exit readiness and verify it disappears from the map.
    assert_eq!(
        request(
            &app,
            "PUT",
            "/api/v1/device/exit",
            Some(token(&exit_node)),
            json!({"ipv4": false, "ipv6": false, "dns": []})
        )
        .await
        .0,
        StatusCode::OK
    );
    let cleared = map(&app, &client).await;
    assert!(cleared["peers"][0]["exit"].is_null());
}

#[tokio::test]
async fn device_list_reports_coordinator_presence() {
    let fixture = Fixture::new();
    let coordinator = fixture.open().await;
    let app = coordinator.test_router();
    let owner = user(&app, "alice").await;
    let first = device(&app, token(&owner), 91).await;
    let second = device(&app, token(&owner), 92).await;

    let (status, listed) = request(&app, "GET", "/api/v1/devices", Some(token(&owner)), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let items = listed.as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|item| item["online"] == false));

    let _ = map(&app, &first).await;
    let (status, listed) = request(&app, "GET", "/api/v1/devices", Some(token(&owner)), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let by_id = |target: &Value| {
        listed
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == target["device"]["id"])
            .unwrap()
    };
    assert_eq!(by_id(&first)["online"], true);
    assert_eq!(by_id(&second)["online"], false);
}
