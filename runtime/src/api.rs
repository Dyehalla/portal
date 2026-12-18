use std::io::IsTerminal;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

use axum::Json;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Router, body::Bytes};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::management::{CommandResponse, ManagementRequest};

use crate::runtime::{Runtime, ServiceTargetError};

pub(crate) const MAX_REQUEST_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub(crate) struct ApiState {
    account: Arc<tokio::sync::Mutex<crate::web_account::Account>>,
    pub(crate) runtime: Arc<Mutex<Runtime>>,
    token: Arc<Zeroizing<String>>,
    pub(crate) terminal: Arc<crate::terminal::api::Sessions>,
    pub(crate) file_proxy: reqwest::Client,
}

/// Serve the local HTTP API and remove its token file when it stops.
pub(crate) struct LocalApi {
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), String>>,
    address: SocketAddr,
    token_file: PathBuf,
}

impl LocalApi {
    /// Bind the loopback listener, create its bearer token, and start the API task.
    pub(crate) fn start(
        address: SocketAddr,
        token_file: PathBuf,
        runtime: Arc<Mutex<Runtime>>,
        agent: Option<Arc<crate::managed::Agent>>,
        profile_file: Option<PathBuf>,
    ) -> Result<Self, String> {
        if !address.ip().is_loopback() {
            return Err("--api-listen must use a loopback address".into());
        }
        let listener = match StdTcpListener::bind(address) {
            Ok(listener) => listener,
            Err(error) => {
                return Err(format!(
                    "could not bind local API listener {address}: {error}"
                ));
            }
        };
        if let Err(error) = listener.set_nonblocking(true) {
            return Err(format!("could not configure local API listener: {error}"));
        }
        let address = match listener.local_addr() {
            Ok(address) => address,
            Err(error) => {
                return Err(format!("could not inspect local API listener: {error}"));
            }
        };
        let mut account = crate::web_account::Account::open(profile_file)?;
        account.agent = agent;
        account.expected_owner = runtime
            .lock()
            .map_err(|_| "Агент недоступен")?
            .managed
            .as_ref()
            .map(|state| state.map.user.id.clone());
        let token = crate::platform::linux::api_token::create(&token_file)?;
        portal_net::client::ensure_crypto_provider();
        let file_proxy = reqwest::Client::builder()
            .no_proxy()
            .tls_certs_only([])
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(900))
            .pool_idle_timeout(std::time::Duration::from_secs(15))
            .tcp_keepalive(std::time::Duration::from_secs(15))
            .build()
            .map_err(|error| format!("could not initialize file proxy client: {error}"))?;
        let state = ApiState {
            account: Arc::new(tokio::sync::Mutex::new(account)),
            runtime,
            token: Arc::new(Zeroizing::new(token)),
            terminal: Arc::default(),
            file_proxy,
        };
        let (shutdown, shutdown_receiver) = oneshot::channel();
        let task = tokio::spawn(async move {
            let listener = TcpListener::from_std(listener)
                .map_err(|error| format!("could not start local API listener: {error}"))?;
            // Redirected service stdout may be collected by a shared journal.
            if std::io::stdout().is_terminal() {
                let url = format!("http://{address}/#token={}", state.token.as_str());
                println!("web panel: {url}");
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                    crate::open_browser(&url);
                });
            } else {
                println!("web panel: http://{address}/");
            }
            let restore_state = state.clone();
            let restore_task = tokio::spawn(async move {
                let mut account = restore_state.account.lock().await;
                if let Ok(view) = account
                    .view(&local_public_key(&restore_state.runtime).unwrap_or_default())
                    .await
                {
                    if view.error.is_none()
                        && view.user.is_some()
                        && !view.needs_device
                        && account.agent.is_none()
                    {
                        let _ = account
                            .activate(view.device_name, &restore_state.runtime)
                            .await;
                    }
                }
            });
            let api = Router::new()
                .route(
                    "/api/v1/command",
                    post(handle_command).layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
                )
                .route("/api/v1/snapshot", get(handle_snapshot))
                .route(
                    "/api/v1/account",
                    get(account_view)
                        .post(account_login)
                        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
                )
                .route(
                    "/api/v1/account/activate",
                    post(account_activate).layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
                )
                .route(
                    "/api/v1/account/token",
                    post(account_token).layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
                )
                .route(
                    "/api/v1/account/device",
                    post(account_device).layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
                )
                .merge(crate::services::protected_routes())
                .route_layer(middleware::from_fn_with_state(state.clone(), authenticate));
            let app = Router::new()
                .route("/", get(index))
                .route("/app.js", get(javascript))
                .route("/map.js", get(map_javascript))
                .route("/style.css", get(stylesheet))
                .merge(crate::services::public_routes())
                .merge(api)
                .layer(middleware::from_fn(local_request))
                .with_state(state);
            let result = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = shutdown_receiver.await;
            })
            .await
            .map_err(|error| format!("local API server failed: {error}"));
            restore_task.abort();
            let _ = restore_task.await;
            result
        });

        Ok(Self {
            shutdown: Some(shutdown),
            task,
            address,
            token_file,
        })
    }

    /// Return the address selected for the local API listener.
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Report whether the HTTP server task exited before runtime shutdown.
    pub(crate) fn has_exited(&self) -> bool {
        self.task.is_finished()
    }

    /// Stop the HTTP server, await its task, and remove the bearer token file.
    pub(crate) async fn stop(mut self) -> Result<(), String> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let task_result = match self.task.await {
            Ok(result) => result,
            Err(_) => Err("local API task failed".to_owned()),
        };
        let token_result = crate::platform::linux::api_token::remove(&self.token_file);
        task_result.and(token_result)
    }
}

impl ApiState {
    pub(crate) async fn active_agent(&self) -> Option<Arc<crate::managed::Agent>> {
        self.account.lock().await.agent.clone()
    }

    pub(crate) fn service_target(
        &self,
        device_id: &str,
        id: &str,
        require_path: bool,
    ) -> Result<SocketAddr, (StatusCode, &'static str)> {
        self.runtime
            .lock()
            .map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "runtime state is unavailable",
                )
            })?
            .remote_service(device_id, id, require_path)
            .map_err(|error| match error {
                ServiceTargetError::Forbidden => (
                    StatusCode::FORBIDDEN,
                    "Нет разрешения на подключение к сервису",
                ),
                ServiceTargetError::Unavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Сервис недоступен на этом устройстве",
                ),
                ServiceTargetError::NoPath => (
                    StatusCode::BAD_GATEWAY,
                    "Нет подтверждённого пути до устройства",
                ),
            })
    }

    pub(crate) async fn connect_service(
        &self,
        agent: &Arc<crate::managed::Agent>,
        device_id: &str,
        id: &str,
    ) -> Result<(SocketAddr, bool), (StatusCode, String)> {
        match self.service_target(device_id, id, true) {
            Ok(target) => return Ok((target, false)),
            Err((StatusCode::BAD_GATEWAY, _)) => {}
            Err((code, message)) => return Err((code, message.to_owned())),
        }
        agent
            .connect(device_id.to_owned())
            .await
            .map_err(|error| (StatusCode::BAD_GATEWAY, error))?;
        self.service_target(device_id, id, true)
            .map(|target| (target, true))
            .map_err(|(code, message)| (code, message.to_owned()))
    }
}

/// Authenticate a loopback request, dispatch its command, and return a JSON result.
async fn handle_command(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<CommandResponse>, (StatusCode, Json<CommandResponse>)> {
    if body.len() > MAX_REQUEST_BYTES {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request is too large",
        ));
    }
    if headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_none_or(|value| value.split(';').next() != Some("application/json"))
    {
        return Err(api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        ));
    }
    let request: ManagementRequest = serde_json::from_slice(&body).map_err(|error| {
        api_error(
            StatusCode::BAD_REQUEST,
            &format!("invalid JSON request: {error}"),
        )
    })?;
    if let ManagementRequest::Connect { peer_device_id } = request {
        let agent = state.active_agent().await.ok_or_else(|| {
            api_error(
                StatusCode::BAD_REQUEST,
                "P2P signaling requires managed mode",
            )
        })?;
        return agent
            .connect(peer_device_id)
            .await
            .map(|message| Json(CommandResponse { message }))
            .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e));
    }
    if let ManagementRequest::VpnConnect { device_id } = request {
        let message = {
            let mut runtime = state.runtime.lock().map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "runtime state is unavailable",
                )
            })?;
            runtime
                .vpn_connect(device_id.clone())
                .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))?
        };
        if let Some(agent) = state.active_agent().await {
            agent.notify_changes();
            let target = device_id;
            tokio::spawn(async move {
                let _ = agent.connect(target).await;
            });
        }
        return Ok(Json(CommandResponse { message }));
    }
    if let ManagementRequest::VpnDisconnect = request {
        let message = {
            let mut runtime = state.runtime.lock().map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "runtime state is unavailable",
                )
            })?;
            runtime
                .vpn_disconnect()
                .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))?
        };
        if let Some(agent) = state.active_agent().await {
            agent.notify_changes();
        }
        return Ok(Json(CommandResponse { message }));
    }
    if let ManagementRequest::VpnSetExit { enabled, uplink } = request {
        let message = {
            let mut runtime = state.runtime.lock().map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "runtime state is unavailable",
                )
            })?;
            runtime
                .vpn_set_exit(enabled, uplink)
                .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))?
        };
        if let Some(agent) = state.active_agent().await {
            agent.notify_changes();
        }
        return Ok(Json(CommandResponse { message }));
    }
    let mut runtime = state.runtime.lock().map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "runtime state is unavailable",
        )
    })?;
    let result = runtime.handle_api_request(request);
    result
        .map(|message| Json(CommandResponse { message }))
        .map_err(|error| api_error(StatusCode::BAD_REQUEST, &error))
}

async fn handle_snapshot(
    State(state): State<ApiState>,
) -> Result<Json<crate::snapshot::Snapshot>, (StatusCode, Json<CommandResponse>)> {
    let runtime = state.runtime.lock().map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "runtime state is unavailable",
        )
    })?;
    runtime
        .snapshot()
        .map(Json)
        .map_err(|e| api_error(StatusCode::SERVICE_UNAVAILABLE, &e))
}

fn local_public_key(runtime: &Arc<Mutex<Runtime>>) -> Result<String, String> {
    Ok(runtime
        .lock()
        .map_err(|_| "Агент недоступен")?
        .public_key()?)
}

async fn account_view(
    State(state): State<ApiState>,
) -> Result<Json<crate::web_account::View>, (StatusCode, Json<CommandResponse>)> {
    let mut account = state.account.lock().await;
    let mut view = account
        .view(
            &local_public_key(&state.runtime)
                .map_err(|e| api_error(StatusCode::SERVICE_UNAVAILABLE, &e))?,
        )
        .await
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))?;
    if view.error.is_none() && view.user.is_some() && !view.needs_device && account.agent.is_none()
    {
        if let Err(error) = account
            .activate(view.device_name.clone(), &state.runtime)
            .await
        {
            view.activation_error = Some(error);
        }
    }
    Ok(Json(view))
}
async fn account_login(
    State(state): State<ApiState>,
    Json(request): Json<crate::web_account::Login>,
) -> Result<Json<crate::web_account::View>, (StatusCode, Json<CommandResponse>)> {
    state
        .account
        .lock()
        .await
        .login(
            request,
            &local_public_key(&state.runtime)
                .map_err(|e| api_error(StatusCode::SERVICE_UNAVAILABLE, &e))?,
        )
        .await
        .map(Json)
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activate {
    name: String,
}
async fn account_activate(
    State(state): State<ApiState>,
    Json(request): Json<Activate>,
) -> Result<Json<CommandResponse>, (StatusCode, Json<CommandResponse>)> {
    state
        .account
        .lock()
        .await
        .activate(request.name, &state.runtime)
        .await
        .map(|()| {
            Json(CommandResponse {
                message: "Сеть подключена".into(),
            })
        })
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))
}
async fn account_token(
    State(state): State<ApiState>,
) -> Result<Json<CommandResponse>, (StatusCode, Json<CommandResponse>)> {
    state
        .account
        .lock()
        .await
        .export()
        .map(|message| Json(CommandResponse { message }))
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum AccountDevice {
    RequestAccess(portal_net::model::RequestAccess),
    DecideAccess {
        request_id: String,
        accept: bool,
    },
    Policy {
        device_id: String,
    },
    SavePolicy {
        device_id: String,
        base_revision: u64,
        permissions: portal_net::model::Permissions,
    },
    Rename {
        device_id: String,
        name: String,
    },
    Revoke {
        device_id: String,
    },
}
async fn account_device(
    State(state): State<ApiState>,
    Json(request): Json<AccountDevice>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<CommandResponse>)> {
    let client = state
        .account
        .lock()
        .await
        .client()
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))?;
    let result = match request {
        AccountDevice::RequestAccess(request) => {
            client.request_access(&request).await.and_then(|p| {
                serde_json::to_value(p)
                    .map_err(|_| portal_net::client::ClientError::InvalidResponse)
            })
        }
        AccountDevice::DecideAccess { request_id, accept } => client
            .decide_access(&request_id, accept)
            .await
            .and_then(|p| {
                serde_json::to_value(p)
                    .map_err(|_| portal_net::client::ClientError::InvalidResponse)
            }),
        AccountDevice::Policy { device_id } => {
            client.owner_policy(&device_id).await.and_then(|p| {
                serde_json::to_value(p)
                    .map_err(|_| portal_net::client::ClientError::InvalidResponse)
            })
        }
        AccountDevice::SavePolicy {
            device_id,
            base_revision,
            permissions,
        } => client
            .save_owner_policy(
                &device_id,
                &portal_net::model::PublishPolicy {
                    base_revision,
                    permissions,
                },
            )
            .await
            .and_then(|p| {
                serde_json::to_value(p)
                    .map_err(|_| portal_net::client::ClientError::InvalidResponse)
            }),
        AccountDevice::Rename { device_id, name } => {
            client.rename_device(&device_id, &name).await.and_then(|p| {
                serde_json::to_value(p)
                    .map_err(|_| portal_net::client::ClientError::InvalidResponse)
            })
        }
        AccountDevice::Revoke { device_id } => client
            .revoke_device(&device_id)
            .await
            .map(|()| serde_json::Value::Null),
    };
    result.map(Json).map_err(|e| match e {
        portal_net::client::ClientError::Http(409) => api_error(
            StatusCode::CONFLICT,
            "Конфликт изменений. Загрузите актуальную ревизию; ваши поля сохранены.",
        ),
        portal_net::client::ClientError::Http(404) | portal_net::client::ClientError::Http(403) => {
            api_error(
                StatusCode::FORBIDDEN,
                "Устройство недоступно этому аккаунту.",
            )
        }
        portal_net::client::ClientError::Unauthorized => api_error(
            StatusCode::BAD_REQUEST,
            "Токен пользователя отозван. Войдите с новым токеном.",
        ),
        _ => api_error(
            StatusCode::BAD_REQUEST,
            "Координатор не выполнил операцию. Проверьте ключ источника, порты и доступность сети.",
        ),
    })
}

async fn index() -> Html<&'static str> {
    Html(include_str!("../web/index.html"))
}

async fn javascript() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../web/app.js"),
    )
}

async fn map_javascript() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../web/map.js"),
    )
}

async fn stylesheet() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../web/style.css"),
    )
}

/// Assets are public; every endpoint containing device data requires the API token.
async fn authenticate(State(state): State<ApiState>, request: Request, next: Next) -> Response {
    if !valid_token(request.headers(), state.token.as_str()) {
        return api_error(StatusCode::UNAUTHORIZED, "invalid API bearer token").into_response();
    }
    next.run(request).await
}

async fn local_request(
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let mut response = if !remote.ip().is_loopback() || !valid_host(headers) {
        api_error(StatusCode::FORBIDDEN, "request must target the local API").into_response()
    } else if !valid_origin(headers) {
        api_error(StatusCode::FORBIDDEN, "request origin is not allowed").into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ),
    ] {
        headers.insert(name, value.parse().expect("constant response header"));
    }
    response
}

/// Build a JSON error response with the matching HTTP status.
pub(crate) fn api_error(status: StatusCode, message: &str) -> (StatusCode, Json<CommandResponse>) {
    (
        status,
        Json(CommandResponse {
            message: message.to_owned(),
        }),
    )
}

/// Accept only loopback authorities, including a browser-facing SSH tunnel port.
fn valid_host(headers: &HeaderMap) -> bool {
    single_header(headers, HOST)
        .and_then(loopback_authority)
        .is_some()
}

/// The browser's origin must match Host, not the agent's internal listen port.
/// A forwarded port does not bypass authentication or permit cross-origin requests.
fn valid_origin(headers: &HeaderMap) -> bool {
    let Some(host) = single_header(headers, HOST).and_then(loopback_authority) else {
        return false;
    };
    if !headers.contains_key(ORIGIN) {
        return true; // Native CLI requests and same-origin GETs may omit Origin.
    }
    single_header(headers, ORIGIN)
        .and_then(|origin| origin.strip_prefix("http://"))
        .and_then(loopback_authority)
        == Some(host)
}

fn single_header(headers: &HeaderMap, name: axum::http::HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    Some(first)
}

/// Strict host allowlist prevents DNS rebinding; default HTTP port is normalized.
fn loopback_authority(authority: &str) -> Option<(&'static str, u16)> {
    let authority = authority.to_ascii_lowercase();
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        let Some(suffix) = authority.strip_prefix(host) else {
            continue;
        };
        if suffix.is_empty() {
            return Some((host, 80));
        }
        let port = suffix.strip_prefix(':')?;
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let port = port.parse::<u16>().ok()?;
        return (port != 0).then_some((host, port));
    }
    None
}

/// Compare the supplied bearer token without data-dependent early exit.
fn valid_token(headers: &HeaderMap, expected: &str) -> bool {
    if headers.get_all(AUTHORIZATION).iter().count() != 1 {
        return false;
    }
    let Some(supplied) = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    if supplied.len() != expected.len() {
        return false;
    }
    supplied
        .bytes()
        .zip(expected.bytes())
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(host: &str, origin: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, host.parse().unwrap());
        if let Some(origin) = origin {
            headers.insert(ORIGIN, origin.parse().unwrap());
        }
        headers
    }

    #[test]
    fn forwarded_loopback_port_accepts_same_origin_and_still_requires_a_token() {
        for host in ["127.0.0.1:51822", "localhost:51822", "[::1]:51822"] {
            let mut headers = headers(host, Some(&format!("http://{host}")));
            assert!(valid_host(&headers));
            assert!(valid_origin(&headers));
            let token = "a".repeat(64);
            assert!(!valid_token(&headers, &token));
            headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
            assert!(valid_token(&headers, &token));
            assert!(!valid_token(&headers, &"b".repeat(64)));
        }
        assert!(valid_origin(&headers("127.0.0.1:51822", None)));
        assert!(valid_origin(&headers(
            "LOCALHOST:80",
            Some("http://localhost")
        )));
        assert!(valid_origin(&headers(
            "127.0.0.1",
            Some("http://127.0.0.1:80")
        )));
    }

    #[test]
    fn foreign_rebinding_and_malformed_authorities_are_rejected() {
        for host in [
            "evil.example:51822",
            "localhost.evil.example:51822",
            "127.0.0.1.evil.example:51822",
            "192.0.2.1:51822",
            "localhost@evil.example:51822",
            "user@127.0.0.1:51822",
            "127.0.0.1:51822/path",
            "127.0.0.1:51822?x=1",
            "127.0.0.1:51822#x",
            "127.0.0.1:",
            "127.0.0.1:abc",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "http://127.0.0.1:51822",
            "::1:51822",
        ] {
            let headers = headers(host, Some(&format!("http://{host}")));
            assert!(!valid_host(&headers), "{host}");
            assert!(!valid_origin(&headers), "{host}");
        }
        assert!(!valid_host(&HeaderMap::new()));
    }

    #[test]
    fn origin_cannot_switch_ports_hosts_or_schemes_and_headers_cannot_be_ambiguous() {
        for origin in [
            "http://evil.example:51822",
            "http://127.0.0.1:51821",
            "http://localhost:51822",
            "https://127.0.0.1:51822",
            "http://127.0.0.1:51822/",
            "http://127.0.0.1:51822?x",
            "null",
        ] {
            assert!(
                !valid_origin(&headers("127.0.0.1:51822", Some(origin))),
                "{origin}"
            );
        }
        let mut duplicate_host = headers("127.0.0.1:51822", None);
        duplicate_host.append(HOST, "localhost:51822".parse().unwrap());
        assert!(!valid_host(&duplicate_host));
        assert!(!valid_origin(&duplicate_host));
        let mut duplicate_origin = headers("127.0.0.1:51822", Some("http://127.0.0.1:51822"));
        duplicate_origin.append(ORIGIN, "http://127.0.0.1:51822".parse().unwrap());
        assert!(!valid_origin(&duplicate_origin));
    }
}
