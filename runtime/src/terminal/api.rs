use std::{
    collections::HashMap,
    net::SocketAddr,
    process::Stdio,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{StatusCode, header::CONTENT_TYPE},
    response::IntoResponse,
    routing::{get, post},
};
use portal_net::model::TERMINAL_SERVICE;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    process::Command,
    sync::Mutex,
};

use crate::{
    api::{ApiState, MAX_REQUEST_BYTES, api_error},
    management::CommandResponse,
};

#[derive(Default)]
pub(crate) struct Sessions {
    tickets: Mutex<HashMap<String, TerminalTicket>>,
    active: AtomicUsize,
}

pub(crate) fn protected_routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/terminal/session", post(create_terminal_session))
        .route(
            "/api/v1/local-terminal",
            get(local_terminal_settings)
                .post(save_local_terminal_settings)
                .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
        )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalTerminalSettings {
    user: String,
}

async fn local_terminal_settings(
    State(state): State<ApiState>,
) -> Result<Json<LocalTerminalSettings>, (StatusCode, Json<CommandResponse>)> {
    let runtime = state
        .runtime
        .lock()
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "Агент недоступен"))?;
    let user = runtime
        .terminal_user()
        .map_err(|error| api_error(StatusCode::BAD_REQUEST, &error))?
        .to_owned();
    Ok(Json(LocalTerminalSettings { user }))
}

async fn save_local_terminal_settings(
    State(state): State<ApiState>,
    Json(settings): Json<LocalTerminalSettings>,
) -> Result<Json<LocalTerminalSettings>, (StatusCode, Json<CommandResponse>)> {
    let user = settings.user.trim().to_owned();
    state
        .runtime
        .lock()
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "Агент недоступен"))?
        .set_terminal_user(&user)
        .map_err(|error| api_error(StatusCode::BAD_REQUEST, &error))?;
    Ok(Json(LocalTerminalSettings { user }))
}

pub(crate) fn public_routes() -> Router<ApiState> {
    // The WebSocket authenticates the ticket in its first frame.
    Router::new()
        .route("/api/v1/terminal/ws", get(terminal_websocket))
        .route("/xterm.js", get(xterm_javascript))
        .route("/xterm.css", get(xterm_stylesheet))
        .route("/terminal.js", get(terminal_javascript))
}

struct TerminalTicket {
    device_id: String,
    target: SocketAddr,
    user: String,
    expires_at: Instant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalSessionRequest {
    device_id: String,
    #[serde(default)]
    user: Option<String>,
}

#[derive(Serialize)]
struct TerminalSessionResponse {
    ticket: String,
    expires_in_seconds: u64,
    status: &'static str,
}

async fn create_terminal_session(
    State(state): State<ApiState>,
    Json(request): Json<TerminalSessionRequest>,
) -> Result<Json<TerminalSessionResponse>, (StatusCode, Json<CommandResponse>)> {
    let agent = state.active_agent().await.ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            "терминал доступен только в управляемом режиме",
        )
    })?;
    if request.device_id.is_empty() || request.device_id.len() > 128 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "некорректный идентификатор устройства",
        ));
    }
    let user = request.user.unwrap_or_else(|| "portal".to_owned());
    if !super::valid_user_name(&user) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "некорректное имя пользователя терминала",
        ));
    }
    if state.terminal.active.load(Ordering::Acquire) >= super::session::MAX_SESSIONS {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "достигнут лимит одновременных терминальных сессий",
        ));
    }
    let target = state
        .connect_service(&agent, &request.device_id, TERMINAL_SERVICE)
        .await
        .map_err(|(status, error)| api_error(status, &error))?;
    // The listener may have stopped while its last announcement is still valid.
    if !tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target))
        .await
        .is_ok_and(|result| result.is_ok())
    {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Терминал недоступен на этом устройстве",
        ));
    }
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let ticket = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut sessions = state.terminal.tickets.lock().await;
    sessions.retain(|_, session| session.expires_at > Instant::now());
    if sessions.len() >= super::session::MAX_SESSIONS {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "слишком много ожидающих терминальных сессий",
        ));
    }
    sessions.insert(
        ticket.clone(),
        TerminalTicket {
            device_id: request.device_id,
            target,
            user,
            expires_at: Instant::now() + Duration::from_secs(super::session::SESSION_TTL_SECONDS),
        },
    );
    drop(sessions);
    Ok(Json(TerminalSessionResponse {
        ticket,
        expires_in_seconds: super::session::SESSION_TTL_SECONDS,
        status: "starting",
    }))
}

async fn terminal_websocket(
    State(state): State<ApiState>,
    upgrade: WebSocketUpgrade,
) -> impl IntoResponse {
    upgrade.on_upgrade(move |socket| terminal_socket(socket, state))
}

async fn terminal_socket(mut socket: WebSocket, state: ApiState) {
    let Some(Ok(Message::Text(first))) = socket.recv().await else {
        return;
    };
    let request: serde_json::Value = match serde_json::from_str(&first) {
        Ok(value) => value,
        Err(_) => {
            let _ = socket
                .send(Message::Text(
                    r#"{"type":"error","message":"invalid session handshake"}"#.into(),
                ))
                .await;
            return;
        }
    };
    if request.get("type").and_then(|value| value.as_str()) != Some("open") {
        let _ = socket
            .send(Message::Text(
                r#"{"type":"error","message":"session handshake required"}"#.into(),
            ))
            .await;
        return;
    }
    let Some(ticket) = request.get("ticket").and_then(|value| value.as_str()) else {
        return;
    };
    let session = state.terminal.tickets.lock().await.remove(ticket);
    let Some(session) = session.filter(|session| session.expires_at > Instant::now()) else {
        let _ = socket
            .send(Message::Text(
                r#"{"type":"error","message":"terminal ticket expired or already used"}"#.into(),
            ))
            .await;
        return;
    };
    if state.service_target(&session.device_id, TERMINAL_SERVICE, true) != Ok(session.target) {
        let _ = socket
            .send(Message::Text(
                r#"{"type":"error","message":"Терминал недоступен на этом устройстве"}"#.into(),
            ))
            .await;
        return;
    }
    let host = match session.target.ip() {
        std::net::IpAddr::V4(address) => address.to_string(),
        std::net::IpAddr::V6(address) => format!("[{address}]"),
    };
    let mut child = match Command::new("ssh")
        .args([
            "-tt",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=12",
            "-p",
            &session.target.port().to_string(),
            &format!("{}@{host}", session.user),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            let message = serde_json::json!({"type":"error", "message": format!("could not start ssh: {error}")}).to_string();
            let _ = socket.send(Message::Text(message.into())).await;
            return;
        }
    };
    let Some(mut stdin) = child.stdin.take() else {
        return;
    };
    let Some(mut stdout) = child.stdout.take() else {
        return;
    };
    let Some(mut stderr) = child.stderr.take() else {
        return;
    };
    if state
        .terminal
        .active
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < super::session::MAX_SESSIONS).then_some(count + 1)
        })
        .is_err()
    {
        let _ = child.kill().await;
        let _ = socket
            .send(Message::Text(
                r#"{"type":"error","message":"terminal session limit reached"}"#.into(),
            ))
            .await;
        return;
    }
    let active_guard = &state.terminal.active;
    let mut connected = false;
    let mut stdout_buffer = vec![0u8; super::session::MAX_OUTPUT_FRAME];
    let mut stderr_buffer = vec![0u8; super::session::MAX_STDERR_FRAME];
    let mut stdout_open = true;
    let mut stderr_open = true;
    let idle_timeout = Duration::from_secs(super::session::IDLE_TIMEOUT_SECONDS);
    let mut idle = Box::pin(tokio::time::sleep(idle_timeout));
    loop {
        tokio::select! {
            message = socket.recv() => {
                let input = match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() > super::session::MAX_INPUT_FRAME { break; }
                        bytes
                    }
                    Some(Ok(Message::Text(text))) => {
                        let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
                        match value.get("type").and_then(|kind| kind.as_str()) {
                            Some("input") => match value["data"].take() {
                                serde_json::Value::String(data) => data.into_bytes(),
                                _ => continue,
                            },
                            Some("close") => break,
                            // ssh -tt handles the terminal independently of resize events.
                            _ => continue,
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => continue,
                };
                if stdin.write_all(&input).await.is_err() { break; }
            }
            result = stdout.read(&mut stdout_buffer), if stdout_open => {
                match result {
                    Ok(0) => { stdout_open = false; continue; },
                    Ok(size) => {
                        if !connected {
                            let status = Message::Text(r#"{"type":"status","status":"connected"}"#.into());
                            if socket.send(status).await.is_err() {
                                break;
                            }
                            connected = true;
                        }
                        if socket.send(Message::Binary(stdout_buffer[..size].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            result = stderr.read(&mut stderr_buffer), if stderr_open => {
                match result {
                    Ok(0) => { stderr_open = false; continue; }
                    Ok(size) => {
                        let message = serde_json::json!({"type":"stderr", "data": String::from_utf8_lossy(&stderr_buffer[..size])}).to_string();
                        if socket.send(Message::Text(message.into())).await.is_err() { break; }
                    }
                    Err(_) => break,
                }
            }
            result = child.wait() => {
                let code = result.ok().and_then(|status| status.code()).unwrap_or(1);
                let message = serde_json::json!({"type":"exit", "status": code}).to_string();
                let _ = socket.send(Message::Text(message.into())).await;
                break;
            }
            _ = &mut idle => {
                let message = serde_json::json!({"type":"status", "status":"stale"}).to_string();
                let _ = socket.send(Message::Text(message.into())).await;
                break;
            }
        }
        idle.as_mut()
            .reset(tokio::time::Instant::now() + idle_timeout);
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
    active_guard.fetch_sub(1, Ordering::AcqRel);
}

async fn xterm_javascript() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../../web/xterm.js"),
    )
}

async fn xterm_stylesheet() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../../web/xterm.css"),
    )
}

async fn terminal_javascript() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../../web/terminal.js"),
    )
}
