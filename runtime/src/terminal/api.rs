use std::{
    collections::HashMap,
    net::SocketAddr,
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
use tokio::{net::TcpStream, sync::Mutex};

use super::session::{Frame, clamp_dimension, read_frame, write_frame};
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
        .route(
            "/api/v1/terminal/session",
            post(create_terminal_session).layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
        )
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
    expires_at: Instant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalSessionRequest {
    device_id: String,
    #[serde(default)]
    #[allow(dead_code)]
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
    if state.terminal.active.load(Ordering::Acquire) >= super::session::MAX_SESSIONS {
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "достигнут лимит одновременных терминальных сессий",
        ));
    }
    let (target, _reconnected) = state
        .connect_service(&agent, &request.device_id, TERMINAL_SERVICE)
        .await
        .map_err(|(status, error)| api_error(status, &error))?;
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

struct ActiveSessionGuard(std::sync::Arc<Sessions>);

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn terminal_websocket(
    State(state): State<ApiState>,
    upgrade: WebSocketUpgrade,
) -> impl IntoResponse {
    upgrade
        .max_message_size(super::session::MAX_INPUT_FRAME * 2)
        .on_upgrade(move |socket| terminal_socket(socket, state))
}

async fn terminal_socket(mut socket: WebSocket, state: ApiState) {
    let Ok(Some(Ok(Message::Text(first)))) =
        tokio::time::timeout(Duration::from_secs(5), socket.recv()).await
    else {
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
    let cols = clamp_dimension(request.get("cols").and_then(|v| v.as_u64()), 80, 20, 500);
    let rows = clamp_dimension(request.get("rows").and_then(|v| v.as_u64()), 24, 5, 200);
    let target_ok = match state.service_target(&session.device_id, TERMINAL_SERVICE, true) {
        Ok(target) => target == session.target,
        Err((StatusCode::BAD_GATEWAY, _)) => match state.active_agent().await {
            Some(agent) => state
                .connect_service(&agent, &session.device_id, TERMINAL_SERVICE)
                .await
                .is_ok_and(|(target, _)| target == session.target),
            None => false,
        },
        Err(_) => false,
    };
    if !target_ok {
        let _ = socket
            .send(Message::Text(
                r#"{"type":"error","message":"Терминал недоступен на этом устройстве"}"#.into(),
            ))
            .await;
        return;
    }

    if state
        .terminal
        .active
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < super::session::MAX_SESSIONS).then_some(count + 1)
        })
        .is_err()
    {
        let _ = socket
            .send(Message::Text(
                r#"{"type":"error","message":"terminal session limit reached"}"#.into(),
            ))
            .await;
        return;
    }
    let _active_guard = ActiveSessionGuard(std::sync::Arc::clone(&state.terminal));

    let stream = match tokio::time::timeout(
        Duration::from_secs(12),
        TcpStream::connect(session.target),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            let message = serde_json::json!({
                "type": "error",
                "message": format!("Не удалось подключиться к терминалу: {error}")
            })
            .to_string();
            let _ = socket.send(Message::Text(message)).await;
            return;
        }
        Err(_) => {
            let _ = socket
                .send(Message::Text(
                    r#"{"type":"error","message":"Таймаут подключения к терминалу"}"#.into(),
                ))
                .await;
            return;
        }
    };
    let _ = stream.set_nodelay(true);
    let (mut remote_reader, mut remote_writer) = stream.into_split();

    if write_frame(&mut remote_writer, &Frame::Open { cols, rows })
        .await
        .is_err()
    {
        let _ = socket
            .send(Message::Text(
                r#"{"type":"error","message":"Не удалось открыть сессию терминала"}"#.into(),
            ))
            .await;
        return;
    }

    match tokio::time::timeout(Duration::from_secs(10), read_frame(&mut remote_reader)).await {
        Ok(Ok(Some(Frame::Ready))) => {
            let status = Message::Text(r#"{"type":"status","status":"connected"}"#.into());
            if socket.send(status).await.is_err() {
                let _ = write_frame(&mut remote_writer, &Frame::Close).await;
                return;
            }
        }
        Ok(Ok(Some(Frame::Error(msg)))) => {
            let message = serde_json::json!({"type": "error", "message": msg}).to_string();
            let _ = socket.send(Message::Text(message)).await;
            return;
        }
        _ => {
            let _ = socket
                .send(Message::Text(
                    r#"{"type":"error","message":"Удалённый терминал не ответил на рукопожатие"}"#
                        .into(),
                ))
                .await;
            return;
        }
    }

    let idle_timeout = Duration::from_secs(super::session::IDLE_TIMEOUT_SECONDS);
    let mut idle = Box::pin(tokio::time::sleep(idle_timeout));

    loop {
        tokio::select! {
            message = socket.recv() => {
                match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() > super::session::MAX_INPUT_FRAME { break; }
                        if write_frame(&mut remote_writer, &Frame::Data(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
                        match value.get("type").and_then(|kind| kind.as_str()) {
                            Some("input") => match value["data"].take() {
                                serde_json::Value::String(data) => {
                                    if data.len() > super::session::MAX_INPUT_FRAME {
                                        break;
                                    }
                                    if write_frame(&mut remote_writer, &Frame::Data(data.into_bytes())).await.is_err() {
                                        break;
                                    }
                                }
                                _ => continue,
                            },
                            Some("resize") => {
                                let cols = clamp_dimension(value.get("cols").and_then(|v| v.as_u64()), 80, 20, 500);
                                let rows = clamp_dimension(value.get("rows").and_then(|v| v.as_u64()), 24, 5, 200);
                                if write_frame(&mut remote_writer, &Frame::Resize { cols, rows }).await.is_err() {
                                    break;
                                }
                            }
                            Some("close") => {
                                let _ = write_frame(&mut remote_writer, &Frame::Close).await;
                                break;
                            }
                            _ => continue,
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                        let _ = write_frame(&mut remote_writer, &Frame::Close).await;
                        break;
                    }
                    _ => continue,
                }
            }
            frame = read_frame(&mut remote_reader) => {
                match frame {
                    Ok(Some(Frame::Output(bytes))) => {
                        if socket.send(Message::Binary(bytes)).await.is_err() {
                            let _ = write_frame(&mut remote_writer, &Frame::Close).await;
                            break;
                        }
                    }
                    Ok(Some(Frame::Exit(code))) => {
                        let message = serde_json::json!({"type": "exit", "status": code}).to_string();
                        let _ = socket.send(Message::Text(message)).await;
                        break;
                    }
                    Ok(Some(Frame::Error(msg))) => {
                        let message = serde_json::json!({"type": "error", "message": msg}).to_string();
                        let _ = socket.send(Message::Text(message)).await;
                        break;
                    }
                    Ok(None) | Err(_) => break,
                    _ => continue,
                }
            }
            _ = &mut idle => {
                let message = serde_json::json!({"type": "status", "status": "stale"}).to_string();
                let _ = socket.send(Message::Text(message)).await;
                let _ = write_frame(&mut remote_writer, &Frame::Close).await;
                break;
            }
        }
        idle.as_mut()
            .reset(tokio::time::Instant::now() + idle_timeout);
    }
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

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    use tokio::io::unix::AsyncFd;

    use super::super::session::{open_pty, read_pty, set_pty_size};

    #[tokio::test]
    async fn pty_supports_resize_io_and_clean_eof() {
        let (master, slave) = open_pty(100, 30).unwrap();
        set_pty_size(&master, 120, 40).unwrap();
        let mut winsize = std::mem::MaybeUninit::<libc::winsize>::zeroed();
        assert_eq!(
            unsafe {
                libc::ioctl(
                    master.as_raw_fd(),
                    libc::TIOCGWINSZ as _,
                    winsize.as_mut_ptr(),
                )
            },
            0
        );
        let winsize = unsafe { winsize.assume_init() };
        assert_eq!((winsize.ws_col, winsize.ws_row), (120, 40));

        let pty = AsyncFd::new(master).unwrap();
        let mut slave_file = std::fs::File::from(slave);
        use std::io::Write;
        slave_file.write_all(b"hello portal\n").unwrap();
        drop(slave_file);

        let mut output = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = read_pty(&pty, &mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            output.extend_from_slice(&buf[..n]);
        }
        assert!(String::from_utf8_lossy(&output).contains("hello portal"));
    }
}
