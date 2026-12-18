use std::path::PathBuf;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use portal_net::model::FILE_SERVICE;
use serde::{Deserialize, Serialize};

use crate::{
    api::{ApiState, MAX_REQUEST_BYTES, api_error},
    management::CommandResponse,
};

pub(crate) fn routes() -> Router<ApiState> {
    Router::new()
        .route(
            "/api/v1/local-files",
            get(local_file_settings)
                .post(save_local_file_settings)
                .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES)),
        )
        .route("/api/v1/files/:device_id", any(proxy_files_root))
        .route("/api/v1/files/:device_id/", any(proxy_files_root))
        .route("/api/v1/files/:device_id/*path", any(proxy_files))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalFileSettings {
    root_dir: PathBuf,
}

async fn local_file_settings(
    State(state): State<ApiState>,
) -> Result<Json<LocalFileSettings>, (StatusCode, Json<CommandResponse>)> {
    let root_dir = state
        .runtime
        .lock()
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "Агент недоступен"))?
        .file_root()
        .map_err(|error| api_error(StatusCode::BAD_REQUEST, &error))?;
    Ok(Json(LocalFileSettings { root_dir }))
}

async fn save_local_file_settings(
    State(state): State<ApiState>,
    Json(settings): Json<LocalFileSettings>,
) -> Result<Json<LocalFileSettings>, (StatusCode, Json<CommandResponse>)> {
    let root_dir = state
        .runtime
        .lock()
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "Агент недоступен"))?
        .set_file_root(settings.root_dir)
        .map_err(|error| api_error(StatusCode::BAD_REQUEST, &error))?;
    Ok(Json(LocalFileSettings { root_dir }))
}

async fn proxy_files_root(
    state: State<ApiState>,
    Path(device_id): Path<String>,
    request: Request,
) -> Response {
    // Корень опубликованного каталога: axum 0.7 не сопоставляет *path
    // с пустым остатком пути, поэтому фронтенд (/api/v1/files/<id>/)
    // раньше получал 404 при открытии File Explorer.
    proxy_files_inner(state, device_id, request).await
}

async fn proxy_files(
    state: State<ApiState>,
    Path((device_id, _path)): Path<(String, String)>,
    request: Request,
) -> Response {
    proxy_files_inner(state, device_id, request).await
}

async fn proxy_files_inner(
    State(state): State<ApiState>,
    device_id: String,
    request: Request,
) -> Response {
    let Some(agent) = state.active_agent().await else {
        return api_plain(
            StatusCode::BAD_REQUEST,
            "File Explorer доступен только в управляемом режиме",
        );
    };
    if device_id.is_empty() || device_id.len() > 128 {
        return api_plain(
            StatusCode::BAD_REQUEST,
            "некорректный идентификатор устройства",
        );
    }
    let (mut target, reconnected) = match state
        .connect_service(&agent, &device_id, FILE_SERVICE)
        .await
    {
        Ok(result) => result,
        Err((status, error)) => return api_plain(status, &error),
    };
    let forwarded_path = {
        let raw_path = request.uri().path();
        let prefix = format!("/api/v1/files/{device_id}");
        let suffix = raw_path
            .strip_prefix(&prefix)
            .filter(|s| s.is_empty() || s.starts_with('/'))
            .unwrap_or("/");
        if suffix.is_empty() {
            "/".to_owned()
        } else {
            suffix.to_owned()
        }
    };
    let method = request.method().clone();
    let forwarded_headers: Vec<_> = request
        .headers()
        .iter()
        .filter(|(name, _)| {
            **name != header::HOST
                && **name != header::AUTHORIZATION
                && **name != header::CONTENT_LENGTH
                && **name != header::TRANSFER_ENCODING
                && **name != header::CONNECTION
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let has_body = method == axum::http::Method::PUT;
    let can_retry = matches!(
        method.as_str(),
        "OPTIONS" | "PROPFIND" | "GET" | "HEAD"
    );
    let build_outbound = |target: std::net::SocketAddr| {
        let target_url = format!("http://{target}{forwarded_path}");
        let mut outbound = state.file_proxy.request(method.clone(), target_url);
        for (name, value) in &forwarded_headers {
            outbound = outbound.header(name, value);
        }
        outbound
    };
    let response = if has_body {
        let body = request.into_body().into_data_stream();
        match build_outbound(target)
            .body(reqwest::Body::wrap_stream(body))
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                return api_plain(
                    StatusCode::BAD_GATEWAY,
                    &format!("file service unavailable: {error}"),
                );
            }
        }
    } else {
        match build_outbound(target).send().await {
            Ok(response) => response,
            Err(first_error) if can_retry => {
                if !reconnected {
                    if agent.connect(device_id.clone()).await.is_ok()
                        && let Ok(fresh_target) =
                            state.service_target(&device_id, FILE_SERVICE, true)
                    {
                        target = fresh_target;
                    }
                }
                match build_outbound(target).send().await {
                    Ok(response) => response,
                    Err(error) => {
                        return api_plain(
                            StatusCode::BAD_GATEWAY,
                            &format!("file service unavailable: {error} (initial: {first_error})"),
                        );
                    }
                }
            }
            Err(error) => {
                return api_plain(
                    StatusCode::BAD_GATEWAY,
                    &format!("file service unavailable: {error}"),
                );
            }
        }
    };
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for (name, value) in response.headers() {
        let allowed = matches!(
            *name,
            header::CONTENT_LENGTH
                | header::CONTENT_RANGE
                | header::ACCEPT_RANGES
                | header::ALLOW
                | header::ETAG
                | header::LAST_MODIFIED
        ) || name.as_str().eq_ignore_ascii_case("dav")
            || (*name == header::CONTENT_TYPE && method.as_str() == "PROPFIND");
        if allowed {
            builder = builder.header(name, value);
        }
    }
    if method == axum::http::Method::GET || method == axum::http::Method::HEAD {
        builder = builder
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_DISPOSITION, "attachment");
    }
    builder
        .body(axum::body::Body::from_stream(response.bytes_stream()))
        .unwrap_or_else(|_| api_plain(StatusCode::BAD_GATEWAY, "invalid file service response"))
}

fn api_plain(status: StatusCode, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(axum::body::Body::from(message.to_owned()))
        .unwrap_or_else(|_| Response::new(axum::body::Body::empty()))
}

pub(crate) fn public_routes() -> Router<ApiState> {
    Router::new().route("/files.js", get(files_javascript))
}

async fn files_javascript() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../../web/files.js"),
    )
}
