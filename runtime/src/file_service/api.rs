use std::{path::PathBuf, time::Duration};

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
    proxy_files(state, Path((device_id, String::new())), request).await
}

async fn proxy_files(
    State(state): State<ApiState>,
    Path((device_id, path)): Path<(String, String)>,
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
    let target = match state
        .connect_service(&agent, &device_id, FILE_SERVICE)
        .await
    {
        Ok(target) => target,
        Err((status, error)) => return api_plain(status, &error),
    };
    let target_url = format!(
        "http://{target}{}",
        if path.starts_with('/') {
            path
        } else {
            format!("/{path}")
        }
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(900))
        .build();
    let client = match client {
        Ok(client) => client,
        Err(_) => return api_plain(StatusCode::BAD_GATEWAY, "file proxy is unavailable"),
    };
    let mut outbound = client.request(request.method().clone(), target_url);
    for (name, value) in request.headers() {
        if *name != header::HOST
            && *name != header::AUTHORIZATION
            && *name != header::CONTENT_LENGTH
        {
            outbound = outbound.header(name, value);
        }
    }
    let body = request.into_body().into_data_stream();
    let response = match outbound.body(reqwest::Body::wrap_stream(body)).send().await {
        Ok(response) => response,
        Err(error) => {
            return api_plain(
                StatusCode::BAD_GATEWAY,
                &format!("file service unavailable: {error}"),
            );
        }
    };
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for (name, value) in response.headers() {
        if *name != header::CONNECTION && *name != header::TRANSFER_ENCODING {
            builder = builder.header(name, value);
        }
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
