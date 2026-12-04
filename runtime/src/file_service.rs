//! A small, sandboxed WebDAV service bound to Portal virtual addresses.
use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::any;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::io::ReaderStream;

use crate::FileServiceConfig;
use crate::services::NetworkService;
use portal_net::model::FILE_SERVICE;

const MAX_XML_BYTES: usize = 256 * 1024;

fn validate_root(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("Введите абсолютный путь к папке на этом устройстве".into());
    }
    let inaccessible = |error| format!("Папка недоступна: {error}");
    let root = path.canonicalize().map_err(inaccessible)?;
    if root.parent().is_none() {
        return Err("Выберите отдельную папку, отличную от корня файловой системы".into());
    }
    std::fs::read_dir(&root).map_err(inaccessible)?;
    Ok(root)
}

pub(crate) struct FileServiceSupervisor {
    config: watch::Sender<Arc<FileServiceConfig>>,
    tasks: Vec<JoinHandle<()>>,
    shutdown: Option<watch::Sender<bool>>,
    bound: Vec<std::net::IpAddr>,
    last_error: Option<String>,
}

pub(crate) fn register(services: &mut crate::services::Services, config: FileServiceConfig) {
    if config.enabled {
        services.register(FileServiceSupervisor::new(config));
    }
}

impl FileServiceSupervisor {
    pub(crate) fn snapshot(&self) -> crate::snapshot::FileService {
        crate::snapshot::FileService {
            service: self.snapshot_status(),
            read_only: self.read_only(),
            last_error: self.last_error().map(str::to_owned),
        }
    }

    pub(crate) fn new(config: FileServiceConfig) -> Self {
        Self {
            config: watch::Sender::new(Arc::new(config)),
            tasks: Vec::new(),
            shutdown: None,
            bound: Vec::new(),
            last_error: None,
        }
    }

    pub(crate) fn listen_port(&self) -> u16 {
        self.config.borrow().listen_port
    }
    pub(crate) fn read_only(&self) -> bool {
        self.config.borrow().read_only
    }
    pub(crate) fn root_dir(&self) -> PathBuf {
        self.config.borrow().root_dir.clone()
    }

    pub(crate) fn load_saved_root(path: &Path) -> Result<Option<PathBuf>, String> {
        if !path.try_exists().map_err(|error| error.to_string())? {
            return Ok(None);
        }
        let bytes = crate::private_file::read(path, 64 * 1024)?;
        let root: PathBuf = serde_json::from_slice(&bytes)
            .map_err(|error| format!("invalid saved file service root: {error}"))?;
        if !root.is_absolute() || root.parent().is_none() {
            return Err("invalid saved file service root".into());
        }
        Ok(Some(root))
    }

    pub(crate) fn set_root_dir(
        &self,
        path: &Path,
        save: impl FnOnce(&Path) -> Result<(), String>,
    ) -> Result<PathBuf, String> {
        let root = validate_root(path)?;
        save(&root)?;
        self.config
            .send_modify(|config| Arc::make_mut(config).root_dir = root.clone());
        Ok(root)
    }
    pub(crate) fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }
    pub(crate) fn status(&self) -> &'static str {
        if self.last_error.is_some() {
            return "error";
        }
        if self.tasks.is_empty() {
            "starting"
        } else if !self.ready() {
            "error"
        } else {
            "connected"
        }
    }

    fn bind(&mut self, addresses: &[std::net::IpAddr]) -> Result<(), String> {
        if self.bound == addresses && self.ready() {
            return Ok(());
        }
        self.stop();
        if addresses.is_empty() {
            return Ok(());
        }
        let config = self.config.borrow();
        let is_directory = if config.root_dir == Path::new(FileServiceConfig::DEFAULT_ROOT_DIR) {
            match std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&config.root_dir)
            {
                Ok(()) => true,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    std::fs::symlink_metadata(&config.root_dir).is_ok_and(|info| info.is_dir())
                }
                Err(error) => {
                    return Err(format!(
                        "could not create file service root {}: {error}",
                        config.root_dir.display()
                    ));
                }
            }
        } else {
            config.root_dir.is_dir()
        };
        if !is_directory {
            return Err(format!(
                "file service root is not a directory: {}",
                config.root_dir.display()
            ));
        }
        let (shutdown, _) = watch::channel(false);
        let mut listeners = Vec::new();
        for address in addresses {
            let listener = std::net::TcpListener::bind(std::net::SocketAddr::new(
                *address,
                config.listen_port,
            ))
            .map_err(|e| {
                format!(
                    "could not bind file service on {address}:{}: {e}",
                    config.listen_port
                )
            })?;
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let listener = TcpListener::from_std(listener).map_err(|e| e.to_string())?;
            listeners.push(listener);
        }
        self.tasks = listeners
            .into_iter()
            .map(|listener| {
                tokio::spawn(serve_listener(
                    listener,
                    self.config.subscribe(),
                    shutdown.subscribe(),
                ))
            })
            .collect();
        self.shutdown = Some(shutdown);
        self.bound = addresses.to_vec();
        Ok(())
    }

    pub(crate) fn stop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        for task in self.tasks.drain(..) {
            task.abort();
        }
        self.bound.clear();
    }
}

impl NetworkService for FileServiceSupervisor {
    fn id(&self) -> &'static str {
        FILE_SERVICE
    }

    fn port(&self) -> u16 {
        self.listen_port()
    }

    fn ready(&self) -> bool {
        !self.tasks.is_empty()
            && self.tasks.iter().all(|task| !task.is_finished())
            && self.config.borrow().root_dir.is_dir()
    }

    fn status(&self) -> &'static str {
        FileServiceSupervisor::status(self)
    }

    fn reconcile(&mut self, addresses: &[std::net::IpAddr]) -> Result<(), String> {
        let result = self.bind(addresses);
        self.last_error = result.as_ref().err().cloned();
        result
    }

    fn stop(&mut self) -> Result<(), String> {
        FileServiceSupervisor::stop(self);
        Ok(())
    }
}

impl Drop for FileServiceSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn serve_listener(
    listener: TcpListener,
    config: watch::Receiver<Arc<FileServiceConfig>>,
    mut shutdown: watch::Receiver<bool>,
) {
    // Router в axum 0.7 не принимает синтаксис /{*path} (это axum 0.8).
    // fallback ловит любой путь и работает в обеих версиях: разбор пути всё
    // равно делает сам обработчик через request.uri().path().
    let app = Router::new().fallback(any(webdav)).with_state(config);
    let _ = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|closed| *closed).await;
        })
        .await;
}

#[derive(Clone, Copy)]
enum DavMethod {
    Options,
    Propfind,
    Get,
    Head,
    Put,
    Mkcol,
    Move,
    Delete,
}

const DAV_METHODS: [(&str, DavMethod, bool); 8] = [
    ("OPTIONS", DavMethod::Options, false),
    ("PROPFIND", DavMethod::Propfind, false),
    ("GET", DavMethod::Get, false),
    ("HEAD", DavMethod::Head, false),
    ("PUT", DavMethod::Put, true),
    ("MKCOL", DavMethod::Mkcol, true),
    ("MOVE", DavMethod::Move, true),
    ("DELETE", DavMethod::Delete, true),
];

async fn webdav(
    axum::extract::State(config): axum::extract::State<watch::Receiver<Arc<FileServiceConfig>>>,
    request: Request,
) -> Response {
    // Keep a single configuration for the lifetime of this request, including MOVE.
    let config = config.borrow().clone();
    let path = match request_path(request.uri().path()) {
        Ok(path) => path,
        Err(response) => return response,
    };
    let target = match safe_path(&config.root_dir, &path) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let Some((_, method, writes)) = DAV_METHODS
        .iter()
        .find(|(name, _, _)| *name == request.method().as_str())
    else {
        return response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed", []);
    };
    if *writes && config.read_only {
        return response(StatusCode::FORBIDDEN, "file service is read-only", []);
    }
    match method {
        DavMethod::Options => {
            let allowed = DAV_METHODS.map(|(name, _, _)| name).join(", ");
            response(
                StatusCode::NO_CONTENT,
                "",
                [("allow", allowed.as_str()), ("dav", "1")],
            )
        }
        DavMethod::Propfind => propfind(&target, &path, request.headers()).await,
        DavMethod::Get | DavMethod::Head => {
            get_file(
                &target,
                request.headers(),
                matches!(method, DavMethod::Head),
                config.max_file_size,
            )
            .await
        }
        DavMethod::Put => put_file(&target, request, config.max_file_size).await,
        DavMethod::Mkcol => create_dir(&target).await,
        DavMethod::Delete => delete_entry(&target).await,
        DavMethod::Move => move_entry(&target, request.headers(), &config.root_dir).await,
    }
}

fn request_path(value: &str) -> Result<PathBuf, Response> {
    let decoded = percent_decode(value)
        .ok_or_else(|| response(StatusCode::BAD_REQUEST, "invalid URL", []))?;
    let mut path = PathBuf::new();
    for component in decoded.trim_start_matches('/').split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." || component.contains('\0') {
            return Err(response(
                StatusCode::FORBIDDEN,
                "path escapes file root",
                [],
            ));
        }
        path.push(component);
    }
    Ok(path)
}

fn safe_path(root: &Path, relative: &Path) -> Result<PathBuf, Response> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(value) = component else {
            return Err(response(StatusCode::FORBIDDEN, "invalid path", []));
        };
        current.push(value);
        if let Ok(metadata) = std::fs::symlink_metadata(&current) {
            if metadata.file_type().is_symlink() {
                return Err(response(
                    StatusCode::FORBIDDEN,
                    "symbolic links are not allowed",
                    [],
                ));
            }
        }
    }
    Ok(current)
}

async fn propfind(target: &Path, relative: &Path, headers: &HeaderMap) -> Response {
    let depth = headers
        .get("depth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("0");
    if depth != "0" && depth != "1" {
        return response(StatusCode::BAD_REQUEST, "unsupported PROPFIND depth", []);
    }
    let metadata = match tokio::fs::metadata(target).await {
        Ok(value) => value,
        Err(_) => return response(StatusCode::NOT_FOUND, "not found", []),
    };
    let is_directory = metadata.is_dir();
    let mut entries = vec![(relative.to_path_buf(), metadata)];
    if depth == "1" && is_directory {
        let mut directory = match tokio::fs::read_dir(target).await {
            Ok(value) => value,
            Err(_) => return response(StatusCode::FORBIDDEN, "directory unavailable", []),
        };
        while let Ok(Some(entry)) = directory.next_entry().await {
            if let Ok(metadata) = entry.metadata().await {
                if !metadata.file_type().is_symlink() {
                    entries.push((relative.join(entry.file_name()), metadata));
                }
            }
            if entries.len() > 4096 {
                return response(StatusCode::PAYLOAD_TOO_LARGE, "directory is too large", []);
            }
        }
    }
    let mut xml =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><d:multistatus xmlns:d=\"DAV:\">");
    for (path, metadata) in entries {
        let href = format!("/{}/", path.to_string_lossy().replace('\\', "/"));
        xml.push_str(&format!("<d:response><d:href>{}</d:href><d:propstat><d:prop><d:resourcetype>{}</d:resourcetype><d:getcontentlength>{}</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>", xml_escape(&href), if metadata.is_dir() { "<d:collection/>" } else { "" }, metadata.len()));
        if xml.len() > MAX_XML_BYTES {
            return response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "directory response is too large",
                [],
            );
        }
    }
    xml.push_str("</d:multistatus>");
    response(
        StatusCode::MULTI_STATUS,
        xml,
        [("content-type", "application/xml; charset=utf-8")],
    )
}

async fn get_file(target: &Path, _headers: &HeaderMap, head: bool, max_size: u64) -> Response {
    let metadata = match tokio::fs::metadata(target).await {
        Ok(value) => value,
        Err(_) => return response(StatusCode::NOT_FOUND, "not found", []),
    };
    if !metadata.is_file() {
        return response(StatusCode::CONFLICT, "not a file", []);
    }
    if metadata.len() > max_size {
        return response(StatusCode::PAYLOAD_TOO_LARGE, "file is too large", []);
    }
    let range = _headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| parse_range(value, metadata.len()));
    let (status, start, length) = range
        .map(|(start, length)| (StatusCode::PARTIAL_CONTENT, start, length))
        .unwrap_or((StatusCode::OK, 0, metadata.len()));
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_LENGTH, length);
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, start + length - 1, metadata.len()),
        );
    }
    if head {
        return builder.body(Body::empty()).unwrap();
    }
    match tokio::fs::File::open(target).await {
        Ok(mut file) => {
            if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
                return response(StatusCode::RANGE_NOT_SATISFIABLE, "invalid range", []);
            }
            builder
                .body(Body::from_stream(ReaderStream::new(file.take(length))))
                .unwrap()
        }
        Err(_) => response(StatusCode::NOT_FOUND, "not found", []),
    }
}

fn parse_range(value: &str, size: u64) -> Option<(u64, u64)> {
    let value = value.strip_prefix("bytes=")?;
    if value.contains(',') {
        return None;
    }
    let (start, end) = value.split_once('-')?;
    let start = start.parse::<u64>().ok()?;
    let end = if end.is_empty() {
        size.checked_sub(1)?
    } else {
        end.parse::<u64>().ok()?.min(size.saturating_sub(1))
    };
    (start <= end && start < size).then_some((start, end - start + 1))
}

async fn put_file(target: &Path, request: Request, max_size: u64) -> Response {
    if let Some(parent) = target.parent() {
        if tokio::fs::create_dir_all(parent).await.is_err() {
            return response(StatusCode::CONFLICT, "parent directory unavailable", []);
        }
    }
    let temporary = target.with_extension(format!("portal-upload-{}", rand::random::<u64>()));
    let mut file = match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .await
    {
        Ok(value) => value,
        Err(_) => return response(StatusCode::FORBIDDEN, "cannot create file", []),
    };
    let result = async {
        let mut size = 0u64;
        let mut stream = http_body_util::BodyExt::into_data_stream(request.into_body());
        use futures_util::StreamExt;
        while let Some(chunk) = stream.next().await {
            let chunk: Bytes = chunk.map_err(|_| (StatusCode::BAD_REQUEST, "upload failed"))?;
            size = size.saturating_add(chunk.len() as u64);
            if size > max_size || file.write_all(&chunk).await.is_err() {
                return Err((StatusCode::PAYLOAD_TOO_LARGE, "file is too large"));
            }
        }
        let commit_error = (StatusCode::INSUFFICIENT_STORAGE, "cannot commit upload");
        file.sync_all().await.map_err(|_| commit_error)?;
        tokio::fs::rename(&temporary, target)
            .await
            .map_err(|_| commit_error)
    }
    .await;
    if let Err((status, message)) = result {
        drop(file);
        let _ = tokio::fs::remove_file(&temporary).await;
        return response(status, message, []);
    }
    response(StatusCode::CREATED, "", [])
}

async fn create_dir(target: &Path) -> Response {
    if tokio::fs::create_dir(target).await.is_err() {
        return response(StatusCode::CONFLICT, "cannot create directory", []);
    }
    response(StatusCode::CREATED, "", [])
}

async fn delete_entry(target: &Path) -> Response {
    let result = match tokio::fs::metadata(target).await {
        Ok(metadata) if metadata.is_dir() => tokio::fs::remove_dir(target).await,
        Ok(_) => tokio::fs::remove_file(target).await,
        Err(_) => return response(StatusCode::NOT_FOUND, "not found", []),
    };
    if result.is_err() {
        response(StatusCode::CONFLICT, "directory must be empty", [])
    } else {
        response(StatusCode::NO_CONTENT, "", [])
    }
}

async fn move_entry(target: &Path, headers: &HeaderMap, root: &Path) -> Response {
    let destination = match headers
        .get("destination")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once("//").map(|(_, p)| p).or(Some(v)))
    {
        Some(value) => value
            .split_once('/')
            .map(|(_, p)| format!("/{p}"))
            .unwrap_or_else(|| value.to_owned()),
        None => return response(StatusCode::BAD_REQUEST, "destination is required", []),
    };
    let relative = match request_path(&destination) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let destination = match safe_path(root, &relative) {
        Ok(value) => value,
        Err(response) => return response,
    };
    if tokio::fs::rename(target, destination).await.is_err() {
        response(StatusCode::CONFLICT, "cannot move entry", [])
    } else {
        response(StatusCode::CREATED, "", [])
    }
}

fn response<'a>(
    status: StatusCode,
    body: impl Into<Body>,
    headers: impl IntoIterator<Item = (&'static str, &'a str)>,
) -> Response {
    let mut builder = Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    builder
        .body(body.into())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn percent_decode(value: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let bytes_value = value.as_bytes();
    let mut index = 0;
    while index < bytes_value.len() {
        if bytes_value[index] == b'%' {
            if index + 2 >= bytes_value.len() {
                return None;
            }
            let high = (bytes_value[index + 1] as char).to_digit(16)?;
            let low = (bytes_value[index + 2] as char).to_digit(16)?;
            bytes.push((high * 16 + low) as u8);
            index += 3;
        } else {
            bytes.push(bytes_value[index]);
            index += 1;
        }
    }
    String::from_utf8(bytes).ok()
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_relative_and_percent_decoded() {
        assert_eq!(request_path("/a%20b/c").unwrap(), PathBuf::from("a b/c"));
        assert!(request_path("/%2e%2e/etc").is_err());
        assert!(request_path("/%00").is_err());
    }

    #[test]
    fn symlinks_are_rejected_inside_the_root() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("outside"), b"secret").unwrap();
        std::os::unix::fs::symlink(
            directory.path().join("outside"),
            directory.path().join("link"),
        )
        .unwrap();
        assert!(safe_path(directory.path(), Path::new("link")).is_err());
    }

    #[tokio::test]
    async fn changing_the_shared_folder_persists_and_updates_the_running_listener() {
        let directory = tempfile::tempdir().unwrap();
        let config_file = directory.path().join("runtime.json");
        let old_root = directory.path().join("original");
        let new_root = directory.path().join("Новые файлы");
        for (root, content) in [(&old_root, "old"), (&new_root, "new")] {
            std::fs::create_dir(root).unwrap();
            std::fs::write(root.join("shared.txt"), content).unwrap();
        }
        std::fs::write(
            &config_file,
            r#"{"files":{"root_dir":"original","listen_port":32223},"private_key_file":"state/key"}"#,
        )
        .unwrap();
        let files =
            FileServiceSupervisor::new(crate::FileConfig::load(&config_file).unwrap().files);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown, receiver) = watch::channel(false);
        let server = tokio::spawn(serve_listener(listener, files.config.subscribe(), receiver));
        let download = || async {
            let mut connection = tokio::net::TcpStream::connect(address).await.unwrap();
            connection
                .write_all(
                    b"GET /shared.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut response = String::new();
            connection.read_to_string(&mut response).await.unwrap();
            let (headers, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("HTTP/1.1 200 "));
            body.to_owned()
        };
        assert_eq!(download().await, "old");
        let save = |root: &Path| crate::FileConfig::save_file_root(&config_file, root);
        for invalid in [
            PathBuf::from("relative"),
            PathBuf::from("/"),
            old_root.join("missing"),
            new_root.join("shared.txt"),
        ] {
            assert!(files.set_root_dir(&invalid, save).is_err());
        }
        assert!(
            files
                .set_root_dir(&new_root, |root| {
                    crate::FileConfig::save_file_root(&directory.path().join("missing.json"), root)
                })
                .is_err()
        );
        assert_eq!(files.root_dir(), old_root);
        assert_eq!(download().await, "old");
        assert_eq!(files.set_root_dir(&new_root, save).unwrap(), new_root);
        assert_eq!(download().await, "new");
        let reloaded = crate::FileConfig::load(&config_file).unwrap();
        assert_eq!(reloaded.files.root_dir, new_root);
        assert_eq!(reloaded.files.listen_port, 32223);
        assert_eq!(
            reloaded.private_key_file,
            directory.path().join("state/key")
        );
        assert_eq!(
            std::fs::read_to_string(old_root.join("shared.txt")).unwrap(),
            "old"
        );
        shutdown.send(true).unwrap();
        server.await.unwrap();
    }
}

pub(crate) mod api;
