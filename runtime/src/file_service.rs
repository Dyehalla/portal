//! A small, sandboxed WebDAV service bound to Portal virtual addresses.
use std::ffi::CString;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::any;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::io::ReaderStream;

use crate::FileServiceConfig;
use crate::services::NetworkService;
use portal_net::model::FILE_SERVICE;

const MAX_XML_BYTES: usize = 256 * 1024;
const FORBIDDEN_ROOTS: [&str; 7] = ["/etc", "/proc", "/sys", "/dev", "/root", "/boot", "/run"];

fn validate_root(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("Введите абсолютный путь к папке на этом устройстве".into());
    }
    let inaccessible = |error| format!("Папка недоступна: {error}");
    let root = path.canonicalize().map_err(inaccessible)?;
    if root.parent().is_none()
        || FORBIDDEN_ROOTS
            .iter()
            .any(|blocked| root == Path::new(blocked) || root.starts_with(blocked))
    {
        return Err("Выберите отдельную папку, отличную от системных каталогов".into());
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
        let connections = Arc::new(Semaphore::new(config.max_connections.max(1) as usize));
        self.tasks = listeners
            .into_iter()
            .map(|listener| {
                tokio::spawn(serve_listener(
                    listener,
                    WebDavState {
                        config: self.config.subscribe(),
                        connections: connections.clone(),
                    },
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

#[derive(Clone)]
struct WebDavState {
    config: watch::Receiver<Arc<FileServiceConfig>>,
    connections: Arc<Semaphore>,
}

async fn serve_listener(
    listener: TcpListener,
    state: WebDavState,
    mut shutdown: watch::Receiver<bool>,
) {
    // Router в axum 0.7 не принимает синтаксис /{*path} (это axum 0.8).
    // fallback ловит любой путь и работает в обеих версиях: разбор пути всё
    // равно делает сам обработчик через request.uri().path().
    let app = Router::new().fallback(any(webdav)).with_state(state);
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
    axum::extract::State(state): axum::extract::State<WebDavState>,
    request: Request,
) -> Response {
    let Ok(Ok(_permit)) = tokio::time::timeout(
        Duration::from_secs(5),
        state.connections.clone().acquire_owned(),
    )
    .await
    else {
        return response(StatusCode::SERVICE_UNAVAILABLE, "too many connections", []);
    };
    // Keep a single configuration for the lifetime of this request, including MOVE.
    let config = state.config.borrow().clone();
    let path = match request_path(request.uri().path()) {
        Ok(path) => path,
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
    let idle_timeout = Duration::from_secs(config.idle_timeout_seconds.max(1) as u64);
    match method {
        DavMethod::Options => {
            let allowed = DAV_METHODS.map(|(name, _, _)| name).join(", ");
            response(
                StatusCode::NO_CONTENT,
                "",
                [("allow", allowed.as_str()), ("dav", "1")],
            )
        }
        DavMethod::Propfind => propfind(&config.root_dir, &path, request.headers()).await,
        DavMethod::Get | DavMethod::Head => {
            get_file(
                &config.root_dir,
                &path,
                request.headers(),
                matches!(method, DavMethod::Head),
                config.max_file_size,
            )
            .await
        }
        DavMethod::Put => {
            put_file(
                &config.root_dir,
                &path,
                request,
                config.max_file_size,
                idle_timeout,
            )
            .await
        }
        DavMethod::Mkcol => create_dir(&config.root_dir, &path).await,
        DavMethod::Delete => delete_entry(&config.root_dir, &path).await,
        DavMethod::Move => move_entry(&config.root_dir, &path, request.headers()).await,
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

fn c_component(os: &std::ffi::OsStr) -> Result<CString, Response> {
    CString::new(os.as_bytes()).map_err(|_| response(StatusCode::FORBIDDEN, "invalid path", []))
}

fn split_parent_and_name(relative: &Path) -> Result<(&Path, CString), Response> {
    let name = relative
        .file_name()
        .ok_or_else(|| response(StatusCode::FORBIDDEN, "cannot modify file root", []))?;
    let parent = relative.parent().unwrap_or_else(|| Path::new(""));
    Ok((parent, c_component(name)?))
}

fn open_dir_confined(
    root: &Path,
    relative: &Path,
    create_missing: bool,
) -> Result<OwnedFd, Response> {
    let root_c = c_component(root.as_os_str())?;
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if root_fd < 0 {
        return Err(response(StatusCode::FORBIDDEN, "file root unavailable", []));
    }
    let mut current = unsafe { OwnedFd::from_raw_fd(root_fd) };
    for component in relative.components() {
        let Component::Normal(value) = component else {
            return Err(response(StatusCode::FORBIDDEN, "invalid path", []));
        };
        let name = c_component(value)?;
        let mut next = unsafe {
            libc::openat(
                current.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if next < 0 && create_missing {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::NotFound {
                let mk = unsafe { libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o755) };
                if mk < 0 && std::io::Error::last_os_error().kind() != ErrorKind::AlreadyExists {
                    return Err(response(
                        StatusCode::CONFLICT,
                        "parent directory unavailable",
                        [],
                    ));
                }
                next = unsafe {
                    libc::openat(
                        current.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                    )
                };
            }
        }
        if next < 0 {
            let code = std::io::Error::last_os_error().raw_os_error();
            return Err(match code {
                Some(libc::ELOOP) => {
                    response(StatusCode::FORBIDDEN, "symbolic links are not allowed", [])
                }
                Some(libc::ENOENT) => response(StatusCode::NOT_FOUND, "not found", []),
                _ => response(StatusCode::FORBIDDEN, "directory unavailable", []),
            });
        }
        current = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Ok(current)
}

fn lstat_at(dir_fd: &OwnedFd, name: &CString) -> std::io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let result = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { stat.assume_init() })
    }
}

fn is_symlink_stat(stat: &libc::stat) -> bool {
    (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

fn is_dir_stat(stat: &libc::stat) -> bool {
    (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR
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

struct TempFileGuard {
    dir_fd: OwnedFd,
    name: CString,
    active: bool,
}

impl TempFileGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                libc::unlinkat(self.dir_fd.as_raw_fd(), self.name.as_ptr(), 0);
            }
        }
    }
}

async fn propfind(root: &Path, relative: &Path, headers: &HeaderMap) -> Response {
    let depth = headers
        .get("depth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("0");
    if depth != "0" && depth != "1" {
        return response(StatusCode::BAD_REQUEST, "unsupported PROPFIND depth", []);
    }
    let is_directory = if relative.as_os_str().is_empty() {
        if let Err(err) = open_dir_confined(root, Path::new(""), false) {
            return err;
        }
        true
    } else {
        let (parent, name) = match split_parent_and_name(relative) {
            Ok(parts) => parts,
            Err(err) => return err,
        };
        let parent_fd = match open_dir_confined(root, parent, false) {
            Ok(fd) => fd,
            Err(err) => return err,
        };
        match lstat_at(&parent_fd, &name) {
            Ok(stat) if is_symlink_stat(&stat) => {
                return response(StatusCode::FORBIDDEN, "symbolic links are not allowed", []);
            }
            Ok(stat) => is_dir_stat(&stat),
            Err(_) => return response(StatusCode::NOT_FOUND, "not found", []),
        }
    };
    let target = match safe_path(root, relative) {
        Ok(value) => value,
        Err(err) => return err,
    };
    let metadata = match tokio::fs::symlink_metadata(&target).await {
        Ok(value) if !value.file_type().is_symlink() => value,
        Ok(_) => return response(StatusCode::FORBIDDEN, "symbolic links are not allowed", []),
        Err(_) => return response(StatusCode::NOT_FOUND, "not found", []),
    };
    let mut entries = vec![(relative.to_path_buf(), metadata)];
    if depth == "1" && is_directory {
        let mut directory = match tokio::fs::read_dir(&target).await {
            Ok(value) => value,
            Err(_) => return response(StatusCode::FORBIDDEN, "directory unavailable", []),
        };
        while let Ok(Some(entry)) = directory.next_entry().await {
            if let Ok(metadata) = tokio::fs::symlink_metadata(entry.path()).await {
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

async fn get_file(
    root: &Path,
    relative: &Path,
    headers: &HeaderMap,
    head: bool,
    max_size: u64,
) -> Response {
    let (parent, name) = match split_parent_and_name(relative) {
        Ok(parts) => parts,
        Err(_) => return response(StatusCode::CONFLICT, "not a file", []),
    };
    let parent_fd = match open_dir_confined(root, parent, false) {
        Ok(fd) => fd,
        Err(err) => return err,
    };
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        return match code {
            Some(libc::ELOOP) => {
                response(StatusCode::FORBIDDEN, "symbolic links are not allowed", [])
            }
            Some(libc::ENOENT) => response(StatusCode::NOT_FOUND, "not found", []),
            _ => response(StatusCode::FORBIDDEN, "file unavailable", []),
        };
    }
    let std_file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut file = tokio::fs::File::from_std(std_file);
    let metadata = match file.metadata().await {
        Ok(value) => value,
        Err(_) => return response(StatusCode::NOT_FOUND, "not found", []),
    };
    if !metadata.is_file() {
        return response(StatusCode::CONFLICT, "not a file", []);
    }
    if metadata.len() > max_size {
        return response(StatusCode::PAYLOAD_TOO_LARGE, "file is too large", []);
    }
    let range = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| parse_range(value, metadata.len()));
    let (status, start, length) = range
        .map(|(start, length)| (StatusCode::PARTIAL_CONTENT, start, length))
        .unwrap_or((StatusCode::OK, 0, metadata.len()));
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_LENGTH, length)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_DISPOSITION, "attachment");
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, start + length - 1, metadata.len()),
        );
    }
    if head {
        return builder.body(Body::empty()).unwrap();
    }
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return response(StatusCode::RANGE_NOT_SATISFIABLE, "invalid range", []);
    }
    builder
        .body(Body::from_stream(ReaderStream::new(file.take(length))))
        .unwrap()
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

async fn put_file(
    root: &Path,
    relative: &Path,
    request: Request,
    max_size: u64,
    idle_timeout: Duration,
) -> Response {
    let (parent, name) = match split_parent_and_name(relative) {
        Ok(parts) => parts,
        Err(err) => return err,
    };
    let parent_fd = match open_dir_confined(root, parent, true) {
        Ok(fd) => fd,
        Err(err) => return err,
    };
    if let Ok(stat) = lstat_at(&parent_fd, &name) {
        if is_symlink_stat(&stat) {
            return response(StatusCode::FORBIDDEN, "symbolic links are not allowed", []);
        }
    }
    let temp_name = match CString::new(format!(".portal-upload-{}", rand::random::<u64>())) {
        Ok(name) => name,
        Err(_) => return response(StatusCode::INTERNAL_SERVER_ERROR, "cannot create file", []),
    };
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            temp_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if fd < 0 {
        return response(StatusCode::FORBIDDEN, "cannot create file", []);
    }
    let std_file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut file = tokio::fs::File::from_std(std_file);
    let mut guard = TempFileGuard {
        dir_fd: parent_fd,
        name: temp_name,
        active: true,
    };
    let result = async {
        let mut size = 0u64;
        let mut stream = http_body_util::BodyExt::into_data_stream(request.into_body());
        use futures_util::StreamExt;
        loop {
            let next = tokio::time::timeout(idle_timeout, stream.next())
                .await
                .map_err(|_| (StatusCode::REQUEST_TIMEOUT, "upload timed out"))?;
            let Some(chunk) = next else {
                break;
            };
            let chunk: Bytes = chunk.map_err(|_| (StatusCode::BAD_REQUEST, "upload failed"))?;
            size = size.saturating_add(chunk.len() as u64);
            if size > max_size || file.write_all(&chunk).await.is_err() {
                return Err((StatusCode::PAYLOAD_TOO_LARGE, "file is too large"));
            }
        }
        let commit_error = (StatusCode::INSUFFICIENT_STORAGE, "cannot commit upload");
        file.sync_all().await.map_err(|_| commit_error)?;
        drop(file);
        let renamed = unsafe {
            libc::renameat(
                guard.dir_fd.as_raw_fd(),
                guard.name.as_ptr(),
                guard.dir_fd.as_raw_fd(),
                name.as_ptr(),
            )
        };
        if renamed < 0 {
            return Err(commit_error);
        }
        guard.disarm();
        Ok(())
    }
    .await;
    if let Err((status, message)) = result {
        return response(status, message, []);
    }
    response(StatusCode::CREATED, "", [])
}

async fn create_dir(root: &Path, relative: &Path) -> Response {
    let (parent, name) = match split_parent_and_name(relative) {
        Ok(parts) => parts,
        Err(err) => return err,
    };
    let parent_fd = match open_dir_confined(root, parent, false) {
        Ok(fd) => fd,
        Err(err) => return err,
    };
    let result = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), name.as_ptr(), 0o755) };
    if result < 0 {
        response(StatusCode::CONFLICT, "cannot create directory", [])
    } else {
        response(StatusCode::CREATED, "", [])
    }
}

async fn delete_entry(root: &Path, relative: &Path) -> Response {
    let (parent, name) = match split_parent_and_name(relative) {
        Ok(parts) => parts,
        Err(err) => return err,
    };
    let parent_fd = match open_dir_confined(root, parent, false) {
        Ok(fd) => fd,
        Err(err) => return err,
    };
    let stat = match lstat_at(&parent_fd, &name) {
        Ok(stat) if is_symlink_stat(&stat) => {
            return response(StatusCode::FORBIDDEN, "symbolic links are not allowed", []);
        }
        Ok(stat) => stat,
        Err(_) => return response(StatusCode::NOT_FOUND, "not found", []),
    };
    let flags = if is_dir_stat(&stat) {
        libc::AT_REMOVEDIR
    } else {
        0
    };
    let result = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), name.as_ptr(), flags) };
    if result < 0 {
        response(StatusCode::CONFLICT, "directory must be empty", [])
    } else {
        response(StatusCode::NO_CONTENT, "", [])
    }
}

async fn move_entry(root: &Path, source_relative: &Path, headers: &HeaderMap) -> Response {
    let (src_parent, src_name) = match split_parent_and_name(source_relative) {
        Ok(parts) => parts,
        Err(err) => return err,
    };
    let destination = match headers.get("destination").and_then(|v| v.to_str().ok()) {
        Some(value) => {
            if let Some((_, after_scheme)) = value.split_once("://") {
                after_scheme
                    .split_once('/')
                    .map(|(_, path)| format!("/{path}"))
                    .unwrap_or_else(|| "/".to_owned())
            } else {
                value.to_owned()
            }
        }
        None => return response(StatusCode::BAD_REQUEST, "destination is required", []),
    };
    let dst_relative = match request_path(&destination) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let (dst_parent, dst_name) = match split_parent_and_name(&dst_relative) {
        Ok(parts) => parts,
        Err(err) => return err,
    };
    let src_parent_fd = match open_dir_confined(root, src_parent, false) {
        Ok(fd) => fd,
        Err(err) => return err,
    };
    let dst_parent_fd = match open_dir_confined(root, dst_parent, false) {
        Ok(fd) => fd,
        Err(err) => return err,
    };
    match lstat_at(&src_parent_fd, &src_name) {
        Ok(stat) if is_symlink_stat(&stat) => {
            return response(StatusCode::FORBIDDEN, "symbolic links are not allowed", []);
        }
        Ok(_) => {}
        Err(_) => return response(StatusCode::NOT_FOUND, "not found", []),
    }
    if let Ok(stat) = lstat_at(&dst_parent_fd, &dst_name) {
        if is_symlink_stat(&stat) {
            return response(StatusCode::FORBIDDEN, "symbolic links are not allowed", []);
        }
    }
    let result = unsafe {
        libc::renameat(
            src_parent_fd.as_raw_fd(),
            src_name.as_ptr(),
            dst_parent_fd.as_raw_fd(),
            dst_name.as_ptr(),
        )
    };
    if result < 0 {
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
        let server = tokio::spawn(serve_listener(
            listener,
            WebDavState {
                config: files.config.subscribe(),
                connections: Arc::new(Semaphore::new(4)),
            },
            receiver,
        ));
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
