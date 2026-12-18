use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use reqwest::{Client, Method, StatusCode, Url, header};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde::{Serialize, de::DeserializeOwned};
use tokio::net::TcpSocket;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::model::*;

/// Ensure the process-wide `rustls` ring crypto provider is installed before
/// constructing any `reqwest` or `rustls` client.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

const MAX_RESPONSE: usize = 4 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Clone)]
struct MarkedTransport {
    fwmark: u32,
    host: String,
    port: u16,
    tls: TlsConnector,
    cached_addrs: Arc<RwLock<Vec<SocketAddr>>>,
}

impl MarkedTransport {
    fn new(
        base: &Url,
        ca_file: Option<&Path>,
        fwmark: u32,
    ) -> Result<Self, String> {
        let host = base
            .host_str()
            .ok_or("coordinator URL missing host")?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = base.port_or_known_default().unwrap_or(443);
        // Validate ServerName upfront so TLS SNI and cert verification always work.
        let _ = ServerName::try_from(host.clone())
            .map_err(|_| "invalid coordinator TLS host name")?;

        let mut roots = rustls::RootCertStore::empty();
        if let Some(path) = ca_file {
            let pem =
                std::fs::read(path).map_err(|e| format!("could not read coordinator CA: {e}"))?;
            let certs = CertificateDer::pem_slice_iter(&pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "invalid coordinator CA PEM")?;
            if certs.is_empty() {
                return Err("coordinator CA file is empty".into());
            }
            for cert in certs {
                roots
                    .add(cert)
                    .map_err(|_| "invalid coordinator CA certificate")?;
            }
        } else {
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
        }
        let tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let initial_addrs = resolve_host_blocking(&host, port);
        Ok(Self {
            fwmark,
            host,
            port,
            tls: TlsConnector::from(Arc::new(tls_config)),
            cached_addrs: Arc::new(RwLock::new(initial_addrs)),
        })
    }

    async fn send(
        &self,
        method: Method,
        url: &Url,
        token: &str,
        body_bytes: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ClientError> {
        tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.send_inner(method, url, token, body_bytes),
        )
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    async fn send_inner(
        &self,
        method: Method,
        url: &Url,
        token: &str,
        body_bytes: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ClientError> {
        let stream = self.connect_tcp().await?;
        let server_name =
            ServerName::try_from(self.host.clone()).map_err(|_| ClientError::Tls)?;
        let tls_stream = self
            .tls
            .connect(server_name, stream)
            .await
            .map_err(|e| {
                if e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>()) {
                    ClientError::Tls
                } else {
                    ClientError::Transport
                }
            })?;

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|_| ClientError::Transport)?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        };
        let host_header = match url.port() {
            Some(p) => {
                if self.host.contains(':') {
                    format!("[{}]:{p}", self.host)
                } else {
                    format!("{}:{p}", self.host)
                }
            }
            None => {
                if self.host.contains(':') {
                    format!("[{}]", self.host)
                } else {
                    self.host.clone()
                }
            }
        };

        let http_method =
            http::Method::from_bytes(method.as_str().as_bytes()).map_err(|_| ClientError::InvalidResponse)?;
        let mut req_builder = http::Request::builder()
            .method(http_method)
            .uri(path_and_query)
            .header(http::header::HOST, host_header)
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .header(http::header::CONNECTION, "close");
        let body = if let Some(bytes) = body_bytes {
            req_builder = req_builder.header(http::header::CONTENT_TYPE, "application/json");
            Full::new(Bytes::from(bytes))
        } else {
            Full::new(Bytes::new())
        };
        let request = req_builder
            .body(body)
            .map_err(|_| ClientError::InvalidResponse)?;

        let mut response = sender
            .send_request(request)
            .await
            .map_err(|_| ClientError::Transport)?;

        let status = response.status();
        if status == http::StatusCode::UNAUTHORIZED {
            return Err(ClientError::Unauthorized);
        }
        if !status.is_success() {
            return Err(ClientError::Http(status.as_u16()));
        }
        if let Some(len) = response
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            && len > MAX_RESPONSE
        {
            return Err(ClientError::InvalidResponse);
        }

        let mut bytes = Vec::new();
        while let Some(frame) = response
            .body_mut()
            .frame()
            .await
            .transpose()
            .map_err(|_| ClientError::Transport)?
        {
            if let Ok(data) = frame.into_data() {
                if bytes.len() + data.len() > MAX_RESPONSE {
                    return Err(ClientError::InvalidResponse);
                }
                bytes.extend_from_slice(&data);
            }
        }
        Ok(bytes)
    }

    async fn connect_tcp(&self) -> Result<tokio::net::TcpStream, ClientError> {
        let mut addrs = self
            .cached_addrs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if addrs.is_empty() {
            addrs = self.refresh_addrs().await;
        }
        for addr in &addrs {
            if let Ok(stream) = connect_marked_tcp(*addr, self.fwmark).await {
                return Ok(stream);
            }
        }
        // Fallback: refresh DNS once in case coordinator IP changed.
        let refreshed = self.refresh_addrs().await;
        for addr in refreshed {
            if let Ok(stream) = connect_marked_tcp(addr, self.fwmark).await {
                return Ok(stream);
            }
        }
        Err(ClientError::Transport)
    }

    async fn refresh_addrs(&self) -> Vec<SocketAddr> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            let addrs = vec![SocketAddr::new(ip, self.port)];
            *self.cached_addrs.write().unwrap_or_else(|e| e.into_inner()) = addrs.clone();
            return addrs;
        }
        let target = format!("{}:{}", self.host, self.port);
        if let Ok(Ok(iter)) =
            tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host(target)).await
        {
            let addrs: Vec<SocketAddr> = iter.collect();
            if !addrs.is_empty() {
                *self.cached_addrs.write().unwrap_or_else(|e| e.into_inner()) = addrs.clone();
                return addrs;
            }
        }
        self.cached_addrs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

fn resolve_host_blocking(host: &str, port: u16) -> Vec<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, port)];
    }
    (host, port)
        .to_socket_addrs()
        .map(|iter| iter.collect())
        .unwrap_or_default()
}

async fn connect_marked_tcp(
    addr: SocketAddr,
    fwmark: u32,
) -> Result<tokio::net::TcpStream, ClientError> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(|_| ClientError::Transport)?;
    #[cfg(target_os = "linux")]
    {
        let value: libc::c_uint = fwmark;
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&value as *const libc::c_uint).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(ClientError::Transport);
        }
    }
    let _ = fwmark;
    tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(addr))
        .await
        .map_err(|_| ClientError::Timeout)?
        .map_err(|_| ClientError::Transport)
}

#[derive(Clone)]
pub struct CoordinatorClient {
    http: Client,
    marked: Option<MarkedTransport>,
    base: Url,
    token: Arc<Zeroizing<String>>,
}

#[derive(Debug)]
pub enum ClientError {
    Unauthorized,
    Http(u16),
    Transport,
    Tls,
    Timeout,
    InvalidResponse,
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("coordinator rejected device credentials"),
            Self::Http(code) => write!(f, "coordinator returned HTTP {code}"),
            Self::Transport => f.write_str("coordinator HTTPS request failed"),
            Self::Tls => f.write_str("coordinator TLS certificate was not accepted"),
            Self::Timeout => f.write_str("coordinator request timed out"),
            Self::InvalidResponse => f.write_str("invalid or oversized coordinator response"),
        }
    }
}
impl std::error::Error for ClientError {}

/// Validate and canonicalize an origin without constructing a TLS client.
pub fn coordinator_origin(address: &str) -> Result<String, String> {
    let base = Url::parse(address).map_err(|_| "invalid coordinator URL")?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
        || base.path() != "/"
    {
        return Err(
            "coordinator URL must be an HTTPS origin without credentials, path, query or fragment"
                .into(),
        );
    }
    Ok(base.origin().ascii_serialization())
}

impl CoordinatorClient {
    pub fn new(address: &str, token: String, ca_file: Option<&Path>) -> Result<Self, String> {
        Self::new_with_fwmark(address, token, ca_file, None)
    }

    pub fn new_with_fwmark(
        address: &str,
        token: String,
        ca_file: Option<&Path>,
        fwmark: Option<u32>,
    ) -> Result<Self, String> {
        let token = Zeroizing::new(token);
        let base =
            Url::parse(&coordinator_origin(address)?).map_err(|_| "invalid coordinator URL")?;
        if !(token.starts_with("dev_") || token.starts_with("usr_"))
            || token.len() != 68
            || !token.as_bytes()[4..].iter().all(u8::is_ascii_hexdigit)
        {
            return Err("invalid coordinator token format".into());
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        let marked = fwmark
            .map(|mark| MarkedTransport::new(&base, ca_file, mark))
            .transpose()?;
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT);
        if let Some(path) = ca_file {
            let pem =
                std::fs::read(path).map_err(|e| format!("could not read coordinator CA: {e}"))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|_| "invalid coordinator CA PEM")?;
            if certs.is_empty() {
                return Err("coordinator CA file is empty".into());
            }
            builder = builder.tls_certs_only(certs);
        }
        Ok(Self {
            http: builder
                .build()
                .map_err(|_| "could not create coordinator HTTPS client")?,
            marked,
            base,
            token: Arc::new(token),
        })
    }

    async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<T, ClientError> {
        let url = self
            .base
            .join(path)
            .map_err(|_| ClientError::InvalidResponse)?;
        self.request_url(method, url, body).await
    }

    async fn request_url<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<&impl Serialize>,
    ) -> Result<T, ClientError> {
        let bytes = Zeroizing::new(self.send(method, url, body).await?);
        serde_json::from_slice(&bytes).map_err(|_| ClientError::InvalidResponse)
    }

    async fn send(
        &self,
        method: Method,
        url: Url,
        body: Option<&impl Serialize>,
    ) -> Result<Vec<u8>, ClientError> {
        if let Some(marked) = &self.marked {
            let body_bytes = body
                .map(|b| serde_json::to_vec(b).map_err(|_| ClientError::InvalidResponse))
                .transpose()?;
            return marked
                .send(method, &url, self.token.as_str(), body_bytes)
                .await;
        }
        let mut auth = header::HeaderValue::from_str(&format!("Bearer {}", self.token.as_str()))
            .map_err(|_| ClientError::InvalidResponse)?;
        auth.set_sensitive(true);
        let mut request = self
            .http
            .request(method, url)
            .header(header::AUTHORIZATION, auth);
        if let Some(body) = body {
            request = request.json(body);
        }
        let mut response = request.send().await.map_err(|error| {
            if error.is_timeout() {
                return ClientError::Timeout;
            }
            use std::error::Error;
            let mut source = error.source();
            while let Some(cause) = source {
                if cause.downcast_ref::<rustls::Error>().is_some()
                    || cause
                        .downcast_ref::<std::io::Error>()
                        .and_then(|e| e.get_ref())
                        .is_some_and(|e| e.is::<rustls::Error>())
                {
                    return ClientError::Tls;
                }
                source = cause
                    .downcast_ref::<std::io::Error>()
                    .and_then(|e| {
                        e.get_ref()
                            .map(|inner| inner as &(dyn std::error::Error + 'static))
                    })
                    .or_else(|| cause.source());
            }
            ClientError::Transport
        })?;
        match response.status() {
            StatusCode::UNAUTHORIZED => return Err(ClientError::Unauthorized),
            status if !status.is_success() => return Err(ClientError::Http(status.as_u16())),
            _ => {}
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE as u64)
        {
            return Err(ClientError::InvalidResponse);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ClientError::Transport)? {
            if bytes.len() + chunk.len() > MAX_RESPONSE {
                return Err(ClientError::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    /// Host from the authenticated HTTPS origin, for automatic STUN and relay discovery.
    pub fn coordinator_host(&self) -> String {
        self.base
            .host_str()
            .expect("validated origin")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned()
    }

    pub async fn register_user(&self, name: &str) -> Result<RegisteredUser, ClientError> {
        self.request(
            Method::POST,
            "/api/v1/registration",
            Some(&RegisterUser { name: name.into() }),
        )
        .await
    }

    pub async fn desired_policy(&self) -> Result<Option<DesiredPolicy>, ClientError> {
        self.request(Method::GET, "/api/v1/device/desired-policy", None::<&()>)
            .await
    }
    pub async fn acknowledge_policy(&self, revision: u64) -> Result<DesiredPolicy, ClientError> {
        self.request(
            Method::POST,
            "/api/v1/device/policy-ack",
            Some(&serde_json::json!({"revision":revision})),
        )
        .await
    }
    pub async fn owner_policy(&self, id: &str) -> Result<DesiredPolicy, ClientError> {
        Self::validate_id(id)?;
        self.request(
            Method::GET,
            &format!("/api/v1/devices/{id}/policy"),
            None::<&()>,
        )
        .await
    }
    pub async fn save_owner_policy(
        &self,
        id: &str,
        request: &PublishPolicy,
    ) -> Result<DesiredPolicy, ClientError> {
        Self::validate_id(id)?;
        self.request(
            Method::PUT,
            &format!("/api/v1/devices/{id}/policy"),
            Some(request),
        )
        .await
    }
    pub async fn rename_device(&self, id: &str, name: &str) -> Result<Device, ClientError> {
        Self::validate_id(id)?;
        self.request(
            Method::PUT,
            &format!("/api/v1/devices/{id}/name"),
            Some(&RegisterUser { name: name.into() }),
        )
        .await
    }
    pub async fn revoke_device(&self, id: &str) -> Result<(), ClientError> {
        Self::validate_id(id)?;
        self.send(
            Method::DELETE,
            self.base
                .join(&format!("/api/v1/devices/{id}"))
                .map_err(|_| ClientError::InvalidResponse)?,
            None::<&()>,
        )
        .await
        .map(|_| ())
    }
    fn validate_id(id: &str) -> Result<(), ClientError> {
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        {
            return Err(ClientError::InvalidResponse);
        }
        Ok(())
    }

    pub async fn me(&self) -> Result<User, ClientError> {
        self.request(Method::GET, "/api/v1/me", None::<&()>).await
    }

    pub async fn access_requests(&self) -> Result<Vec<AccessRequest>, ClientError> {
        self.request(Method::GET, "/api/v1/access-requests", None::<&()>)
            .await
    }
    pub async fn request_access(
        &self,
        request: &RequestAccess,
    ) -> Result<AccessRequest, ClientError> {
        self.request(Method::POST, "/api/v1/access-requests", Some(request))
            .await
    }
    pub async fn decide_access(
        &self,
        id: &str,
        accept: bool,
    ) -> Result<AccessRequest, ClientError> {
        Self::validate_id(id)?;
        self.request(
            Method::POST,
            &format!("/api/v1/access-requests/{id}/response"),
            Some(&DecideAccess { accept }),
        )
        .await
    }
    pub async fn devices(&self) -> Result<Vec<Device>, ClientError> {
        self.request(Method::GET, "/api/v1/devices", None::<&()>)
            .await
    }

    pub async fn enroll_device(
        &self,
        device: &RegisterDevice,
        access_token: &str,
    ) -> Result<RegisteredDevice, ClientError> {
        self.request(
            Method::POST,
            "/api/v1/enrollment",
            Some(&serde_json::json!({"device":device,"access_token":access_token})),
        )
        .await
    }

    pub async fn register_device(
        &self,
        request: &RegisterDevice,
    ) -> Result<RegisteredDevice, ClientError> {
        self.request(Method::POST, "/api/v1/devices", Some(request))
            .await
    }

    pub async fn network_map(
        &self,
        previous: Option<&NetworkMap>,
    ) -> Result<NetworkMap, ClientError> {
        self.network_map_with_wait(previous, 25).await
    }

    pub async fn network_map_with_wait(
        &self,
        previous: Option<&NetworkMap>,
        wait_seconds: u64,
    ) -> Result<NetworkMap, ClientError> {
        let mut url = self
            .base
            .join("/api/v1/network-map")
            .expect("constant path");
        if let Some(map) = previous {
            let wait = wait_seconds.clamp(1, 25);
            url.query_pairs_mut()
                .append_pair("after", &map.revision.to_string())
                .append_pair("generation", &map.generation)
                .append_pair("wait_seconds", &wait.to_string());
        }
        self.request_url(Method::GET, url, None::<&()>).await
    }

    pub async fn endpoints(
        &self,
        endpoints: Vec<std::net::SocketAddr>,
    ) -> Result<Device, ClientError> {
        self.request(
            Method::PUT,
            "/api/v1/device/endpoints",
            Some(&UpdateEndpoints { endpoints }),
        )
        .await
    }

    pub async fn publish_services(&self, services: &ServicePorts) -> Result<(), ClientError> {
        self.request(Method::PUT, "/api/v1/device/services", Some(services))
            .await
    }

    pub async fn publish_exit(&self, exit: &PublishExit) -> Result<(), ClientError> {
        self.request(Method::PUT, "/api/v1/device/exit", Some(exit))
            .await
    }

    pub async fn publish_policy(
        &self,
        request: &PublishPolicy,
    ) -> Result<DevicePolicy, ClientError> {
        self.request(Method::PUT, "/api/v1/device/policy", Some(request))
            .await
    }

    pub async fn incoming(&self) -> Result<IncomingConnections, ClientError> {
        self.request(
            Method::GET,
            "/api/v1/p2p/requests?wait_seconds=25",
            None::<&()>,
        )
        .await
    }

    pub async fn relay_session(&self) -> Result<relay_protocol::Session, ClientError> {
        self.request(Method::POST, "/api/v1/relay/session", None::<&()>)
            .await
    }

    pub async fn connect(&self, peer_device_id: String) -> Result<ConnectionInfo, ClientError> {
        self.request(
            Method::POST,
            "/api/v1/p2p/requests",
            Some(&RequestConnection { peer_device_id }),
        )
        .await
    }

    pub async fn respond(
        &self,
        id: &str,
        accept: bool,
    ) -> Result<Option<ConnectionInfo>, ClientError> {
        Self::validate_id(id)?;
        let url = self
            .base
            .join(&format!("/api/v1/p2p/requests/{id}/response"))
            .map_err(|_| ClientError::InvalidResponse)?;
        let body = self
            .send(Method::POST, url, Some(&RespondConnection { accept }))
            .await?;
        if accept {
            serde_json::from_slice(&body)
                .map(Some)
                .map_err(|_| ClientError::InvalidResponse)
        } else {
            Ok(None)
        }
    }
}
