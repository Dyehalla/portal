use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use portal_runtime::management::CommandResponse;
use zeroize::{Zeroize, Zeroizing};

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOKEN_FILE_BYTES: u64 = 1024;

/// Send one management command to the loopback HTTP API with its bearer-token file.
pub(crate) fn send(
    address: &str,
    token_file: &str,
    command: &mut String,
) -> Result<String, String> {
    let response = exchange(address, token_file, Some(command.as_bytes()));
    command.zeroize();
    let (status, body) = response?;
    let reply: CommandResponse = serde_json::from_slice(&body)
        .map_err(|error| format!("invalid JSON response from local API: {error}"))?;
    if (200..300).contains(&status) {
        Ok(reply.message)
    } else {
        Err(format!(
            "local API returned HTTP {status}: {}",
            reply.message
        ))
    }
}

/// Fetch the authenticated runtime snapshot for commands that need peer addresses.
pub(crate) fn snapshot(address: &str, token_file: &str) -> Result<serde_json::Value, String> {
    let (status, body) = exchange(address, token_file, None)?;
    if !(200..300).contains(&status) {
        return Err(format!("local API returned HTTP {status}"));
    }
    serde_json::from_slice(&body).map_err(|e| format!("invalid snapshot JSON: {e}"))
}

fn exchange(
    address: &str,
    token_file: &str,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    let address = parse_address(address)?;
    let token = read_token(token_file)?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))
        .map_err(|error| format!("could not connect to local API {address}: {error}"))?;
    let (request, content, timeout) = match body {
        Some(body) => (
            "POST /api/v1/command",
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ),
            Duration::from_secs(48),
        ),
        None => (
            "GET /api/v1/snapshot",
            String::new(),
            Duration::from_secs(10),
        ),
    };
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| format!("could not configure API connection: {error}"))?;
    let deadline = Instant::now() + timeout;
    let headers = Zeroizing::new(format!(
        "{request} HTTP/1.0\r\nHost: {address}\r\nAuthorization: Bearer {}\r\n{content}Connection: close\r\n\r\n",
        token.as_str(),
    ));
    stream
        .write_all(headers.as_bytes())
        .and_then(|()| stream.write_all(body.unwrap_or_default()))
        .and_then(|()| stream.flush())
        .map_err(|error| format!("could not send API request: {error}"))?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err("timed out reading API response".into());
        };
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                if response.len().saturating_add(read) > MAX_RESPONSE_BYTES {
                    return Err("API response is too large".into());
                }
                response.extend_from_slice(&chunk[..read]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("could not read API response: {error}")),
        }
    }
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("invalid HTTP response from local API")?;
    let headers = std::str::from_utf8(&response[..header_end]).map_err(|_| {
        if body.is_some() {
            "invalid HTTP response headers from local API"
        } else {
            "invalid HTTP status from local API"
        }
    })?;
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or("invalid HTTP status from local API")?;
    Ok((status, response.split_off(header_end + 4)))
}

/// Build a login link whose fragment is consumed locally by the web panel.
pub(crate) fn web_url(address: &str, token_file: &str) -> Result<Zeroizing<String>, String> {
    let address = parse_address(address)?;
    let token = read_token(token_file)?;
    Ok(Zeroizing::new(format!(
        "http://{address}/#token={}",
        token.as_str()
    )))
}

pub(crate) fn is_listening(address: &str) -> Result<bool, String> {
    let address = parse_address(address)?;
    match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => Ok(false),
        Err(error) => Err(format!("Could not reach local API {address}: {error}")),
    }
}

fn parse_address(address: &str) -> Result<SocketAddr, String> {
    let address = address
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid --api address: {error}"))?;
    if !address.ip().is_loopback() {
        return Err("--api must use a loopback address".into());
    }
    Ok(address)
}

fn read_token(token_file: &str) -> Result<Zeroizing<String>, String> {
    let map_open_err = |error: std::io::Error| match error.kind() {
        std::io::ErrorKind::NotFound => format!(
            "API token file {token_file} was not found. Use `sudo portal web` to start the default agent, or --token-file PATH matching a running agent's api_token_file. Its startup output also contains a login link."
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "Cannot read API token file {token_file}. Run `sudo portal web` or use --token-file PATH for this agent."
        ),
        _ => format!("could not read API token file {token_file}: {error}"),
    };
    let file = File::open(token_file).map_err(map_open_err)?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("could not inspect API token file {token_file}: {error}"))?;
    if !metadata.is_file() {
        return Err(format!("API token file {token_file} must be a regular file"));
    }
    let mut raw = Vec::new();
    file.take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|error| format!("could not read API token file {token_file}: {error}"))?;
    let token_bytes = Zeroizing::new(raw);
    if token_bytes.len() as u64 > MAX_TOKEN_FILE_BYTES {
        return Err(format!("API token file {token_file} is too large"));
    }
    let valid_token = std::str::from_utf8(&token_bytes)
        .ok()
        .map(str::trim)
        .filter(|token| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    valid_token
        .map(|token| Zeroizing::new(token.to_owned()))
        .ok_or_else(|| format!("API token file {token_file} must contain a 64-character hex token"))
}
