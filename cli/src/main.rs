mod http_api;
mod options;
mod runtime_command;

mod cli {
    use crate::options::{
        encode_hex, first, parse_key_hex, parse_number, parse_options, read_key_file,
        validate_options,
    };
    use portal_runtime::management::{ManagementRequest, SecretText};
    use std::collections::HashMap;
    use std::env;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::process::Command;
    use zeroize::Zeroizing;

    pub(super) fn entry() -> Result<(), String> {
        let args = env::args().skip(1).collect::<Vec<_>>();
        let Some(command) = args.first().map(String::as_str) else {
            return web_command(&[]);
        };

        match command {
            "help" | "--help" | "-h" => {
                print_usage();
                Ok(())
            }
            "peer" => peer_command(&args[1..]),
            "endpoint" => endpoint_command(&args[1..]),
            "start" | "run" => crate::runtime_command::run_command(&args[1..]),
            "keygen" => crate::runtime_command::keygen_command(&args[1..]),
            "enroll" => crate::runtime_command::enroll_command(&args[1..]),
            "web" => web_command(&args[1..]),
            "connect" => {
                let options = parse_options(&args[1..], &[])?;
                validate_options(&options, &["api", "token-file", "device-id"], &[])?;
                let command = ManagementRequest::Connect {
                    peer_device_id: required(&options, "device-id")?.to_owned(),
                };
                print_operation(send_command(&options, &command)?)
            }
            "terminal" => terminal_command(&args[1..]),
            "stats" | "status" | "health" | "list" | "peer-stats" | "shutdown" => {
                control_command(command, &args[1..])
            }
            other => Err(format!("unknown command `{other}`; use `portal help`")),
        }
    }

    fn print_usage() {
        println!(
            "\
portal — start and manage Portal

Commands:
  portal                                     Same as portal web
  portal start [options]                      Start runtime in this terminal
  portal run [options]                        Same as portal start
  portal keygen [--private-key-file PATH]
  portal enroll [--config PATH] [--user-token-file PATH]
  portal peer upsert [--api IP:PORT] [--token-file PATH] --public-key HEX [--preshared-key-file PATH]
      [--endpoint ADDR] [--keepalive SECONDS] [--allowed-ip PREFIX ...]
  portal peer remove [--api IP:PORT] [--token-file PATH] --public-key HEX
  portal endpoint set|clear [--api IP:PORT] [--token-file PATH] --public-key HEX [--endpoint ADDR]
  portal status|health|stats|list|shutdown [--api IP:PORT] [--token-file PATH]
  portal peer-stats [--api IP:PORT] [--token-file PATH] --public-key HEX
  portal connect --device-id ID [--api IP:PORT] [--token-file PATH]
  portal terminal --device-id ID [--user USER] [--api IP:PORT] [--token-file PATH]
  portal web [--api IP:PORT] [--token-file PATH]  Get a login link; start if needed

portal web starts runtime with defaults if no agent is listening and no options were given.
Keep its terminal open; Ctrl+C stops the agent. Run with sudo for TUN setup.
Use portal start --help for agent options (including --config PATH).
Keys are 32 raw bytes or 64 hexadecimal characters.
The default API is 127.0.0.1:51821 and its token file is /run/portal.token."
        );
    }

    fn terminal_command(args: &[String]) -> Result<(), String> {
        let options = parse_options(args, &[])?;
        validate_options(&options, &["api", "token-file", "device-id", "user"], &[])?;
        let device_id = required(&options, "device-id")?;
        let (address, token_file) = api_target(&options);
        let connect = ManagementRequest::Connect {
            peer_device_id: device_id.to_owned(),
        };
        let _ = send_command(&options, &connect)?;
        let snapshot = crate::http_api::snapshot(address, token_file)?;
        let peer = snapshot
            .get("peers")
            .and_then(|peers| peers.as_array())
            .and_then(|peers| {
                peers
                    .iter()
                    .find(|peer| peer.get("device_id").and_then(|v| v.as_str()) == Some(device_id))
            })
            .ok_or("target device is absent from the current network map")?;
        if !peer
            .get("outgoing_services")
            .and_then(|value| value.as_array())
            .is_some_and(|ids| ids.iter().any(|id| id == "terminal"))
        {
            return Err("terminal access is not granted for this device".into());
        }
        if !matches!(
            peer.get("path").and_then(|v| v.as_str()),
            Some("direct" | "relayed")
        ) || snapshot["network"]["lease_active"] != true
        {
            return Err("target device has no confirmed path".into());
        }
        let port = peer
            .get("services")
            .and_then(|services| services.get("terminal"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u16::try_from(value).ok())
            .filter(|port| *port > 0)
            .ok_or("terminal service is unavailable on this device")?;
        let ip = peer
            .get("allowed_ips")
            .and_then(|v| v.as_array())
            .and_then(|ips| {
                ips.iter()
                    .filter_map(|v| v.as_str())
                    .find_map(|v| v.split('/').next()?.parse::<std::net::IpAddr>().ok())
            })
            .ok_or("target device has no virtual address")?;
        let user = options
            .get("user")
            .and_then(|v| first(v))
            .map(String::as_str)
            .unwrap_or("portal");
        let status = Command::new("ssh")
            .args(["-p", &port.to_string(), "--", &format!("{user}@{ip}")])
            .status()
            .map_err(|e| format!("could not start ssh: {e}"))?;
        std::process::exit(status.code().unwrap_or(1));
    }

    fn web_command(args: &[String]) -> Result<(), String> {
        if matches!(args, [arg] if matches!(arg.as_str(), "--help" | "-h")) {
            print_usage();
            return Ok(());
        }
        let options = parse_options(args, &[])?;
        validate_options(&options, &["api", "token-file"], &[])?;
        let (address, token_file) = api_target(&options);
        if !crate::http_api::is_listening(address)? {
            if options.is_empty() {
                eprintln!("Portal is not running. Starting the agent in this terminal…");
                return crate::runtime_command::run_command(&[]);
            }
            return Err(format!(
                "No agent is listening at {address}. Start it with `sudo portal start` (or `sudo portal start --config PATH`), then retry with its API address and token file."
            ));
        }
        let url = crate::http_api::web_url(address, token_file)?;
        let mut request =
            serde_json::to_string(&ManagementRequest::Health).map_err(|error| error.to_string())?;
        crate::http_api::send(address, token_file, &mut request)?;
        println!("{}", url.as_str());
        Ok(())
    }

    fn peer_command(args: &[String]) -> Result<(), String> {
        let Some(action) = args.first().map(String::as_str) else {
            return Err("usage: portal peer <upsert|remove> [--api IP:PORT] ...".into());
        };
        let options = parse_options(&args[1..], &[])?;
        match action {
            "upsert" => {
                validate_options(
                    &options,
                    &[
                        "api",
                        "token-file",
                        "public-key",
                        "preshared-key-file",
                        "endpoint",
                        "keepalive",
                        "allowed-ip",
                    ],
                    &["allowed-ip"],
                )?;
                let public_key = parse_key_hex(required(&options, "public-key")?)?;
                let psk = options
                    .get("preshared-key-file")
                    .and_then(|values| first(values))
                    .map(|path| read_key_file(Path::new(path)).map(Zeroizing::new))
                    .transpose()?;
                let endpoint = options
                    .get("endpoint")
                    .and_then(|values| first(values))
                    .map(|value| {
                        value
                            .parse::<SocketAddr>()
                            .map_err(|error| format!("invalid --endpoint: {error}"))
                    })
                    .transpose()?;
                let keepalive = options
                    .get("keepalive")
                    .and_then(|values| first(values))
                    .map(|value| parse_number(Some(value), 1_u64, "--keepalive"))
                    .transpose()?;
                if keepalive.is_some_and(|seconds| seconds == 0 || seconds > u16::MAX as u64) {
                    return Err("--keepalive must be between 1 and 65535 seconds".into());
                }
                let command = ManagementRequest::PeerUpsert {
                    public_key: encode_hex(&public_key),
                    preshared_key: psk.as_ref().map(|key| SecretText(encode_hex(key.as_ref()))),
                    endpoint,
                    keepalive_seconds: keepalive,
                    allowed_ips: options.get("allowed-ip").cloned().unwrap_or_default(),
                };
                let result = send_command(&options, &command)?;
                print_operation(result)
            }
            "remove" => {
                validate_options(&options, &["api", "token-file", "public-key"], &[])?;
                let key = parse_key_hex(required(&options, "public-key")?)?;
                let public_key = encode_hex(&key);
                let command = ManagementRequest::PeerRemove { public_key };
                let result = send_command(&options, &command)?;
                print_operation(result)
            }
            _ => Err(format!("unknown peer action `{action}`")),
        }
    }

    fn endpoint_command(args: &[String]) -> Result<(), String> {
        let Some(action) = args.first().map(String::as_str) else {
            return Err(
                "usage: portal endpoint <set|clear> [--api IP:PORT] --public-key HEX".into(),
            );
        };
        let options = parse_options(&args[1..], &[])?;
        let allowed: &[_] = match action {
            "set" => &["api", "token-file", "public-key", "endpoint"],
            "clear" => &["api", "token-file", "public-key"],
            _ => return Err(format!("unknown endpoint action `{action}`")),
        };
        validate_options(&options, allowed, &[])?;
        let public_key = encode_hex(&parse_key_hex(required(&options, "public-key")?)?);
        let command = if action == "set" {
            let endpoint = required(&options, "endpoint")?
                .parse::<SocketAddr>()
                .map_err(|error| format!("invalid --endpoint: {error}"))?;
            ManagementRequest::EndpointSet {
                public_key,
                endpoint,
            }
        } else {
            ManagementRequest::EndpointClear { public_key }
        };
        print_operation(send_command(&options, &command)?)
    }

    fn control_command(command: &str, args: &[String]) -> Result<(), String> {
        let options = parse_options(args, &[])?;
        if command == "peer-stats" {
            validate_options(&options, &["api", "token-file", "public-key"], &[])?;
        } else {
            validate_options(&options, &["api", "token-file"], &[])?;
        }
        let response = if command == "peer-stats" {
            let key = parse_key_hex(required(&options, "public-key")?)?;
            let public_key = encode_hex(&key);
            let request = ManagementRequest::PeerStats { public_key };
            send_command(&options, &request)?
        } else {
            let request = match command {
                "status" => ManagementRequest::Status,
                "health" => ManagementRequest::Health,
                "stats" => ManagementRequest::Stats,
                "list" => ManagementRequest::List,
                "shutdown" => ManagementRequest::Shutdown,
                _ => unreachable!("control_command is only called for known operations"),
            };
            send_command(&options, &request)?
        };
        print_operation(response)
    }

    /// Send a command to the local HTTP API using its address and bearer-token file.
    fn send_command(
        options: &HashMap<String, Vec<String>>,
        command: &ManagementRequest,
    ) -> Result<String, String> {
        let (address, token_file) = api_target(options);
        let mut request = serde_json::to_string(command)
            .map_err(|error| format!("could not encode API request: {error}"))?;
        crate::http_api::send(address, token_file, &mut request)
    }

    fn api_target(options: &HashMap<String, Vec<String>>) -> (&str, &str) {
        let address = options
            .get("api")
            .and_then(|values| first(values))
            .map(String::as_str)
            .unwrap_or("127.0.0.1:51821");
        let token_file = options
            .get("token-file")
            .and_then(|values| first(values))
            .map(String::as_str)
            .unwrap_or("/run/portal.token");
        (address, token_file)
    }

    fn print_operation(message: String) -> Result<(), String> {
        if !message.is_empty() {
            println!("{message}");
        }
        Ok(())
    }

    fn required<'a>(
        options: &'a HashMap<String, Vec<String>>,
        name: &str,
    ) -> Result<&'a str, String> {
        options
            .get(name)
            .and_then(|values| first(values))
            .map(String::as_str)
            .ok_or_else(|| format!("missing required option --{name}"))
    }
}

fn main() {
    if let Err(error) = cli::entry() {
        eprintln!("portal: {error}");
        std::process::exit(1);
    }
}
