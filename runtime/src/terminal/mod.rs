use std::ffi::CString;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::config::TerminalConfig;
use crate::services::NetworkService;
use portal_net::model::TERMINAL_SERVICE;

use self::session::{Frame, open_pty, read_frame, read_pty, set_pty_size, write_frame, write_pty_all};

pub(crate) mod session;
pub(crate) mod api;

/// Built-in interactive PTY terminal server bound only to Portal virtual addresses.
pub(crate) struct TerminalSupervisor {
    config: TerminalConfig,
    tasks: Vec<JoinHandle<()>>,
    shutdown: Option<watch::Sender<bool>>,
    bound: Vec<IpAddr>,
    last_exit: Option<String>,
}

pub(crate) fn register(services: &mut crate::services::Services, config: TerminalConfig) {
    if config.enabled {
        services.register(TerminalSupervisor::new(config));
    }
}

impl TerminalSupervisor {
    pub(crate) fn snapshot(&self) -> crate::snapshot::Terminal {
        crate::snapshot::Terminal {
            service: self.snapshot_status(),
            user: self.user().to_owned(),
            last_exit: self.last_exit().map(str::to_owned),
        }
    }

    pub(crate) fn new(config: TerminalConfig) -> Self {
        Self {
            config,
            tasks: Vec::new(),
            shutdown: None,
            bound: Vec::new(),
            last_exit: None,
        }
    }

    pub(crate) fn status(&self) -> &'static str {
        if self.ready() {
            "running"
        } else if self.last_exit.is_some() {
            "failed"
        } else {
            "stopped"
        }
    }

    pub(crate) fn listen_port(&self) -> u16 {
        self.config.listen_port
    }

    pub(crate) fn user(&self) -> &str {
        &self.config.user
    }

    pub(crate) fn set_user(
        &mut self,
        user: &str,
        save: impl FnOnce(&str) -> Result<(), String>,
    ) -> Result<(), String> {
        validate_login_account(user)?;
        if self.user() == user {
            return Ok(());
        }
        self.shutdown()?;
        save(user)?;
        self.config.user = user.to_owned();
        self.last_exit = None;
        Ok(())
    }

    pub(crate) fn last_exit(&self) -> Option<&str> {
        self.last_exit.as_deref()
    }

    fn run(&mut self, addresses: &[IpAddr]) -> Result<(), String> {
        if !self.config.enabled {
            return Ok(());
        }
        if self.bound == addresses && self.ready() {
            return Ok(());
        }
        self.shutdown()?;
        if addresses.is_empty() {
            return Ok(());
        }
        let mut listeners = Vec::new();
        for &ip in addresses {
            let std_listener =
                std::net::TcpListener::bind(SocketAddr::new(ip, self.config.listen_port))
                    .map_err(|e| {
                        format!(
                            "could not bind terminal service on {ip}:{}: {e}",
                            self.config.listen_port
                        )
                    })?;
            std_listener
                .set_nonblocking(true)
                .map_err(|e| e.to_string())?;
            let listener = TcpListener::from_std(std_listener).map_err(|e| e.to_string())?;
            listeners.push(listener);
        }
        let (shutdown, _) = watch::channel(false);
        let sessions = Arc::new(Semaphore::new(self.config.max_sessions.max(1) as usize));
        let config = Arc::new(self.config.clone());
        self.tasks = listeners
            .into_iter()
            .map(|listener| {
                tokio::spawn(serve_listener(
                    listener,
                    config.clone(),
                    sessions.clone(),
                    shutdown.subscribe(),
                ))
            })
            .collect();
        self.shutdown = Some(shutdown);
        self.bound = addresses.to_vec();
        self.last_exit = None;
        Ok(())
    }

    pub(crate) fn shutdown(&mut self) -> Result<(), String> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        for task in self.tasks.drain(..) {
            task.abort();
        }
        self.bound.clear();
        Ok(())
    }
}

impl NetworkService for TerminalSupervisor {
    fn id(&self) -> &'static str {
        TERMINAL_SERVICE
    }

    fn port(&self) -> u16 {
        self.listen_port()
    }

    fn ready(&self) -> bool {
        !self.tasks.is_empty() && self.tasks.iter().all(|task| !task.is_finished())
    }

    fn status(&self) -> &'static str {
        TerminalSupervisor::status(self)
    }

    fn reconcile(&mut self, addresses: &[IpAddr]) -> Result<(), String> {
        let result = self.run(addresses);
        if let Err(error) = &result {
            self.last_exit = Some(error.clone());
        }
        result
    }

    fn stop(&mut self) -> Result<(), String> {
        self.shutdown()
    }
}

async fn serve_listener(
    listener: TcpListener,
    config: Arc<TerminalConfig>,
    sessions: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let stream = tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let config = config.clone();
        let sessions = sessions.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(handle_session(stream, config, sessions, shutdown));
    }
}

async fn handle_session(
    stream: TcpStream,
    config: Arc<TerminalConfig>,
    sessions: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (mut reader, mut writer) = stream.into_split();
    let Ok(_permit) = sessions.try_acquire_owned() else {
        let _ = write_frame(
            &mut writer,
            &Frame::Error("Достигнут лимит терминальных сессий на устройстве".into()),
        )
        .await;
        return;
    };

    let (cols, rows) = match tokio::time::timeout(Duration::from_secs(5), read_frame(&mut reader))
        .await
    {
        Ok(Ok(Some(Frame::Open { cols, rows }))) => (cols.clamp(20, 500), rows.clamp(5, 200)),
        _ => {
            let _ = write_frame(
                &mut writer,
                &Frame::Error("Некорректное рукопожатие терминала".into()),
            )
            .await;
            return;
        }
    };

    let account = resolve_shell_account(&config.user);
    let (pty_master, pty_slave) = match open_pty(cols, rows) {
        Ok(pair) => pair,
        Err(error) => {
            let _ = write_frame(
                &mut writer,
                &Frame::Error(format!("Не удалось выделить PTY: {error}")),
            )
            .await;
            return;
        }
    };

    let (stdin_fd, stdout_fd, stderr_fd) = match (
        pty_slave.try_clone(),
        pty_slave.try_clone(),
        pty_slave.try_clone(),
    ) {
        (Ok(i), Ok(o), Ok(e)) => (i, o, e),
        _ => {
            let _ = write_frame(
                &mut writer,
                &Frame::Error("Не удалось настроить потоки PTY".into()),
            )
            .await;
            return;
        }
    };
    drop(pty_slave);

    let mut command = Command::new(&account.shell);
    if is_login_capable_shell(&account.shell) {
        command.arg("-l");
    }
    let workdir = if Path::new(&account.home).is_dir() {
        account.home.as_str()
    } else {
        "/"
    };
    command
        .current_dir(workdir)
        .env("TERM", "xterm-256color")
        .env("HOME", &account.home)
        .env("USER", &account.name)
        .env("LOGNAME", &account.name)
        .env("SHELL", &account.shell)
        .stdin(Stdio::from(stdin_fd))
        .stdout(Stdio::from(stdout_fd))
        .stderr(Stdio::from(stderr_fd))
        .kill_on_drop(true);

    let target_uid = account.uid;
    let target_gid = account.gid;
    let target_user_c = CString::new(account.name.as_str()).ok();
    let current_euid = unsafe { libc::geteuid() };

    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if current_euid == 0 && target_uid != 0 {
                if let Some(ref cname) = target_user_c {
                    let _ = libc::initgroups(cname.as_ptr(), target_gid as libc::gid_t);
                }
                if libc::setgid(target_gid) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(target_uid) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = write_frame(
                &mut writer,
                &Frame::Error(format!("Не удалось запустить оболочку {}: {error}", account.shell)),
            )
            .await;
            return;
        }
    };

    let pty = match AsyncFd::new(pty_master) {
        Ok(pty) => pty,
        Err(error) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = write_frame(
                &mut writer,
                &Frame::Error(format!("Не удалось подключиться к PTY: {error}")),
            )
            .await;
            return;
        }
    };

    if write_frame(&mut writer, &Frame::Ready).await.is_err() {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return;
    }

    let mut output_buffer = vec![0u8; session::MAX_OUTPUT_FRAME];
    let idle_timeout = Duration::from_secs(u64::from(config.idle_timeout_seconds.max(10)));
    let mut idle = Box::pin(tokio::time::sleep(idle_timeout));
    let mut exit_status: Option<i32> = None;

    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            status = child.wait() => {
                exit_status = Some(status.ok().and_then(|s| s.code()).unwrap_or(1));
                // Drain any final buffered PTY output briefly before sending Exit.
                while let Ok(Ok(size)) = tokio::time::timeout(
                    Duration::from_millis(50),
                    read_pty(&pty, &mut output_buffer),
                )
                .await
                {
                    if size == 0 {
                        break;
                    }
                    if write_frame(&mut writer, &Frame::Output(output_buffer[..size].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                break;
            }
            frame = read_frame(&mut reader) => {
                match frame {
                    Ok(Some(Frame::Data(bytes))) => {
                        if write_pty_all(&pty, &bytes).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Frame::Resize { cols, rows })) => {
                        let _ = set_pty_size(pty.get_ref(), cols.clamp(20, 500), rows.clamp(5, 200));
                    }
                    Ok(Some(Frame::Close)) | Ok(None) | Err(_) => break,
                    _ => continue,
                }
            }
            result = read_pty(&pty, &mut output_buffer) => {
                match result {
                    Ok(0) => {
                        let code = match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
                            Ok(Ok(status)) => status.code().unwrap_or(1),
                            _ => {
                                let _ = child.kill().await;
                                let _ = child.wait().await;
                                1
                            }
                        };
                        exit_status = Some(code);
                        break;
                    }
                    Ok(size) => {
                        if write_frame(&mut writer, &Frame::Output(output_buffer[..size].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            _ = &mut idle => {
                let _ = write_frame(&mut writer, &Frame::Error("Сессия закрыта по таймауту".into())).await;
                break;
            }
        }
        idle.as_mut()
            .reset(tokio::time::Instant::now() + idle_timeout);
    }

    if let Some(code) = exit_status {
        let _ = write_frame(&mut writer, &Frame::Exit(code)).await;
    } else {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

#[derive(Clone, Debug)]
struct ShellAccount {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
    shell: String,
}

fn is_non_interactive_shell(shell: &str) -> bool {
    shell.is_empty()
        || shell.ends_with("/nologin")
        || shell.ends_with("/false")
        || shell == "/bin/false"
        || shell == "/usr/bin/false"
}

fn is_login_capable_shell(shell: &str) -> bool {
    matches!(
        Path::new(shell).file_name().and_then(|s| s.to_str()),
        Some("bash" | "zsh" | "sh" | "ash" | "dash" | "fish")
    )
}

fn pick_valid_shell(preferred: &str) -> String {
    if !is_non_interactive_shell(preferred) && Path::new(preferred).is_file() {
        return preferred.to_owned();
    }
    for candidate in ["/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/sh"] {
        if Path::new(candidate).is_file() {
            return candidate.to_owned();
        }
    }
    "/bin/sh".to_owned()
}

fn parse_passwd_entries() -> Vec<ShellAccount> {
    let Ok(content) = fs::read_to_string("/etc/passwd") else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 7 {
            continue;
        }
        let Ok(uid) = parts[2].parse::<u32>() else {
            continue;
        };
        let Ok(gid) = parts[3].parse::<u32>() else {
            continue;
        };
        entries.push(ShellAccount {
            name: parts[0].to_owned(),
            uid,
            gid,
            home: parts[5].to_owned(),
            shell: parts[6].to_owned(),
        });
    }
    entries
}

fn resolve_shell_account(configured_user: &str) -> ShellAccount {
    let entries = parse_passwd_entries();
    let finish = |mut acc: ShellAccount| {
        acc.shell = pick_valid_shell(&acc.shell);
        acc
    };

    // 1. Explicitly configured user if it exists on this host.
    if let Some(acc) = entries.iter().find(|e| e.name == configured_user) {
        return finish(acc.clone());
    }

    // 2. Invoking SUDO_USER if present.
    if let Ok(sudo_user) = std::env::var("SUDO_USER")
        && !sudo_user.is_empty()
        && sudo_user != "root"
        && let Some(acc) = entries.iter().find(|e| e.name == sudo_user)
    {
        return finish(acc.clone());
    }

    // 3. First regular interactive user (UID 1000..65534).
    if let Some(acc) = entries
        .iter()
        .find(|e| (1000..65534).contains(&e.uid) && !is_non_interactive_shell(&e.shell))
    {
        return finish(acc.clone());
    }

    // 4. Current process user (e.g. root on a bare VPS with no non-root accounts).
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    if let Some(acc) = entries.iter().find(|e| e.uid == euid) {
        return finish(acc.clone());
    }
    ShellAccount {
        name: if euid == 0 {
            "root".into()
        } else {
            "portal".into()
        },
        uid: euid,
        gid: egid,
        home: if euid == 0 {
            "/root".into()
        } else {
            "/".into()
        },
        shell: pick_valid_shell(""),
    }
}

pub(crate) fn valid_user_name(user: &str) -> bool {
    let bytes = user.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

fn validate_login_account(user: &str) -> Result<(), String> {
    if !valid_user_name(user) {
        return Err("Некорректное имя пользователя Linux".into());
    }
    let entries = parse_passwd_entries();
    let Some(account) = entries.iter().find(|e| e.name == user) else {
        return Err("Учётная запись Linux с таким именем не найдена".into());
    };
    if account.uid == 0 {
        return Err("Вход в терминал под учётной записью с UID 0 запрещён".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_user_update_persists_and_validates_account() {
        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join("runtime.json");
        fs::write(
            &config_path,
            r#"{"terminal":{"host_key_dir":"ssh","listen_port":32222},"files":{"root_dir":"/srv/shared"}}"#,
        )
        .unwrap();
        let config = crate::FileConfig::load(&config_path).unwrap();
        let mut terminal = TerminalSupervisor::new(config.terminal);
        let save = |user: &str| crate::FileConfig::save_terminal_user(&config_path, user);
        assert!(terminal.set_user("root", save).is_err());
        assert!(terminal.set_user("invalid user", save).is_err());
        assert!(
            terminal
                .set_user("nobody", |_| Err("write failed".into()))
                .is_err()
        );
        assert_eq!(terminal.user(), "portal");

        terminal.set_user("nobody", save).unwrap();
        assert_eq!(terminal.user(), "nobody");
        let reloaded = crate::FileConfig::load(&config_path).unwrap();
        assert_eq!(reloaded.terminal.user, "nobody");
        assert_eq!(reloaded.terminal.listen_port, 32222);
        assert_eq!(reloaded.files.root_dir, Path::new("/srv/shared"));
    }

    #[tokio::test]
    async fn builtin_pty_server_executes_command_over_tcp() {
        let config = TerminalConfig {
            listen_port: 0,
            ..TerminalConfig::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let sessions = Arc::new(Semaphore::new(2));
        let server = tokio::spawn(serve_listener(
            listener,
            Arc::new(config),
            sessions,
            shutdown_rx,
        ));

        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut reader, mut writer) = stream.into_split();
        write_frame(&mut writer, &Frame::Open { cols: 80, rows: 24 })
            .await
            .unwrap();
        assert_eq!(read_frame(&mut reader).await.unwrap(), Some(Frame::Ready));
        write_frame(
            &mut writer,
            &Frame::Data(b"echo PORTAL_PTY_OK; exit 0\n".to_vec()),
        )
        .await
        .unwrap();

        let mut output = Vec::new();
        let mut exit_code = None;
        while let Ok(Ok(Some(frame))) =
            tokio::time::timeout(Duration::from_secs(5), read_frame(&mut reader)).await
        {
            match frame {
                Frame::Output(bytes) => output.extend_from_slice(&bytes),
                Frame::Exit(code) => {
                    exit_code = Some(code);
                    break;
                }
                _ => break,
            }
        }
        assert!(
            String::from_utf8_lossy(&output).contains("PORTAL_PTY_OK"),
            "unexpected output: {}",
            String::from_utf8_lossy(&output)
        );
        assert_eq!(exit_code, Some(0));

        let _ = shutdown_tx.send(true);
        let _ = server.await;
    }
}
