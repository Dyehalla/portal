//! Browser terminal session limits, PTY helpers, and framed TCP wire protocol.
//!
//! The target agent serves interactive PTY shells directly over the Portal
//! WireGuard tunnel using this lightweight framed protocol, eliminating any
//! dependency on an external SSH daemon or manual Linux login prompts.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, unix::AsyncFd};

pub(crate) const MAX_INPUT_FRAME: usize = 64 * 1024;
pub(crate) const MAX_OUTPUT_FRAME: usize = 16 * 1024;
pub(crate) const SESSION_TTL_SECONDS: u64 = 30;
pub(crate) const MAX_SESSIONS: usize = 8;
pub(crate) const IDLE_TIMEOUT_SECONDS: u64 = 900;

const MAX_ERROR_FRAME: usize = 4096;

const TAG_OPEN: u8 = 0x01;
const TAG_DATA: u8 = 0x02;
const TAG_RESIZE: u8 = 0x03;
const TAG_CLOSE: u8 = 0x04;
const TAG_READY: u8 = 0x10;
const TAG_OUTPUT: u8 = 0x11;
const TAG_EXIT: u8 = 0x12;
const TAG_ERROR: u8 = 0x13;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    Open { cols: u16, rows: u16 },
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
    Ready,
    Output(Vec<u8>),
    Exit(i32),
    Error(String),
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> io::Result<()> {
    let mut header = [0u8; 5];
    match frame {
        Frame::Open { cols, rows } => {
            header[0] = TAG_OPEN;
            header[1..5].copy_from_slice(&4u32.to_be_bytes());
            let mut body = [0u8; 4];
            body[0..2].copy_from_slice(&cols.to_be_bytes());
            body[2..4].copy_from_slice(&rows.to_be_bytes());
            writer.write_all(&header).await?;
            writer.write_all(&body).await?;
        }
        Frame::Data(bytes) => {
            if bytes.len() > MAX_INPUT_FRAME {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "input frame too large",
                ));
            }
            header[0] = TAG_DATA;
            header[1..5].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
            writer.write_all(&header).await?;
            writer.write_all(bytes).await?;
        }
        Frame::Resize { cols, rows } => {
            header[0] = TAG_RESIZE;
            header[1..5].copy_from_slice(&4u32.to_be_bytes());
            let mut body = [0u8; 4];
            body[0..2].copy_from_slice(&cols.to_be_bytes());
            body[2..4].copy_from_slice(&rows.to_be_bytes());
            writer.write_all(&header).await?;
            writer.write_all(&body).await?;
        }
        Frame::Close => {
            header[0] = TAG_CLOSE;
            writer.write_all(&header).await?;
        }
        Frame::Ready => {
            header[0] = TAG_READY;
            writer.write_all(&header).await?;
        }
        Frame::Output(bytes) => {
            if bytes.len() > MAX_OUTPUT_FRAME {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "output frame too large",
                ));
            }
            header[0] = TAG_OUTPUT;
            header[1..5].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
            writer.write_all(&header).await?;
            writer.write_all(bytes).await?;
        }
        Frame::Exit(code) => {
            header[0] = TAG_EXIT;
            header[1..5].copy_from_slice(&4u32.to_be_bytes());
            writer.write_all(&header).await?;
            writer.write_all(&code.to_be_bytes()).await?;
        }
        Frame::Error(message) => {
            let bytes = message.as_bytes();
            let capped = &bytes[..bytes.len().min(MAX_ERROR_FRAME)];
            header[0] = TAG_ERROR;
            header[1..5].copy_from_slice(&(capped.len() as u32).to_be_bytes());
            writer.write_all(&header).await?;
            writer.write_all(capped).await?;
        }
    }
    writer.flush().await
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Frame>> {
    let mut header = [0u8; 5];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    let max_len = match tag {
        TAG_OPEN | TAG_RESIZE | TAG_EXIT => 4,
        TAG_CLOSE | TAG_READY => 0,
        TAG_DATA => MAX_INPUT_FRAME,
        TAG_OUTPUT => MAX_OUTPUT_FRAME,
        TAG_ERROR => MAX_ERROR_FRAME,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown terminal frame tag",
            ));
        }
    };
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "terminal frame exceeds size limit",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    match tag {
        TAG_OPEN if len == 4 => Ok(Some(Frame::Open {
            cols: u16::from_be_bytes([payload[0], payload[1]]),
            rows: u16::from_be_bytes([payload[2], payload[3]]),
        })),
        TAG_DATA => Ok(Some(Frame::Data(payload))),
        TAG_RESIZE if len == 4 => Ok(Some(Frame::Resize {
            cols: u16::from_be_bytes([payload[0], payload[1]]),
            rows: u16::from_be_bytes([payload[2], payload[3]]),
        })),
        TAG_CLOSE => Ok(Some(Frame::Close)),
        TAG_READY => Ok(Some(Frame::Ready)),
        TAG_OUTPUT => Ok(Some(Frame::Output(payload))),
        TAG_EXIT if len == 4 => Ok(Some(Frame::Exit(i32::from_be_bytes([
            payload[0], payload[1], payload[2], payload[3],
        ])))),
        TAG_ERROR => Ok(Some(Frame::Error(
            String::from_utf8_lossy(&payload).into_owned(),
        ))),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed terminal frame length",
        )),
    }
}

pub(crate) fn clamp_dimension(value: Option<u64>, default: u16, min: u16, max: u16) -> u16 {
    value
        .and_then(|v| u16::try_from(v).ok())
        .map(|v| v.clamp(min, max))
        .unwrap_or(default)
}

pub(crate) fn open_pty(cols: u16, rows: u16) -> io::Result<(OwnedFd, OwnedFd)> {
    let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
    if unsafe { libc::grantpt(master.as_raw_fd()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unlockpt(master.as_raw_fd()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut name = [0 as libc::c_char; 128];
    if unsafe { libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let slave_raw =
        unsafe { libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if slave_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };
    let _ = set_pty_size(&master, cols, rows);
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((master, slave))
}

pub(crate) fn set_pty_size(master: &OwnedFd, cols: u16, rows: u16) -> io::Result<()> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &size) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) async fn read_pty(pty: &AsyncFd<OwnedFd>, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut guard = pty.readable().await?;
        match guard.try_io(|inner| {
            let read = unsafe {
                libc::read(
                    inner.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if read < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EIO) {
                    Ok(0)
                } else {
                    Err(error)
                }
            } else {
                Ok(read as usize)
            }
        }) {
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

pub(crate) async fn write_pty_all(pty: &AsyncFd<OwnedFd>, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let mut guard = pty.writable().await?;
        match guard.try_io(|inner| {
            let written = unsafe {
                libc::write(
                    inner.as_raw_fd(),
                    data.as_ptr().cast(),
                    data.len(),
                )
            };
            if written < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(written as usize)
            }
        }) {
            Ok(Ok(0)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write to terminal PTY",
                ));
            }
            Ok(Ok(written)) => data = &data[written..],
            Ok(Err(error)) => return Err(error),
            Err(_would_block) => continue,
        }
    }
    Ok(())
}
