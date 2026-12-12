use socket2::{Domain, SockAddr, Socket, Type};
use std::io::{self, BufRead, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const SIGNING_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REPLY_BYTES: usize = 4096;

pub fn connect(path: &Path) -> io::Result<UnixStream> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.connect_timeout(&SockAddr::unix(path)?, CONNECT_TIMEOUT)?;
    Ok(UnixStream::from(OwnedFd::from(socket)))
}

pub fn sign(mut socket: UnixStream, mut body: &[u8]) -> io::Result<[String; 3]> {
    let deadline = Instant::now() + SIGNING_TIMEOUT;
    while !body.is_empty() {
        socket.set_write_timeout(Some(remaining(deadline)?))?;
        let bytes_written = match socket.write(body) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if bytes_written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        body = &body[bytes_written..];
    }
    socket.shutdown(Shutdown::Write)?;

    let mut response = Vec::new();
    let mut chunk = [0; 512];
    let mut line_count = 0;
    while line_count < 3 && response.len() < MAX_REPLY_BYTES {
        socket.set_read_timeout(Some(remaining(deadline)?))?;
        let limit = chunk.len().min(MAX_REPLY_BYTES - response.len());
        let count = match socket.read(&mut chunk[..limit]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            break;
        }
        line_count += chunk[..count].iter().filter(|&&byte| byte == b'\n').count();
        response.extend_from_slice(&chunk[..count]);
    }
    if line_count < 3 && response.len() >= MAX_REPLY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Signing response exceeds size limit",
        ));
    }
    response
        .as_slice()
        .lines()
        .take(3)
        .collect::<io::Result<Vec<_>>>()?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "Incomplete signing response"))
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(remaining)
}
