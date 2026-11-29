//! The clamd socket protocol, as far as the scanner needs it: `zVERSION` and
//! `zINSTREAM`. Written from ClamAV's public protocol documentation
//! (<https://docs.clamav.net/manual/Usage/Scanning.html#clamd>); no ClamAV
//! code is linked, copied or adapted here.
//!
//! A `z` command ends with a NUL byte, and so does clamd's reply. INSTREAM
//! sends the file as chunks, each a 4-byte big-endian length then that many
//! bytes, and ends with a zero length. clamd answers `stream: OK`,
//! `stream: <signature> FOUND`, or `<message> ERROR` (for example
//! `INSTREAM size limit exceeded. ERROR` when the file is larger than its
//! `StreamMaxLength`), then closes the connection.
use std::{fmt, io, net::SocketAddr, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UnixStream},
};

/// Bytes per INSTREAM chunk. clamd accepts any size up to its
/// `StreamMaxLength`; 64 KiB keeps each write small.
const CHUNK: usize = 64 * 1024;
/// The longest reply read. clamd's replies are one short line; anything
/// longer is not clamd.
const REPLY_LIMIT: usize = 4 * 1024;
/// How long opening the socket may take. clamd is on this machine, so a
/// connection that is not open by then will not open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Where clamd listens, always on this machine: a socket file or a loopback
/// TCP port. clamd has no encryption, so [`Address::parse`] is the only way
/// to make one and it refuses every other machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Address(Target);

#[derive(Clone, Debug, Eq, PartialEq)]
enum Target {
    /// A local socket file, `unix:/run/clamav/clamd.ctl`.
    Unix(PathBuf),
    /// A loopback IP address and port, `tcp:127.0.0.1:3310` or `tcp:[::1]:3310`.
    Tcp(SocketAddr),
}
impl Address {
    /// `unix:<absolute path>` or `tcp:<loopback IP address>:<port>`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if let Some(path) = text.strip_prefix("unix:") {
            if !path.starts_with('/') {
                return Err(format!(
                    "{text:?}: a unix: address names an absolute socket path, such as unix:/run/clamav/clamd.ctl"
                ));
            }
            return Ok(Self(Target::Unix(PathBuf::from(path))));
        }
        if let Some(target) = text.strip_prefix("tcp:") {
            return target
                .parse::<SocketAddr>()
                .ok()
                .filter(|target| target.ip().is_loopback() && target.port() > 0)
                .map(|target| Self(Target::Tcp(target)))
                .ok_or_else(|| {
                    format!(
                        "{text:?}: a tcp: address names a loopback address and port on this machine, written as numbers, such as tcp:127.0.0.1:3310 or tcp:[::1]:3310. Host names and other machines are refused, because clamd has no encryption and the file bytes would cross the network unprotected"
                    )
                });
        }
        Err(format!(
            "{text:?}: start the address with unix: (a socket file) or tcp: (a loopback address and port)"
        ))
    }
}
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Target::Unix(path) => write!(f, "unix:{}", path.display()),
            Target::Tcp(target) => write!(f, "tcp:{target}"),
        }
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// One clamd connection; clamd answers one command per connection.
async fn connect(address: &Address) -> io::Result<Box<dyn Io>> {
    let open = async {
        let stream: Box<dyn Io> = match &address.0 {
            Target::Unix(path) => Box::new(UnixStream::connect(path).await?),
            Target::Tcp(target) => {
                let stream = TcpStream::connect(*target).await?;
                stream.set_nodelay(true)?;
                Box::new(stream)
            }
        };
        Ok::<_, io::Error>(stream)
    };
    tokio::time::timeout(CONNECT_TIMEOUT, open)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "clamd did not accept the connection in time",
            )
        })?
}

/// Read one reply: up to its NUL, or to the end if clamd closes first.
async fn reply(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut reply = Vec::new();
    let mut buffer = [0u8; 512];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        if let Some(end) = buffer[..read].iter().position(|byte| *byte == 0) {
            reply.extend_from_slice(&buffer[..end]);
            break;
        }
        reply.extend_from_slice(&buffer[..read]);
        if reply.len() > REPLY_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "clamd's reply is too long",
            ));
        }
    }
    if reply.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "clamd closed the connection without a reply",
        ));
    }
    Ok(String::from_utf8_lossy(&reply).trim().to_owned())
}

/// `zVERSION`: the engine and signature version, such as
/// `ClamAV 1.4.1/27470/Tue Nov 26 09:35:33 2024`. Any other reply is not
/// clamd's and is an error.
pub(crate) async fn version(address: &Address) -> io::Result<String> {
    let mut stream = connect(address).await?;
    stream.write_all(b"zVERSION\0").await?;
    let text = reply(&mut stream).await?;
    if !text.starts_with("ClamAV ") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("not clamd's version reply: {text}"),
        ));
    }
    Ok(text)
}

/// What clamd said about one stream.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Answer {
    Clean,
    Found(String),
    /// clamd refused the stream as larger than its `StreamMaxLength`.
    TooLarge,
    /// Any other `ERROR` reply, or a reply that is not clamd's.
    Error(String),
}

/// Classify one INSTREAM reply. Only exactly `stream: OK` is clean and only
/// `stream: <signature> FOUND` is a finding; any other text is an error.
pub(crate) fn answer(reply: &str) -> Answer {
    let reply = reply.trim();
    if reply.ends_with("ERROR") {
        if reply.contains("size limit exceeded") {
            return Answer::TooLarge;
        }
        return Answer::Error(reply.to_owned());
    }
    let Some(body) = reply.strip_prefix("stream: ") else {
        return Answer::Error(reply.to_owned());
    };
    if body == "OK" {
        return Answer::Clean;
    }
    if let Some(signature) = body.strip_suffix(" FOUND") {
        let signature = signature.trim();
        if !signature.is_empty() {
            return Answer::Found(signature.to_owned());
        }
    }
    Answer::Error(reply.to_owned())
}

/// `zINSTREAM`: send the bytes in size-prefixed chunks and read the answer.
pub(crate) async fn instream(address: &Address, bytes: &[u8]) -> io::Result<Answer> {
    let mut stream = connect(address).await?;
    let sent = send(&mut stream, bytes).await;
    // clamd stops reading and answers as soon as a stream passes its limit,
    // so a write can fail after the reply is already waiting: read it first.
    match (reply(&mut stream).await, sent) {
        (Ok(text), _) => Ok(answer(&text)),
        (Err(_), Err(error)) | (Err(error), Ok(())) => Err(error),
    }
}

async fn send(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    stream.write_all(b"zINSTREAM\0").await?;
    for chunk in bytes.chunks(CHUNK) {
        let length = u32::try_from(chunk.len()).map_err(io::Error::other)?;
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(chunk).await?;
    }
    stream.write_all(&0u32.to_be_bytes()).await?;
    stream.flush().await
}
