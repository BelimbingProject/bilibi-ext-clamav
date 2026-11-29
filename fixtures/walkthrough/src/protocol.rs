//! The scanner against a stand-in clamd that speaks clamd's socket protocol
//! (`zVERSION`, `zINSTREAM`), over a Unix socket and over TCP. It needs no
//! database and no ClamAV. Each check prints PASS or FAIL; any FAIL exits
//! non-zero.
//!
//! The stand-in answers `stream: OK`, `stream: Win.Test.EICAR_HDB-1 FOUND`
//! for a stream holding the EICAR test file, `INSTREAM size limit exceeded.
//! ERROR` past its 1 MiB limit (closing without reading the rest, as clamd
//! does), and, when told to, an error, no answer at all, or a reply that is
//! not clamd's.
use crate::{eicar, Proof, Result};
use bilibi_clamav_scanner::{Address, Clamd, Config};
use bilibi_media::{ScanFacts, Scanner, Verdict};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UnixListener},
};

const VERSION: &str = "ClamAV 1.4.1/27470/Fri Nov 29 09:00:00 2026";
const SIGNATURE: &str = "Win.Test.EICAR_HDB-1";
/// The stand-in's StreamMaxLength.
const LIMIT: usize = 1024 * 1024;
/// The scanner's own limit in these checks: above the stand-in's, so the
/// stand-in's size-limit reply can be seen.
const MAX_BYTES: u64 = 4 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(2);

const NORMAL: u8 = 0;
const ERROR: u8 = 1;
const SILENT: u8 = 2;
const GARBAGE: u8 = 3;

/// What the stand-in saw and how it answers next.
#[derive(Default)]
struct Fake {
    mode: AtomicU8,
    connections: AtomicUsize,
    /// The last whole stream it received, and in how many chunks.
    received: Mutex<(Vec<u8>, usize)>,
}

async fn command(stream: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut command = Vec::new();
    loop {
        let byte = stream.read_u8().await?;
        if byte == 0 {
            return Ok(command);
        }
        command.push(byte);
    }
}

async fn serve(fake: Arc<Fake>, mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    fake.connections.fetch_add(1, Ordering::Relaxed);
    let Ok(command) = command(&mut stream).await else {
        return;
    };
    let reply: String = match command.as_slice() {
        b"zVERSION" => VERSION.into(),
        b"zINSTREAM" => {
            let (mut bytes, mut chunks) = (Vec::new(), 0);
            loop {
                let Ok(length) = stream.read_u32().await else {
                    return;
                };
                if length == 0 {
                    break;
                }
                let mut chunk = vec![0; length as usize];
                if stream.read_exact(&mut chunk).await.is_err() {
                    return;
                }
                chunks += 1;
                bytes.extend_from_slice(&chunk);
                if bytes.len() > LIMIT {
                    let _ = stream
                        .write_all(b"INSTREAM size limit exceeded. ERROR\0")
                        .await;
                    return;
                }
            }
            let test = eicar();
            let infected = bytes.windows(test.len()).any(|window| window == test);
            if let Ok(mut received) = fake.received.lock() {
                *received = (bytes, chunks);
            }
            match fake.mode.load(Ordering::Relaxed) {
                ERROR => "Can't allocate memory ERROR".into(),
                SILENT => {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                GARBAGE => "HTTP/1.1 400 Bad Request".into(),
                _ if infected => format!("stream: {SIGNATURE} FOUND"),
                _ => "stream: OK".into(),
            }
        }
        _ => "UNKNOWN COMMAND".into(),
    };
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.write_all(b"\0").await;
}

fn scanner(address: Address, max_bytes: u64) -> Clamd {
    Clamd::new(Config {
        address,
        max_bytes,
        timeout: TIMEOUT,
    })
}

async fn scan(scanner: &Clamd, bytes: &[u8]) -> Verdict {
    let facts = ScanFacts {
        mime_type: Some("text/plain"),
        size: bytes.len() as u64,
    };
    scanner.scan(bytes, facts).await
}

/// Bytes that are not all the same, so a reordered chunk would show.
fn pattern(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 31 % 251) as u8).collect()
}

pub async fn run() -> Result<()> {
    let mut proof = Proof::default();
    let folder =
        std::env::temp_dir().join(format!("bilibi-clamav-walkthrough-{}", std::process::id()));
    std::fs::create_dir_all(&folder)?;
    let socket = folder.join("clamd.ctl");
    let _ = std::fs::remove_file(&socket);

    let fake = Arc::new(Fake::default());
    let unix = UnixListener::bind(&socket)?;
    let shared = fake.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = unix.accept().await {
            tokio::spawn(serve(shared.clone(), stream));
        }
    });
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let port = tcp.local_addr()?.port();
    let shared = fake.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            tokio::spawn(serve(shared.clone(), stream));
        }
    });

    println!("== addresses");
    let parsed = Address::parse(&format!("unix:{}", socket.display()));
    proof.check(
        parsed.as_ref().ok() == Some(&Address::Unix(socket.clone())),
        "unix:<path> names a socket file",
    );
    proof.check(
        Address::parse("tcp:127.0.0.1:3310") == Ok(Address::Tcp("127.0.0.1:3310".into())),
        "tcp:<host>:<port> names a TCP address",
    );
    for wrong in [
        "/run/clamav/clamd.ctl",
        "unix:clamd.ctl",
        "tcp:localhost",
        "tcp::3310",
        "tcp:host:0",
        "clamd",
    ] {
        proof.check(
            Address::parse(wrong).is_err(),
            &format!("{wrong:?} is refused with a reason"),
        );
    }
    proof.check(
        bilibi_clamav_scanner::DEFAULT_MAX_BYTES == 25 * 1024 * 1024,
        "the default size limit is 25 MiB",
    );

    let unix = scanner(Address::Unix(socket.clone()), MAX_BYTES);
    println!("== over a Unix socket");
    proof.check(unix.name() == "clamav", "the scanner is named clamav");
    proof.check(
        unix.max_bytes() == Some(MAX_BYTES),
        "max_bytes is the configured limit",
    );
    proof.check(
        unix.version() == "unknown",
        "the version is unknown before clamd answered",
    );
    proof.check(
        scan(&unix, b"A clean note.\n").await == Verdict::Clean,
        "a clean file is Clean (stream: OK)",
    );
    proof.check(
        unix.version() == VERSION,
        "the version is clamd's VERSION answer",
    );
    proof.check(
        scan(&unix, &eicar()).await
            == Verdict::Infected {
                signature: SIGNATURE.into(),
            },
        "the EICAR test file is Infected with clamd's signature name",
    );
    let big = pattern(300 * 1024);
    let verdict = scan(&unix, &big).await;
    let (received, chunks) = fake.received.lock().map(|r| r.clone()).unwrap_or_default();
    proof.check(
        verdict == Verdict::Clean && received == big && chunks > 1,
        &format!("a 300 KiB file arrives whole, in {chunks} size-prefixed chunks"),
    );
    let started = Instant::now();
    let verdict = scan(&unix, &pattern(2 * LIMIT)).await;
    proof.check(
        verdict == Verdict::Unavailable && started.elapsed() < TIMEOUT,
        "a file past clamd's StreamMaxLength is Unavailable (size limit exceeded), answered at once",
    );
    let before = fake.connections.load(Ordering::Relaxed);
    let verdict = scan(&unix, &pattern(MAX_BYTES as usize + 1)).await;
    proof.check(
        verdict == Verdict::Unavailable && fake.connections.load(Ordering::Relaxed) == before,
        "a file over max_bytes is Unavailable and never sent",
    );
    fake.mode.store(ERROR, Ordering::Relaxed);
    proof.check(
        scan(&unix, b"any file").await == Verdict::Unavailable,
        "an ERROR reply is Unavailable",
    );
    fake.mode.store(GARBAGE, Ordering::Relaxed);
    proof.check(
        scan(&unix, b"any file").await == Verdict::Unavailable,
        "a reply that is not clamd's is Unavailable",
    );
    fake.mode.store(SILENT, Ordering::Relaxed);
    let started = Instant::now();
    let verdict = scan(&unix, b"any file").await;
    let waited = started.elapsed();
    proof.check(
        verdict == Verdict::Unavailable
            && waited >= TIMEOUT
            && waited < TIMEOUT + Duration::from_secs(2),
        &format!(
            "no answer is Unavailable after the timeout ({} ms)",
            waited.as_millis()
        ),
    );
    fake.mode.store(NORMAL, Ordering::Relaxed);

    println!("== over TCP");
    let tcp = scanner(Address::Tcp(format!("127.0.0.1:{port}")), MAX_BYTES);
    proof.check(
        scan(&tcp, b"A clean note.\n").await == Verdict::Clean,
        "a clean file is Clean",
    );
    proof.check(
        scan(&tcp, &eicar()).await
            == Verdict::Infected {
                signature: SIGNATURE.into(),
            },
        "the EICAR test file is Infected",
    );
    proof.check(
        tcp.version() == VERSION,
        "the version is clamd's VERSION answer",
    );

    println!("== clamd not running");
    let missing: PathBuf = folder.join("absent.ctl");
    proof.check(
        scan(&scanner(Address::Unix(missing), MAX_BYTES), b"any file").await
            == Verdict::Unavailable,
        "a socket file that does not exist is Unavailable",
    );
    let closed = TcpListener::bind("127.0.0.1:0").await?;
    let closed_port = closed.local_addr()?.port();
    drop(closed);
    let unreachable = scanner(Address::Tcp(format!("127.0.0.1:{closed_port}")), MAX_BYTES);
    proof.check(
        scan(&unreachable, b"any file").await == Verdict::Unavailable,
        "a TCP port nothing listens on is Unavailable",
    );
    proof.check(
        unreachable.refresh_version().await.is_err() && unreachable.version() == "unknown",
        "an unreachable clamd leaves the version unknown",
    );

    let _ = std::fs::remove_dir_all(&folder);
    proof.finish()
}
