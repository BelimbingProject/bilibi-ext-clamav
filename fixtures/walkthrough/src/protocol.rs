//! The scanner against a stand-in clamd that speaks clamd's socket protocol
//! (`zVERSION`, `zINSTREAM`), over a Unix socket and over loopback TCP. It
//! needs no database and no ClamAV. Each check prints PASS or FAIL; any FAIL
//! exits non-zero.
//!
//! The stand-in answers `stream: OK`, `stream: Win.Test.EICAR_HDB-1 FOUND`
//! for a stream holding the EICAR test file, `INSTREAM size limit exceeded.
//! ERROR` past its 1 MiB limit (closing without reading the rest, as clamd
//! does), and, when told to, an error, no answer at all, or a reply that is
//! not clamd's (to VERSION, or to INSTREAM). The checks also read the
//! warnings the scanner sends to the server log.
use crate::{eicar, Proof, Result};
use bilibi_clamav_scanner::{Address, Clamd, Config};
use bilibi_media::{ScanFacts, Scanner, Verdict};
use std::{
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
/// How long these checks let one scan run before cutting it off, the way
/// Media does after its `media.scan.timeout_seconds`.
const TIMEOUT: Duration = Duration::from_secs(2);
/// The fixed text of two warnings an operator sees in the server log
/// (`docs/install.md`, "If something is wrong", and `scanner/README.md`,
/// "Logging").
const REFUSED: &str = "clamd refused a file as larger than its StreamMaxLength.";
const STOPPED: &str = "clamd stopped answering; new files wait as pending and retry.";

const NORMAL: u8 = 0;
const ERROR: u8 = 1;
const SILENT: u8 = 2;
/// Answers VERSION with a line that is not clamd's.
const STRANGER: u8 = 3;
/// INSTREAM replies that are not clamd's answer for a stream, each with its
/// mode: another kind of server, and an OK or a FOUND that is not in clamd's
/// exact `stream: OK` or `stream: <signature> FOUND` form.
const NOT_CLAMD: [(u8, &str); 5] = [
    (4, "HTTP/1.1 400 Bad Request"),
    (5, "OK"),
    (6, "x: OK"),
    (7, "1: stream: OK"),
    (8, "stream:  FOUND"),
];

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
    let mode = fake.mode.load(Ordering::Relaxed);
    let reply: String = match command.as_slice() {
        b"zVERSION" if mode == STRANGER => "SSH-2.0-OpenSSH_9.9".into(),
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
            match mode {
                ERROR => "Can't allocate memory ERROR".into(),
                SILENT => {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                _ => match NOT_CLAMD.iter().find(|(forged, _)| *forged == mode) {
                    Some((_, reply)) => (*reply).into(),
                    None if infected => format!("stream: {SIGNATURE} FOUND"),
                    None => "stream: OK".into(),
                },
            }
        }
        _ => "UNKNOWN COMMAND".into(),
    };
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.write_all(b"\0").await;
}

fn scanner(address: Address, max_bytes: u64) -> Clamd {
    Clamd::new(Config { address, max_bytes })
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

    let logged: Arc<Mutex<Vec<&'static str>>> = Arc::default();
    let sink = logged.clone();
    bilibi_module_registry::install_log_sink(move |event| {
        if let Ok(mut logged) = sink.lock() {
            logged.push(event.template);
        }
    });
    let count = |line: &str| {
        logged.lock().map_or(0, |logged| {
            logged.iter().filter(|seen| **seen == line).count()
        })
    };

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
    let at_socket = format!("unix:{}", socket.display());
    let at_port = format!("tcp:127.0.0.1:{port}");
    for local in [
        at_socket.as_str(),
        at_port.as_str(),
        "tcp:127.0.0.1:3310",
        "tcp:127.8.9.10:3310",
        "tcp:[::1]:3310",
    ] {
        proof.check(
            Address::parse(local).map(|address| address.to_string()) == Ok(local.to_owned()),
            &format!("{local:?} is an address on this machine"),
        );
    }
    for wrong in [
        "/run/clamav/clamd.ctl",
        "unix:clamd.ctl",
        "tcp:localhost",
        "tcp::3310",
        "tcp:host:0",
        "tcp:127.0.0.1:0",
        "clamd",
    ] {
        proof.check(
            Address::parse(wrong).is_err(),
            &format!("{wrong:?} is refused with a reason"),
        );
    }
    for remote in [
        "tcp:10.0.0.5:3310",
        "tcp:0.0.0.0:3310",
        "tcp:[2001:db8::5]:3310",
        "tcp:localhost:3310",
        "tcp:clamd.internal:3310",
    ] {
        proof.check(
            Address::parse(remote).is_err(),
            &format!("{remote:?} is refused: only a loopback address, written as numbers"),
        );
    }
    proof.check(
        bilibi_clamav_scanner::DEFAULT_MAX_BYTES == 25 * 1024 * 1024,
        "the default size limit is 25 MiB",
    );

    let unix = scanner(Address::parse(&at_socket)?, MAX_BYTES);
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
        verdict == Verdict::Unavailable && started.elapsed() < TIMEOUT && count(REFUSED) == 1,
        "a file past clamd's StreamMaxLength is Unavailable, answered at once, and the log says clamd refused it",
    );
    let verdict = scan(&unix, &pattern(2 * LIMIT)).await;
    proof.check(
        verdict == Verdict::Unavailable && count(REFUSED) == 1 && count(STOPPED) == 0,
        "a second such file is Unavailable too, and the log does not repeat the line",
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
    for (mode, reply) in NOT_CLAMD {
        fake.mode.store(mode, Ordering::Relaxed);
        proof.check(
            scan(&unix, b"any file").await == Verdict::Unavailable,
            &format!("the reply {reply:?} is not clamd's answer for a stream, so Unavailable"),
        );
    }
    fake.mode.store(STRANGER, Ordering::Relaxed);
    let before = fake.connections.load(Ordering::Relaxed);
    let verdict = scan(&unix, b"any file").await;
    proof.check(
        verdict == Verdict::Unavailable
            && fake.connections.load(Ordering::Relaxed) == before + 1
            && unix.version() == VERSION,
        "a VERSION answer that is not clamd's is Unavailable, and the file is never sent",
    );
    fake.mode.store(NORMAL, Ordering::Relaxed);
    proof.check(
        scan(&unix, b"A clean note.\n").await == Verdict::Clean,
        "once clamd answers again, a clean file is Clean",
    );
    fake.mode.store(SILENT, Ordering::Relaxed);
    let stopped = count(STOPPED);
    let cut_off = tokio::time::timeout(TIMEOUT, scan(&unix, b"any file"))
        .await
        .is_err();
    proof.check(
        cut_off && count(STOPPED) == stopped + 1,
        "a clamd that never answers gives no verdict before Media cuts the scan off, and the log says clamd stopped answering",
    );
    let cut_off = tokio::time::timeout(TIMEOUT, scan(&unix, b"any file"))
        .await
        .is_err();
    proof.check(
        cut_off && count(STOPPED) == stopped + 1,
        "a second scan that is cut off does not repeat the line",
    );
    fake.mode.store(NORMAL, Ordering::Relaxed);

    println!("== over loopback TCP");
    let tcp = scanner(Address::parse(&at_port)?, MAX_BYTES);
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
    let missing = Address::parse(&format!("unix:{}", folder.join("absent.ctl").display()))?;
    proof.check(
        scan(&scanner(missing, MAX_BYTES), b"any file").await == Verdict::Unavailable,
        "a socket file that does not exist is Unavailable",
    );
    let closed = TcpListener::bind("127.0.0.1:0").await?;
    let closed_port = closed.local_addr()?.port();
    drop(closed);
    let unreachable = scanner(
        Address::parse(&format!("tcp:127.0.0.1:{closed_port}"))?,
        MAX_BYTES,
    );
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
