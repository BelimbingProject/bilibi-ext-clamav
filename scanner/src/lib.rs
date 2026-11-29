//! ClamAV scanner for `base/media`'s scanner seam (`apps/base/media/README.md`,
//! "The scanner seam"). It streams each file to a separately installed clamd
//! with `zINSTREAM` over a local socket or TCP and maps the answer to a
//! [`Verdict`]. It links no libclamav and holds no ClamAV code (`NOTICE`).
//!
//! The service factory binds the scanner only when `BILIBI_CLAMAV_ADDRESS` is
//! set, so mounting this Extension alone changes nothing (`scanner/README.md`).
mod clamd;

use bilibi_media::{Media, ScanFacts, ScanFuture, Scanner, Verdict};
use bilibi_module_registry::{server_log, Layer, Module, RegistryError, Service, Services};
pub use clamd::Address;
use clamd::Answer;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

/// The module ID and its one service.
pub const MODULE: &str = "clamav/scanner";
pub const SERVICE: &str = "clamav/scanner.binding";
/// Where clamd listens: `unix:<path>` or `tcp:<host>:<port>`. Unset, no
/// scanner is bound.
pub const ADDRESS_VAR: &str = "BILIBI_CLAMAV_ADDRESS";
/// The largest file sent, in bytes.
pub const MAX_BYTES_VAR: &str = "BILIBI_CLAMAV_MAX_BYTES";
/// How long one scan may take, in seconds.
pub const TIMEOUT_VAR: &str = "BILIBI_CLAMAV_TIMEOUT_SECONDS";
/// 25 MiB: the `StreamMaxLength` the Debian and Ubuntu clamd packages set.
/// Keep this at or below clamd's own limit, or larger files always fail.
pub const DEFAULT_MAX_BYTES: u64 = 25 * 1024 * 1024;
/// Just under Media's default `media.scan.timeout_seconds` (60), so this
/// scanner answers `Unavailable` itself before Media cuts it off.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(55);
/// clamd's INSTREAM chunk length is 32 bits.
const MAX_BYTES_LIMIT: u64 = u32::MAX as u64;
/// The scanner name kept with every verdict.
const NAME: &str = "clamav";
/// Media keeps 1–64 printable characters of the version.
const VERSION_LIMIT: usize = 64;

/// How to reach clamd and what to send it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub address: Address,
    pub max_bytes: u64,
    pub timeout: Duration,
}
impl Config {
    /// Read the environment. `Ok(None)` when `BILIBI_CLAMAV_ADDRESS` is not
    /// set; a set but wrong value is an error, so a typo never quietly turns
    /// scanning off.
    pub fn from_env() -> Result<Option<Self>, String> {
        let read = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let Some(address) = read(ADDRESS_VAR) else {
            return Ok(None);
        };
        let address = Address::parse(&address).map_err(|e| format!("{ADDRESS_VAR}: {e}"))?;
        let max_bytes = match read(MAX_BYTES_VAR) {
            None => DEFAULT_MAX_BYTES,
            Some(text) => text
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=MAX_BYTES_LIMIT).contains(n))
                .ok_or_else(|| {
                    format!("{MAX_BYTES_VAR}: {text:?} is not a whole number of bytes from 1 to {MAX_BYTES_LIMIT}")
                })?,
        };
        let timeout = match read(TIMEOUT_VAR) {
            None => DEFAULT_TIMEOUT,
            Some(text) => text
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=600).contains(n))
                .map(Duration::from_secs)
                .ok_or_else(|| {
                    format!(
                        "{TIMEOUT_VAR}: {text:?} is not a whole number of seconds from 1 to 600"
                    )
                })?,
        };
        Ok(Some(Self {
            address,
            max_bytes,
            timeout,
        }))
    }
}

/// The scanner: one clamd at one address.
pub struct Clamd {
    config: Config,
    /// clamd's version from its last answer, "unknown" before the first.
    version: Mutex<String>,
    /// Whether the last exchange reached clamd, so an outage is logged once
    /// when it starts and once when it ends, not on every retry.
    reachable: AtomicBool,
    /// Whether the size-limit warning has been logged.
    warned_limit: AtomicBool,
}
impl Clamd {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            version: Mutex::new("unknown".into()),
            reachable: AtomicBool::new(true),
            warned_limit: AtomicBool::new(false),
        }
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    /// Ask clamd for its version now and keep it.
    pub async fn refresh_version(&self) -> std::io::Result<String> {
        let found = tokio::time::timeout(self.config.timeout, clamd::version(&self.config.address))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        let found: String = found
            .chars()
            .filter(|c| !c.is_control())
            .take(VERSION_LIMIT)
            .collect();
        let found = found.trim().to_owned();
        if let Ok(mut version) = self.version.lock() {
            version.clone_from(&found);
        }
        Ok(found)
    }
    async fn exchange(&self, bytes: &[u8]) -> std::io::Result<Answer> {
        // The version first, so each verdict names the signatures that made it.
        self.refresh_version().await?;
        clamd::instream(&self.config.address, bytes).await
    }
    fn reached(&self, reached: bool, error: Option<&dyn std::fmt::Display>) {
        let was = self.reachable.swap(reached, Ordering::Relaxed);
        match (was, reached, error) {
            (true, false, Some(error)) => server_log!(
                Warning,
                "clamd stopped answering; new files wait as pending and retry." =>
                "clamd at {} stopped answering ({error}); new files wait as pending and retry until it is back.",
                self.config.address
            ),
            (false, true, _) => eprintln!("clamd at {} answers again.", self.config.address),
            _ => {}
        }
    }
}
impl Scanner for Clamd {
    fn name(&self) -> &str {
        NAME
    }
    fn version(&self) -> String {
        self.version
            .lock()
            .map_or_else(|_| "unknown".into(), |version| version.clone())
    }
    fn max_bytes(&self) -> Option<u64> {
        Some(self.config.max_bytes)
    }
    fn scan<'a>(&'a self, bytes: &'a [u8], _facts: ScanFacts<'a>) -> ScanFuture<'a> {
        Box::pin(async move {
            // Media never sends a larger file; refuse one anyway rather than
            // send what clamd would refuse.
            if bytes.len() as u64 > self.config.max_bytes {
                return Verdict::Unavailable;
            }
            let answer = match tokio::time::timeout(self.config.timeout, self.exchange(bytes)).await
            {
                Ok(Ok(answer)) => answer,
                Ok(Err(error)) => {
                    self.reached(false, Some(&error));
                    return Verdict::Unavailable;
                }
                Err(_) => {
                    self.reached(false, Some(&"no answer in time"));
                    return Verdict::Unavailable;
                }
            };
            self.reached(true, None);
            match answer {
                Answer::Clean => Verdict::Clean,
                Answer::Found(signature) => Verdict::Infected { signature },
                Answer::TooLarge => {
                    if !self.warned_limit.swap(true, Ordering::Relaxed) {
                        server_log!(
                            Warning,
                            "clamd refused a file as larger than its StreamMaxLength." =>
                            "clamd at {} refused a {}-byte file as larger than its StreamMaxLength; set {MAX_BYTES_VAR} to clamd's StreamMaxLength or lower.",
                            self.config.address,
                            bytes.len()
                        );
                    }
                    Verdict::Unavailable
                }
                Answer::Error(reply) => {
                    server_log!(
                        Warning,
                        "clamd answered a scan with an error." =>
                        "clamd at {} answered a scan with an error: {reply}",
                        self.config.address
                    );
                    Verdict::Unavailable
                }
            }
        })
    }
}

/// What the factory did, as its service value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Binding {
    /// `BILIBI_CLAMAV_ADDRESS` is not set.
    Off,
    /// Bound to clamd at this address.
    Bound(Address),
}

fn bind(services: &Services) -> bilibi_module_registry::Result<bilibi_module_registry::Value> {
    let config = Config::from_env().map_err(|error| {
        RegistryError::Service(format!("ClamAV scanner configuration: {error}"))
    })?;
    let Some(config) = config else {
        server_log!(
            Warning,
            "ClamAV scanning is off because BILIBI_CLAMAV_ADDRESS is not set." =>
            "ClamAV scanning is off because {ADDRESS_VAR} is not set (for example unix:/run/clamav/clamd.ctl)."
        );
        return Ok(Arc::new(Binding::Off));
    };
    let address = config.address.clone();
    let scanner = Arc::new(Clamd::new(config));
    services
        .get::<Media>(bilibi_media::SERVICE)?
        .bind_scanner(scanner.clone())?;
    probe(scanner);
    Ok(Arc::new(Binding::Bound(address)))
}

/// Ask clamd for its version on a thread of its own, so a slow or missing
/// clamd never holds up boot, and say plainly what happened.
fn probe(scanner: Arc<Clamd>) {
    let spawned = std::thread::Builder::new()
        .name("clamav-probe".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            let result = match runtime {
                Ok(runtime) => runtime.block_on(scanner.refresh_version()),
                Err(error) => Err(error),
            };
            let address = &scanner.config.address;
            match result {
                Ok(version) => eprintln!("ClamAV scanner bound: clamd at {address} answers ({version})."),
                Err(error) => {
                    scanner.reachable.store(false, Ordering::Relaxed);
                    server_log!(
                        Warning,
                        "ClamAV scanner bound, but clamd is not reachable; new files wait as pending until it answers." =>
                        "ClamAV scanner bound, but clamd at {address} is not reachable ({error}); new files wait as pending until it answers. Is clamav-daemon running?"
                    );
                }
            }
        });
    if let Err(error) = spawned {
        eprintln!("ClamAV scanner bound; could not start the clamd check: {error}");
    }
}

inventory::submit! {
    Module {
        id: MODULE,
        layer: Layer::Extensions,
        dependencies: &["base/media"],
        migrations: &[],
        services: &[Service { id: SERVICE, factory: bind }],
    }
}
