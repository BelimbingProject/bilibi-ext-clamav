//! Bilibi's Media and Queue with the ClamAV scanner bound to a real clamd, on
//! a disposable database. The host's own service factory binds the scanner
//! from `BILIBI_CLAMAV_ADDRESS`, exactly as in production. Then a clean note
//! and the EICAR test file are stored: both start `pending` and neither can be
//! read; Queue's executor runs Media's scan job; the note becomes `clean` and
//! is served, and the EICAR file becomes `infected`, is listed in quarantine
//! with clamd's signature name, scanner and version, and is refused.
//!
//! ```sh
//! BILIBI_CLAMAV_WALKTHROUGH=disposable \
//! BILIBI_CLAMAV_WALKTHROUGH_ROOT=/absolute/scratch/folder \
//! BILIBI_CLAMAV_ADDRESS=unix:/run/clamav/clamd.ctl \
//! BILIBI_MEDIA_SIGNING_KEY=$(openssl rand -hex 32) \
//! DATABASE_URL=postgres://…/an_empty_database \
//! cargo run -p bilibi-clamav-walkthrough -- media
//! ```
use crate::{eicar, Proof, Result};
use bilibi_clamav_scanner::{Binding, SERVICE};
use bilibi_database::pool;
use bilibi_media::{Media, QuarantineQuery, ScanState, Upload};
use bilibi_queue::{Config, Executor};
use bilibi_tenancy::Scope;
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};

bilibi_walkthrough_fixture::walkthrough_vocabulary!();
bilibi_walkthrough_fixture::walkthrough_module_roles!();

const NOTE: &[u8] = b"A clean note for the ClamAV walkthrough.\n";

fn upload(filename: &str, bytes: &[u8]) -> Upload {
    Upload {
        filename: filename.into(),
        bytes: bytes.to_vec(),
    }
}

async fn state(client: &tokio_postgres::Client, id: i64) -> Result<String> {
    Ok(client
        .query_one(
            "SELECT scan_state FROM base_media_assets WHERE id=$1",
            &[&id],
        )
        .await?
        .get(0))
}

/// Wait for Media's scan job to decide a file, up to two minutes.
async fn settled(client: &tokio_postgres::Client, id: i64) -> Result<String> {
    for _ in 0..600 {
        let now = state(client, id).await?;
        if now != "pending" {
            return Ok(now);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    state(client, id).await
}

pub async fn run() -> Result<()> {
    if std::env::var("BILIBI_CLAMAV_WALKTHROUGH").as_deref() != Ok("disposable") {
        return Err(
            "set BILIBI_CLAMAV_WALKTHROUGH=disposable and use an empty, disposable database".into(),
        );
    }
    if std::env::var(bilibi_clamav_scanner::ADDRESS_VAR).is_err() {
        return Err("set BILIBI_CLAMAV_ADDRESS to the clamd to scan with".into());
    }
    bilibi_base::link();
    bilibi_core::link();
    let root = PathBuf::from(std::env::var("BILIBI_CLAMAV_WALKTHROUGH_ROOT")?);
    let db = pool(&std::env::var("DATABASE_URL")?)?;
    let modules = bilibi_module_registry::discover()?;
    bilibi_database::migrate(&db, &modules).await?;
    bilibi_walkthrough_fixture::install(&db).await?;
    let disk = root.join("media");
    std::fs::DirBuilder::new().recursive(true).create(&disk)?;
    std::fs::set_permissions(&disk, std::fs::Permissions::from_mode(0o700))?;
    db.get()
        .await?
        .execute(
            "INSERT INTO base_settings(key,tenant_id,scope_type,scope_id,value,is_encrypted)
             VALUES('media.disks',0,'global',0,$1,false) ON CONFLICT (key,tenant_id,scope_type,scope_id)
             DO UPDATE SET value=excluded.value",
            &[&json!({ "local": disk })],
        )
        .await?;

    let mut proof = Proof::default();
    println!("== boot binds the scanner from BILIBI_CLAMAV_ADDRESS");
    let app = bilibi_web::App::new(db.clone(), "http://127.0.0.1:4479")?;
    let binding = app.services.get::<Binding>(SERVICE)?;
    let media = app.services.get::<Media>(bilibi_media::SERVICE)?;
    proof.check(
        matches!(*binding, Binding::Bound(_)) && media.scanning(),
        &format!("the scanner is bound ({binding:?})"),
    );
    let login = app
        .user
        .login("admin@example.test", bilibi_walkthrough_fixture::PASSWORD)
        .await?;
    let scope: Scope = app.security.guard(&login.token).await?;

    println!("== a clean note and the EICAR test file are stored");
    let mut client = db.get().await?;
    let note = media
        .put_upload(
            &mut client,
            &scope,
            "local",
            "clamav-walkthrough",
            upload("note.txt", NOTE),
            None,
        )
        .await?;
    let test = media
        .put_upload(
            &mut client,
            &scope,
            "local",
            "clamav-walkthrough",
            upload("eicar.txt", &eicar()),
            None,
        )
        .await?;
    proof.check(
        note.scan_state == ScanState::Pending && test.scan_state == ScanState::Pending,
        "both files start pending",
    );
    proof.check(
        matches!(
            media.stream_url(&**client, &scope, note.id).await,
            Err(bilibi_media::Error::ScanPending)
        ),
        "the note cannot be read while pending",
    );
    proof.check(
        matches!(
            media.stream_url(&**client, &scope, test.id).await,
            Err(bilibi_media::Error::ScanPending)
        ),
        "the EICAR file cannot be read while pending",
    );

    println!("== Queue runs Media's scan job, which asks clamd");
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(
        Executor::from_services(
            &app.services,
            Config {
                concurrency: 2,
                poll_interval: Duration::from_millis(200),
                ..Config::default()
            },
        )?
        .run(stopped),
    );
    let note_state = settled(&client, note.id).await?;
    let test_state = settled(&client, test.id).await?;
    stop.send(true)?;
    worker.await??;
    proof.check(note_state == "clean", &format!("the note is {note_state}"));
    proof.check(
        test_state == "infected",
        &format!("the EICAR file is {test_state}"),
    );

    println!("== the clean note is served");
    let link = media.stream_url(&**client, &scope, note.id).await;
    let served = match &link {
        Ok(url) => match url.split_once("token=") {
            Some((_, token)) => media
                .read_signed_asset(&**client, note.id, token)
                .await
                .ok(),
            None => None,
        },
        Err(_) => None,
    };
    proof.check(
        served.is_some_and(|file| file.bytes == NOTE),
        "the note's signed link serves its bytes",
    );

    println!("== the EICAR file is quarantined");
    proof.check(
        matches!(
            media.stream_url(&**client, &scope, test.id).await,
            Err(bilibi_media::Error::Quarantined)
        ),
        "the EICAR file is refused as quarantined",
    );
    let listed = media
        .quarantine(
            &**client,
            &scope,
            QuarantineQuery {
                states: &[ScanState::Infected],
                search: "",
                before: None,
                offset: 0,
                limit: 100,
            },
        )
        .await?;
    let file = listed.files.iter().find(|file| file.id == test.id);
    proof.check(file.is_some(), "the quarantine list shows the EICAR file");
    if let Some(file) = file {
        println!(
            "   scanner {:?}, version {:?}, signature {:?}",
            file.scanner, file.scanner_version, file.signature
        );
        proof.check(
            file.scanner.as_deref() == Some("clamav"),
            "the verdict names the clamav scanner",
        );
        proof.check(
            file.scanner_version
                .as_deref()
                .is_some_and(|v| v.starts_with("ClamAV ")),
            "the verdict keeps clamd's version",
        );
        proof.check(
            file.signature
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains("eicar")),
            "the verdict keeps clamd's EICAR signature name",
        );
    }
    proof.finish()
}
