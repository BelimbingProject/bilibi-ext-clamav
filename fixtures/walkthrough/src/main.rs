//! `cargo run -p bilibi-clamav-walkthrough -- protocol|media`; see `README.md`.
#[tokio::main]
async fn main() -> std::process::ExitCode {
    let outcome = match std::env::args().nth(1).as_deref() {
        Some("protocol") => bilibi_clamav_walkthrough::protocol::run().await,
        Some("media") => bilibi_clamav_walkthrough::media::run().await,
        _ => Err("say which walkthrough to run: protocol or media".into()),
    };
    match outcome {
        Ok(()) => {
            println!("all checks passed");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("walkthrough failed: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
