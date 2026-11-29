//! The ClamAV Extension's walkthroughs (`README.md` here). `protocol` drives
//! the scanner against a stand-in clamd and needs nothing installed; `media`
//! drives Bilibi's Media and Queue against a real clamd on a disposable
//! database.
pub mod media;
pub mod protocol;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The EICAR anti-virus test file, kept in two halves so this source file is
/// not itself flagged by a scanner on the developer's machine.
pub fn eicar() -> Vec<u8> {
    [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
    .into_bytes()
}

/// Counts failed checks; a walkthrough fails when any did.
#[derive(Default)]
pub struct Proof {
    failures: usize,
}
impl Proof {
    pub fn check(&mut self, ok: bool, what: &str) {
        println!("{} {what}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            self.failures += 1;
        }
    }
    pub fn finish(self) -> Result<()> {
        match self.failures {
            0 => Ok(()),
            n => Err(format!("{n} checks failed").into()),
        }
    }
}
