//! Standalone, open-source, read-only recovery and cryptographic verification library for
//! BackupEmailPro encrypted vaults (Vault Format v1).

pub mod bip39;
pub mod crypto;
pub mod error;
pub mod kdf;
pub mod models;
pub mod vault;
pub mod verify_export;

pub use error::{RecoverError, RecoverResult};
pub use vault::{ExportSummary, InspectSummary, UnlockSecret, Vault, VerifySummary};
pub use verify_export::{VerifiedExport, verify_export};
