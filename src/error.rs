//! Error types for `bep-recover`. Messages never echo passphrases, recovery keys, or mail.

use thiserror::Error;

/// Result alias for `bep-recover` operations.
pub type RecoverResult<T> = Result<T, RecoverError>;

/// Errors returned while inspecting, verifying, or exporting a vault.
#[derive(Debug, Error)]
pub enum RecoverError {
    /// Underlying filesystem error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Unsupported future vault format version.
    #[error("unsupported vault format version {0} (this tool supports version 1)")]
    UnsupportedFormat(u32),

    /// Wrong passphrase or recovery key.
    #[error("invalid credentials (key slot failed to open)")]
    InvalidCredentials,

    /// Malformed user input (for example, a typo in the 24-word recovery key).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Cryptographic, structural, or manifest-chain integrity failure.
    #[error("integrity failure: {0}")]
    Integrity(String),
}
