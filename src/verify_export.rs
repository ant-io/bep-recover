//! Zero-key offline verifier for BackupEmailPro `.bepsig.json` export attestations
//! (`docs/vault-format.md`, Signatures — Verifying an export).

use std::fs::File;
use std::io::{BufReader, Read as _};
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq as _;

use crate::crypto::verify_signature;
use crate::error::{RecoverError, RecoverResult};
use crate::models::{ExportStatement, SignaturePurpose, SignedRaw, decode_hex_fixed};

/// Result of a verified `.bepsig.json` export attestation.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedExport {
    /// Vault ID that produced the export.
    pub vault_id: String,
    /// Signing key fingerprint confirmed against the caller's trusted key ID.
    pub signing_key_id: String,
    /// Verified export filename.
    pub file_name: String,
    /// Verified exact byte length.
    pub size_bytes: u64,
    /// Verified message count.
    pub message_count: u64,
    /// Verified SHA-512 digest (lowercase hex).
    pub sha512_hex: String,
    /// Export timestamp (Unix seconds UTC).
    pub created_at_unix: i64,
}

/// Verifies `<export_path>` against its `.bepsig.json` sidecar and a caller-trusted
/// `signing_key_id` (64 lowercase hex characters), requiring no vault keys.
///
/// # Errors
/// [`RecoverError::Integrity`] on any signature, filename, size, or SHA-512 mismatch.
pub fn verify_export(
    export_path: &Path,
    sidecar_path: &Path,
    trusted_signing_key_id_hex: &str,
) -> RecoverResult<VerifiedExport> {
    let trusted_key_id =
        decode_hex_fixed::<32>(trusted_signing_key_id_hex.trim(), "trusted signing_key_id")?;
    let mut sidecar_bytes = Vec::new();
    File::open(sidecar_path)?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut sidecar_bytes)?;
    if sidecar_bytes.len() > 1024 * 1024 {
        return Err(RecoverError::Integrity(
            ".bepsig.json sidecar exceeds 1 MiB limit".to_owned(),
        ));
    }
    let envelope: SignedRaw = serde_json::from_slice(&sidecar_bytes)
        .map_err(|_| RecoverError::Integrity("malformed .bepsig.json sidecar".to_owned()))?;
    let statement: ExportStatement = serde_json::from_str(envelope.signed.get())
        .map_err(|_| RecoverError::Integrity("invalid ExportStatement schema".to_owned()))?;
    let vault_id = decode_hex_fixed::<16>(&statement.vault_id, "statement.vault_id")?;
    let compact_body = serde_json::to_vec(&statement).map_err(|_| {
        RecoverError::Integrity("failed to canonicalize ExportStatement".to_owned())
    })?;

    verify_signature(
        &statement.signing_key,
        &trusted_key_id,
        &vault_id,
        SignaturePurpose::ExportBundle,
        &compact_body,
        &envelope.signature,
    )?;

    let actual_name = export_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            RecoverError::InvalidInput("export path has no valid filename".to_owned())
        })?;
    if actual_name != statement.file_name {
        return Err(RecoverError::Integrity(format!(
            "filename mismatch: expected {}, got {actual_name}",
            statement.file_name
        )));
    }

    let (size, digest) = hash_export_file(export_path)?;

    if size != statement.size_bytes {
        return Err(RecoverError::Integrity(format!(
            "file size mismatch: expected {} bytes, got {size}",
            statement.size_bytes
        )));
    }
    if !bool::from(digest.as_slice().ct_eq(&statement.sha512)) {
        return Err(RecoverError::Integrity(
            "export file SHA-512 does not match signed statement".to_owned(),
        ));
    }

    Ok(VerifiedExport {
        vault_id: statement.vault_id,
        signing_key_id: hex::encode(trusted_key_id),
        file_name: statement.file_name,
        size_bytes: statement.size_bytes,
        message_count: statement.message_count,
        sha512_hex: hex::encode(digest),
        created_at_unix: statement.created_at_unix,
    })
}

fn hash_export_file(path: &Path) -> RecoverResult<(u64, [u8; 64])> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = Sha512::new();
    let mut buf = vec![0_u8; 64 * 1024];
    let mut size = 0_u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size = size.saturating_add(n as u64);
    }
    Ok((size, hasher.finalize().into()))
}
