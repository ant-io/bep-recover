//! Read-only BackupEmailPro vault opener, manifest chain verifier, and lossless `.eml` /
//! `mboxrd` exporter (`docs/vault-format.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::bip39::decode_recovery_key;
use crate::crypto::{open_blob, target_unwrap, verify_header_mac, verify_signature};
use crate::error::{RecoverError, RecoverResult};
use crate::kdf::{VaultSubkeys, open_key_slot};
use crate::models::{
    BlobKind, CipherPipeline, KeySlotKind, ManifestView, SignaturePurpose, SignedRaw, VaultHeader,
    decode_hex_fixed,
};

/// Credential used to unlock a vault read-only.
#[derive(Clone, Copy)]
pub enum UnlockSecret<'a> {
    /// Passphrase (UTF-8, NFC-normalized inside key-slot unwrap).
    Passphrase(&'a str),
    /// 24-word BIP-39 English recovery key.
    RecoveryKey(&'a str),
}

impl std::fmt::Debug for UnlockSecret<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passphrase(_) => f.write_str("UnlockSecret::Passphrase(<redacted>)"),
            Self::RecoveryKey(_) => f.write_str("UnlockSecret::RecoveryKey(<redacted>)"),
        }
    }
}

/// Public summary of `vault.json` (readable without unlocking).
#[derive(Debug, Clone, Serialize)]
pub struct InspectSummary {
    /// Vault ID (lowercase hex).
    pub vault_id: String,
    /// Vault format version (`1`).
    pub format_version: u32,
    /// Cipher pipeline.
    pub cipher_pipeline: CipherPipeline,
    /// Target ID bound into this copy of `vault.json`.
    pub target_id: String,
    /// Optional per-target outer wrap stage.
    pub outer_wrap: Option<crate::models::CipherStage>,
    /// Monotonic header revision.
    pub header_revision: u64,
    /// Signing public key fingerprint (`signing_key_id`, 64 lowercase hex).
    pub signing_key_id: String,
}

/// End-to-end verification report returned by [`Vault::verify`].
#[derive(Debug, Clone, Serialize)]
pub struct VerifySummary {
    /// Vault ID (lowercase hex).
    pub vault_id: String,
    /// Signing key fingerprint (64 lowercase hex).
    pub signing_key_id: String,
    /// Number of signed manifests verified.
    pub manifests_verified: usize,
    /// Highest verified manifest sequence number (`0` if empty vault).
    pub tip_seq: u64,
    /// Number of live message blobs decrypted and verified.
    pub messages_verified: usize,
    /// Total decrypted plaintext bytes across all live messages.
    pub total_plaintext_bytes: u64,
}

/// Summary returned by [`Vault::export_eml`] or [`Vault::export_mbox`].
#[derive(Debug, Clone, Serialize)]
pub struct ExportSummary {
    /// Number of messages exported.
    pub messages_exported: usize,
    /// Total message bytes written.
    pub bytes_written: u64,
}

/// An unlocked, read-only BackupEmailPro vault on local disk.
#[derive(Debug)]
pub struct Vault {
    root: PathBuf,
    header: VaultHeader,
    id: [u8; 16],
    signing_key_id: [u8; 32],
    subkeys: VaultSubkeys,
}

impl Vault {
    /// Reads and structurally validates `vault.json` without any secret.
    ///
    /// # Errors
    /// [`RecoverError::Io`], [`RecoverError::UnsupportedFormat`], or [`RecoverError::Integrity`].
    pub fn inspect(root: &Path) -> RecoverResult<InspectSummary> {
        let bytes = fs::read(root.join("vault.json"))?;
        let header = VaultHeader::parse_untrusted(&bytes)?;
        let signing_key_id = hex::encode(header.signing_key.public.key_id());
        Ok(InspectSummary {
            vault_id: header.vault_id,
            format_version: header.format_version,
            cipher_pipeline: header.cipher_pipeline,
            target_id: header.target.target_id,
            outer_wrap: header.target.policy.outer_wrap,
            header_revision: header.header_revision,
            signing_key_id,
        })
    }

    /// Unlocks a vault read-only, verifying `vault.json` pre-auth bounds, key slot, and HMAC.
    ///
    /// # Errors
    /// [`RecoverError::InvalidCredentials`], [`RecoverError::InvalidInput`],
    /// [`RecoverError::UnsupportedFormat`], [`RecoverError::Integrity`], or [`RecoverError::Io`].
    pub fn open(root: &Path, secret: UnlockSecret<'_>) -> RecoverResult<Self> {
        let bytes = fs::read(root.join("vault.json"))?;
        let header = VaultHeader::parse_untrusted(&bytes)?;
        let vault_id = header.vault_id_bytes()?;

        let mvk = match secret {
            UnlockSecret::Passphrase(pass) => {
                let slot = header
                    .key_slots
                    .iter()
                    .find(|s| s.kind == KeySlotKind::Passphrase)
                    .ok_or_else(|| RecoverError::Integrity("missing passphrase slot".to_owned()))?;
                open_key_slot(&vault_id, slot, pass.as_bytes())?
            }
            UnlockSecret::RecoveryKey(words) => {
                let entropy = decode_recovery_key(words)?;
                let slot = header
                    .key_slots
                    .iter()
                    .find(|s| s.kind == KeySlotKind::Recovery)
                    .ok_or_else(|| RecoverError::Integrity("missing recovery slot".to_owned()))?;
                open_key_slot(&vault_id, slot, &entropy[..])?
            }
        };

        let subkeys = VaultSubkeys::derive(&mvk, &vault_id)?;
        verify_header_mac(&header, &subkeys.header_key)?;
        let signing_key_id = header.signing_key.public.key_id();

        Ok(Self {
            root: root.to_path_buf(),
            header,
            id: vault_id,
            signing_key_id,
            subkeys,
        })
    }

    /// Returns the authenticated vault header.
    #[must_use]
    pub const fn header(&self) -> &VaultHeader {
        &self.header
    }

    /// Walks and verifies the full ML-DSA-87 manifest chain, computes the live message set,
    /// and opens + authenticates every live message blob on disk.
    ///
    /// # Errors
    /// [`RecoverError::Integrity`] on any broken chain, bad signature, missing or corrupt blob.
    pub fn verify(&self) -> RecoverResult<VerifySummary> {
        let chain = self.load_verified_chain()?;
        let mut total_bytes = 0_u64;
        for blob_hex in &chain.live_blobs {
            let raw = self.open_message_blob(blob_hex)?;
            total_bytes = total_bytes.saturating_add(raw.len() as u64);
        }
        Ok(VerifySummary {
            vault_id: self.header.vault_id.clone(),
            signing_key_id: hex::encode(self.signing_key_id),
            manifests_verified: chain.manifests_verified,
            tip_seq: chain.tip_seq,
            messages_verified: chain.live_blobs.len(),
            total_plaintext_bytes: total_bytes,
        })
    }

    /// Exports every live message as `<blob_id>.eml` inside `out_dir` without overwriting
    /// existing files.
    ///
    /// # Errors
    /// [`RecoverError::Integrity`] or [`RecoverError::Io`].
    pub fn export_eml(&self, out_dir: &Path) -> RecoverResult<ExportSummary> {
        fs::create_dir_all(out_dir)?;
        let chain = self.load_verified_chain()?;
        let mut bytes_written = 0_u64;
        for blob_hex in &chain.live_blobs {
            let plaintext = self.open_message_blob(blob_hex)?;
            let target = out_dir.join(format!("{blob_hex}.eml"));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)?;
            file.write_all(&plaintext)?;
            file.sync_all()?;
            bytes_written = bytes_written.saturating_add(plaintext.len() as u64);
        }
        Ok(ExportSummary {
            messages_exported: chain.live_blobs.len(),
            bytes_written,
        })
    }

    /// Exports every live message into a single lossless `mboxrd` file at `out_path` without
    /// overwriting an existing file.
    ///
    /// # Errors
    /// [`RecoverError::Integrity`] or [`RecoverError::Io`].
    pub fn export_mbox(&self, out_path: &Path) -> RecoverResult<ExportSummary> {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let chain = self.load_verified_chain()?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out_path)?;
        let mut writer = BufWriter::new(file);
        let mut bytes_written = 0_u64;
        for blob_hex in &chain.live_blobs {
            let plaintext = self.open_message_blob(blob_hex)?;
            bytes_written =
                bytes_written.saturating_add(write_mboxrd_message(&mut writer, &plaintext)?);
        }
        writer.flush()?;
        let inner = writer
            .into_inner()
            .map_err(|e| RecoverError::Io(e.into_error()))?;
        inner.sync_all()?;
        Ok(ExportSummary {
            messages_exported: chain.live_blobs.len(),
            bytes_written,
        })
    }

    fn open_message_blob(&self, blob_hex: &str) -> RecoverResult<Zeroizing<Vec<u8>>> {
        let blob_id = decode_hex_fixed::<32>(blob_hex, "blob_id")?;
        let shard = &blob_hex[..2];
        let key = format!("blobs/{shard}/{blob_hex}");
        let raw = fs::read(self.root.join("blobs").join(shard).join(blob_hex))
            .map_err(|_| RecoverError::Integrity(format!("missing blob {key}")))?;
        let unwrapped = target_unwrap(
            &self.id,
            &self.subkeys.target_wrap_key,
            &self.header.target,
            &key,
            &raw,
        )?;
        open_blob(
            &self.id,
            self.header.cipher_pipeline,
            &self.subkeys,
            BlobKind::Message,
            &blob_id,
            &unwrapped,
        )
    }

    fn load_verified_chain(&self) -> RecoverResult<VerifiedChain> {
        let entries = list_manifest_entries(&self.root.join("snapshots"))?;
        if entries.is_empty() {
            return Ok(VerifiedChain {
                manifests_verified: 0,
                tip_seq: 0,
                live_blobs: BTreeSet::new(),
            });
        }

        let mut verified = Vec::with_capacity(entries.len());
        for (expected_seq, (blob_hex, path)) in entries {
            let manifest = self.open_manifest(expected_seq, &blob_hex, &path)?;
            verified.push((blob_hex, manifest));
        }

        let live_blobs = compute_live_blobs(&verified)?;
        let tip_seq = verified.last().map_or(0, |(_, m)| m.seq);
        Ok(VerifiedChain {
            manifests_verified: verified.len(),
            tip_seq,
            live_blobs,
        })
    }

    fn open_manifest(
        &self,
        expected_seq: u64,
        blob_hex: &str,
        path: &Path,
    ) -> RecoverResult<ManifestView> {
        let blob_id = decode_hex_fixed::<32>(blob_hex, "manifest blob_id")?;
        let key = format!("snapshots/{expected_seq:020}-{blob_hex}.snap");
        let raw = fs::read(path)?;
        let unwrapped = target_unwrap(
            &self.id,
            &self.subkeys.target_wrap_key,
            &self.header.target,
            &key,
            &raw,
        )?;
        let plaintext = open_blob(
            &self.id,
            self.header.cipher_pipeline,
            &self.subkeys,
            BlobKind::SnapshotManifest,
            &blob_id,
            &unwrapped,
        )?;
        let envelope: SignedRaw = serde_json::from_slice(&plaintext)
            .map_err(|_| RecoverError::Integrity(format!("malformed manifest {key}")))?;
        verify_signature(
            &self.header.signing_key.public,
            &self.signing_key_id,
            &self.id,
            SignaturePurpose::SnapshotManifest,
            envelope.signed.get().as_bytes(),
            &envelope.signature,
        )?;
        let manifest: ManifestView = serde_json::from_str(envelope.signed.get())
            .map_err(|_| RecoverError::Integrity(format!("invalid manifest schema {key}")))?;
        if manifest.format_version != 1
            || manifest.seq != expected_seq
            || manifest.cipher_pipeline != self.header.cipher_pipeline
        {
            return Err(RecoverError::Integrity(format!(
                "manifest header fields mismatch at seq {expected_seq}"
            )));
        }
        let link_ok = match (manifest.seq, &manifest.parent) {
            (1, None) => true,
            (s, Some(_)) if s > 1 => true,
            _ => false,
        };
        if !link_ok {
            return Err(RecoverError::Integrity(format!(
                "invalid parent link at seq {expected_seq}"
            )));
        }
        Ok(manifest)
    }
}

fn list_manifest_entries(snap_dir: &Path) -> RecoverResult<BTreeMap<u64, (String, PathBuf)>> {
    let mut entries: BTreeMap<u64, (String, PathBuf)> = BTreeMap::new();
    if !snap_dir.exists() {
        return Ok(entries);
    }
    for dir_entry in fs::read_dir(snap_dir)? {
        let dir_entry = dir_entry?;
        let file_name = dir_entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some((seq, blob_hex)) = parse_manifest_filename(name) else {
            continue;
        };
        if entries.contains_key(&seq) {
            return Err(RecoverError::Integrity(format!(
                "manifest fork detected at sequence {seq}"
            )));
        }
        entries.insert(seq, (blob_hex.to_owned(), dir_entry.path()));
    }
    Ok(entries)
}

fn compute_live_blobs(verified: &[(String, ManifestView)]) -> RecoverResult<BTreeSet<String>> {
    let start_idx = verified
        .iter()
        .rposition(|(_, m)| m.checkpoint)
        .unwrap_or(0);
    let tail = &verified[start_idx..];
    if let Some((_, first)) = tail.first()
        && !first.checkpoint
        && first.seq != 1
    {
        return Err(RecoverError::Integrity(format!(
            "manifest chain missing genesis seq 1 (starts at seq {})",
            first.seq
        )));
    }
    let mut live = BTreeSet::new();
    for (idx, (_, manifest)) in tail.iter().enumerate() {
        if idx > 0 {
            let (prev_hex, prev_manifest) = &tail[idx - 1];
            if manifest.seq != prev_manifest.seq + 1
                || manifest.parent.as_deref() != Some(prev_hex.as_str())
            {
                return Err(RecoverError::Integrity(format!(
                    "manifest chain gap or parent mismatch at seq {}",
                    manifest.seq
                )));
            }
        }
        for added in &manifest.added {
            let _ = decode_hex_fixed::<32>(&added.blob_id, "added.blob_id")?;
            live.insert(added.blob_id.clone());
        }
        for tomb in &manifest.tombstones {
            let _ = decode_hex_fixed::<32>(&tomb.blob_id, "tombstone.blob_id")?;
            live.remove(&tomb.blob_id);
        }
    }
    Ok(live)
}

struct VerifiedChain {
    manifests_verified: usize,
    tip_seq: u64,
    live_blobs: BTreeSet<String>,
}

fn parse_manifest_filename(name: &str) -> Option<(u64, &str)> {
    let stem = name.strip_suffix(".snap")?;
    let (seq_str, hex_str) = stem.split_once('-')?;
    if seq_str.len() != 20 || hex_str.len() != 64 {
        return None;
    }
    let seq = seq_str.parse::<u64>().ok()?;
    Some((seq, hex_str))
}

/// Writes a single RFC 5322 message in lossless `mboxrd` format.
///
/// # Errors
/// [`RecoverError::Io`] on write failure.
pub fn write_mboxrd_message<W: std::io::Write>(writer: &mut W, raw: &[u8]) -> RecoverResult<u64> {
    const HEADER: &[u8] = b"From MAILER-DAEMON Thu Jan  1 00:00:00 1970\n";
    writer.write_all(HEADER)?;
    let mut written = HEADER.len() as u64;

    let mut pos = 0_usize;
    while pos < raw.len() {
        let end = raw[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |rel| pos + rel + 1);
        let line = &raw[pos..end];
        if needs_mboxrd_escape(line) {
            writer.write_all(b">")?;
            written += 1;
        }
        writer.write_all(line)?;
        written += line.len() as u64;
        pos = end;
    }
    if !raw.ends_with(b"\n") {
        writer.write_all(b"\n")?;
        written += 1;
    }
    writer.write_all(b"\n")?;
    written += 1;
    Ok(written)
}

fn needs_mboxrd_escape(line: &[u8]) -> bool {
    let rest = match line.iter().position(|&b| b != b'>') {
        Some(idx) => &line[idx..],
        None => return false,
    };
    rest.starts_with(b"From ")
}
