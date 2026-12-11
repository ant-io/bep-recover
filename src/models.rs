//! Data models for BackupEmailPro Vault Format v1 (`docs/vault-format.md`).

use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::error::{RecoverError, RecoverResult};

mod b64 {
    use super::{Deserializer, STANDARD, Serializer};
    use base64::Engine as _;
    use serde::Deserialize;

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(d)?.as_bytes())
            .map_err(serde::de::Error::custom)
    }

    pub mod option {
        use super::{Deserializer, STANDARD, Serializer};
        use base64::Engine as _;
        use serde::Deserialize;

        pub trait OptionalBytes {
            fn as_slice(&self) -> Option<&[u8]>;
        }

        impl OptionalBytes for Option<Vec<u8>> {
            fn as_slice(&self) -> Option<&[u8]> {
                self.as_deref()
            }
        }

        pub fn serialize<S: Serializer>(
            bytes: &impl OptionalBytes,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match bytes.as_slice() {
                Some(b) => s.serialize_str(&STANDARD.encode(b)),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
            Option::<String>::deserialize(d)?
                .map(|t| {
                    STANDARD
                        .decode(t.as_bytes())
                        .map_err(serde::de::Error::custom)
                })
                .transpose()
        }
    }
}

/// Parses a fixed-length lowercase hex string into a byte array.
///
/// # Errors
/// [`RecoverError::Integrity`] when the hex is invalid or the wrong length.
pub fn decode_hex_fixed<const N: usize>(text: &str, label: &str) -> RecoverResult<[u8; N]> {
    let raw = hex::decode(text)
        .map_err(|_| RecoverError::Integrity(format!("{label} is not valid hex")))?;
    let arr: [u8; N] = raw
        .try_into()
        .map_err(|_| RecoverError::Integrity(format!("{label} must be {N} bytes")))?;
    Ok(arr)
}

/// Cipher pipeline wire values (`docs/vault-format.md`, Cipher pipelines).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum CipherPipeline {
    /// `xchacha20poly1305`
    Single = 0x01,
    /// `xchacha20poly1305`, `aes256gcm`
    CascadeDual = 0x02,
    /// `xchacha20poly1305`, `aes256gcm`, `serpent256ctrhmacsha512`
    CascadeTriple = 0x03,
}

impl CipherPipeline {
    /// Wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// Ordered stages from innermost (index 0) to outermost.
    #[must_use]
    pub const fn stages(self) -> &'static [CipherStage] {
        match self {
            Self::Single => &[CipherStage::XChaCha20Poly1305],
            Self::CascadeDual => &[CipherStage::XChaCha20Poly1305, CipherStage::Aes256Gcm],
            Self::CascadeTriple => &[
                CipherStage::XChaCha20Poly1305,
                CipherStage::Aes256Gcm,
                CipherStage::Serpent256CtrHmacSha512,
            ],
        }
    }

    /// Total authentication/nonce overhead of all stages combined.
    #[must_use]
    pub const fn overhead(self) -> usize {
        match self {
            Self::Single => 40,
            Self::CascadeDual => 68,
            Self::CascadeTriple => 148,
        }
    }
}

/// Individual authenticated cipher stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherStage {
    /// XChaCha20-Poly1305 (32-byte key, 24-byte nonce, 16-byte tag).
    #[serde(rename = "xchacha20poly1305")]
    XChaCha20Poly1305 = 0x01,
    /// AES-256-GCM (32-byte key, 12-byte nonce, 16-byte tag).
    #[serde(rename = "aes256gcm")]
    Aes256Gcm = 0x02,
    /// Serpent-256-CTR + HMAC-SHA-512 (96-byte key material, 16-byte IV, 64-byte tag).
    #[serde(rename = "serpent256ctrhmacsha512")]
    Serpent256CtrHmacSha512 = 0x03,
}

impl CipherStage {
    /// Wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// Canonical `cipher_id` string used in HKDF info strings.
    #[must_use]
    pub const fn cipher_id(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "xchacha20poly1305",
            Self::Aes256Gcm => "aes256gcm",
            Self::Serpent256CtrHmacSha512 => "serpent256ctrhmacsha512",
        }
    }

    /// Required HKDF key material length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 | Self::Aes256Gcm => 32,
            Self::Serpent256CtrHmacSha512 => 96,
        }
    }

    /// Nonce or IV length in bytes.
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            Self::Aes256Gcm => 12,
            Self::Serpent256CtrHmacSha512 => 16,
        }
    }

    /// Authentication tag length in bytes.
    #[must_use]
    pub const fn tag_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 | Self::Aes256Gcm => 16,
            Self::Serpent256CtrHmacSha512 => 64,
        }
    }
}

/// Blob kind wire bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BlobKind {
    /// Raw RFC 5322 message (`blobs/<shard>/<blob_id>`).
    Message = 0x01,
    /// Snapshot manifest (`snapshots/<seq>-<blob_id>.snap`).
    SnapshotManifest = 0x03,
}

impl BlobKind {
    /// Wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// KDF algorithm in `vault.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KdfAlgorithm {
    /// Argon2id v0x13.
    Argon2id,
}

/// Argon2id parameters for one key slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    /// Always `argon2id`.
    pub algorithm: KdfAlgorithm,
    /// Argon2 version (19).
    pub version: u32,
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Time cost (passes).
    pub iterations: u32,
    /// Parallelism lanes.
    pub parallelism: u32,
    /// 16-byte random salt.
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
}

impl KdfParams {
    /// Validates pre-authentication bounds (`docs/vault-format.md`, KDF bounds).
    ///
    /// # Errors
    /// [`RecoverError::Integrity`] when out of bounds.
    pub fn validate(&self) -> RecoverResult<()> {
        let work = u64::from(self.memory_kib) * u64::from(self.iterations);
        let ok = self.version == 0x13
            && (65_536..=524_288).contains(&self.memory_kib)
            && (3..=10).contains(&self.iterations)
            && (4..=16).contains(&self.parallelism)
            && work <= 1_572_864
            && self.salt.len() == 16;
        ok.then_some(()).ok_or_else(|| {
            RecoverError::Integrity("key slot KDF parameters out of range".to_owned())
        })
    }
}

/// Key slot kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum KeySlotKind {
    /// Passphrase slot (slot 0).
    Passphrase = 0x01,
    /// Recovery key slot (slot 1).
    Recovery = 0x02,
}

impl KeySlotKind {
    /// Wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// One key slot in `vault.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySlot {
    /// Slot index (0 or 1).
    pub slot_id: u8,
    /// Secret kind.
    pub kind: KeySlotKind,
    /// KDF parameters.
    pub kdf: KdfParams,
    /// 24-byte XChaCha20-Poly1305 nonce.
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    /// 48-byte wrapped Master Vault Key.
    #[serde(with = "b64")]
    pub wrapped_key: Vec<u8>,
}

/// Target policy bound into `vault.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPolicy {
    /// Minimum accepted pipeline.
    pub min_pipeline: CipherPipeline,
    /// Optional outer envelope stage.
    pub outer_wrap: Option<CipherStage>,
}

/// Target identity and policy bound into `vault.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetBinding {
    /// Target identifier (1-64 ASCII `[a-z0-9_-]`).
    pub target_id: String,
    /// Target policy.
    pub policy: TargetPolicy,
}

/// Post-quantum KEM suite (`mlkem1024_x25519` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KemSuite {
    /// ML-KEM-1024 + X25519 hybrid.
    #[serde(rename = "mlkem1024_x25519")]
    MlKem1024X25519,
}

/// Post-quantum signature suite (`mldsa87` or `mldsa87_ed25519`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignatureSuite {
    /// Pure ML-DSA-87.
    #[serde(rename = "mldsa87")]
    MlDsa87 = 0x01,
    /// ML-DSA-87 co-signed with Ed25519.
    #[serde(rename = "mldsa87_ed25519")]
    MlDsa87Ed25519 = 0x02,
}

impl SignatureSuite {
    /// Wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// Whether this suite includes an Ed25519 co-signature.
    #[must_use]
    pub const fn has_ed25519(self) -> bool {
        matches!(self, Self::MlDsa87Ed25519)
    }
}

/// Public ingest key in `vault.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestPublicKey {
    /// KEM suite.
    pub suite: KemSuite,
    /// 1568-byte ML-KEM-1024 encapsulation key.
    #[serde(with = "b64")]
    pub mlkem1024_encaps_key: Vec<u8>,
    /// 32-byte X25519 public key.
    #[serde(with = "b64")]
    pub x25519_public: Vec<u8>,
}

/// Ingest keypair container in `vault.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestKeypair {
    /// Public half.
    pub public: IngestPublicKey,
    /// 24-byte wrap nonce.
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    /// 112-byte wrapped private seed.
    #[serde(with = "b64")]
    pub wrapped_seed: Vec<u8>,
}

/// Public signing key in `vault.json`, `ExportStatement`, and `Attestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningPublicKey {
    /// Signature suite.
    pub suite: SignatureSuite,
    /// 2592-byte ML-DSA-87 verifying key.
    #[serde(with = "b64")]
    pub mldsa87_verifying_key: Vec<u8>,
    /// Optional 32-byte Ed25519 verifying key.
    #[serde(with = "b64::option")]
    pub ed25519_verifying_key: Option<Vec<u8>>,
}

impl SigningPublicKey {
    /// Validates suite lengths.
    ///
    /// # Errors
    /// [`RecoverError::Integrity`] on mismatch.
    pub fn validate(&self) -> RecoverResult<()> {
        let ed_ok = match &self.ed25519_verifying_key {
            Some(k) => self.suite.has_ed25519() && k.len() == 32,
            None => !self.suite.has_ed25519(),
        };
        if ed_ok && self.mldsa87_verifying_key.len() == 2592 {
            Ok(())
        } else {
            Err(RecoverError::Integrity(
                "signing public key does not match its suite".to_owned(),
            ))
        }
    }

    /// Computes `signing_key_id = SHA-256("bep-v1-public-key-id" || 0x02 || suite || encoded)`.
    #[must_use]
    pub fn key_id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"bep-v1-public-key-id");
        hasher.update([0x02_u8, self.suite.as_byte()]);
        hasher.update(&self.mldsa87_verifying_key);
        if let Some(ed) = &self.ed25519_verifying_key {
            hasher.update(ed);
        }
        let mut out = [0_u8; 32];
        out.copy_from_slice(&hasher.finalize());
        out
    }
}

/// Signing keypair container in `vault.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningKeypair {
    /// Public half.
    pub public: SigningPublicKey,
    /// 24-byte wrap nonce.
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    /// 48- or 80-byte wrapped private seed.
    #[serde(with = "b64")]
    pub wrapped_seed: Vec<u8>,
}

/// Authenticated `vault.json` header (`docs/vault-format.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultHeader {
    /// `"backupemailpro-vault"`.
    pub format: String,
    /// `1`.
    pub format_version: u32,
    /// 16-byte vault identifier (lowercase hex).
    pub vault_id: String,
    /// Unix timestamp (UTC).
    pub created_at_unix: i64,
    /// Vault blob cipher pipeline.
    pub cipher_pipeline: CipherPipeline,
    /// Target binding for this copy of `vault.json`.
    pub target: TargetBinding,
    /// Monotonic key-slot revision (>= 1).
    pub header_revision: u64,
    /// Exactly `[slot 0 passphrase, slot 1 recovery]`.
    pub key_slots: Vec<KeySlot>,
    /// Hybrid ML-KEM-1024 + X25519 ingest keypair.
    pub ingest_key: IngestKeypair,
    /// ML-DSA-87 (+ optional Ed25519) signing keypair.
    pub signing_key: SigningKeypair,
    /// 32-byte HMAC-SHA256 over `"backupemailpro/v1/header" || mac_body`.
    #[serde(with = "b64")]
    pub header_mac: Vec<u8>,
}

#[derive(Serialize)]
struct VaultHeaderBody<'a> {
    format: &'a str,
    format_version: u32,
    vault_id: &'a str,
    created_at_unix: i64,
    cipher_pipeline: CipherPipeline,
    target: &'a TargetBinding,
    header_revision: u64,
    key_slots: &'a [KeySlot],
    ingest_key: &'a IngestKeypair,
    signing_key: &'a SigningKeypair,
}

#[derive(Deserialize)]
struct VersionProbe {
    format_version: u32,
}

impl VaultHeader {
    /// Maximum size of `vault.json` (64 KiB).
    pub const MAX_LEN: usize = 64 * 1024;

    /// Parses and validates untrusted `vault.json` bytes before running Argon2id.
    ///
    /// # Errors
    /// [`RecoverError::UnsupportedFormat`] for version > 1; [`RecoverError::Integrity`] otherwise.
    pub fn parse_untrusted(bytes: &[u8]) -> RecoverResult<Self> {
        if bytes.len() > Self::MAX_LEN {
            return Err(RecoverError::Integrity(
                "vault.json exceeds 64 KiB".to_owned(),
            ));
        }
        let probe: VersionProbe = serde_json::from_slice(bytes)
            .map_err(|_| RecoverError::Integrity("vault.json is not a vault header".to_owned()))?;
        if probe.format_version > 1 {
            return Err(RecoverError::UnsupportedFormat(probe.format_version));
        }
        let header: Self = serde_json::from_slice(bytes).map_err(|_| {
            RecoverError::Integrity("vault.json does not match format v1".to_owned())
        })?;
        header.validate_untrusted()?;
        Ok(header)
    }

    /// Decoded 16-byte `vault_id`.
    ///
    /// # Errors
    /// [`RecoverError::Integrity`] if `vault_id` is not 16 bytes of hex.
    pub fn vault_id_bytes(&self) -> RecoverResult<[u8; 16]> {
        decode_hex_fixed::<16>(&self.vault_id, "vault_id")
    }

    /// Canonical compact JSON body covered by `header_mac`.
    ///
    /// # Errors
    /// [`RecoverError::Integrity`] if serialization fails.
    pub fn mac_body(&self) -> RecoverResult<Vec<u8>> {
        let body = VaultHeaderBody {
            format: &self.format,
            format_version: self.format_version,
            vault_id: &self.vault_id,
            created_at_unix: self.created_at_unix,
            cipher_pipeline: self.cipher_pipeline,
            target: &self.target,
            header_revision: self.header_revision,
            key_slots: &self.key_slots,
            ingest_key: &self.ingest_key,
            signing_key: &self.signing_key,
        };
        serde_json::to_vec(&body).map_err(|_| {
            RecoverError::Integrity("failed to serialize vault header body".to_owned())
        })
    }

    fn validate_untrusted(&self) -> RecoverResult<()> {
        if self.format != "backupemailpro-vault" || self.format_version != 1 {
            return Err(RecoverError::Integrity(
                "not a version 1 vault header".to_owned(),
            ));
        }
        let _ = self.vault_id_bytes()?;
        self.validate_key_slots()?;
        self.validate_keypairs()?;
        if self.header_mac.len() != 32 || self.header_revision < 1 {
            return Err(RecoverError::Integrity(
                "invalid header_mac or revision".to_owned(),
            ));
        }
        let tid = &self.target.target_id;
        let tid_ok = (1..=64).contains(&tid.len())
            && tid
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !tid_ok || self.cipher_pipeline < self.target.policy.min_pipeline {
            return Err(RecoverError::Integrity(
                "invalid target binding in vault.json".to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_key_slots(&self) -> RecoverResult<()> {
        if self.key_slots.len() != 2
            || self.key_slots[0].slot_id != 0
            || self.key_slots[0].kind != KeySlotKind::Passphrase
            || self.key_slots[1].slot_id != 1
            || self.key_slots[1].kind != KeySlotKind::Recovery
        {
            return Err(RecoverError::Integrity(
                "key slots must be passphrase (0) and recovery (1)".to_owned(),
            ));
        }
        for slot in &self.key_slots {
            slot.kdf.validate()?;
            if slot.nonce.len() != 24 || slot.wrapped_key.len() != 48 {
                return Err(RecoverError::Integrity(
                    "key slot field has wrong length".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn validate_keypairs(&self) -> RecoverResult<()> {
        if self.ingest_key.public.mlkem1024_encaps_key.len() != 1568
            || self.ingest_key.public.x25519_public.len() != 32
            || self.ingest_key.nonce.len() != 24
            || self.ingest_key.wrapped_seed.len() != 112
        {
            return Err(RecoverError::Integrity(
                "ingest keypair has wrong length".to_owned(),
            ));
        }
        self.signing_key.public.validate()?;
        let expected_seed_wrap = if self.signing_key.public.suite.has_ed25519() {
            80
        } else {
            48
        };
        if self.signing_key.nonce.len() != 24
            || self.signing_key.wrapped_seed.len() != expected_seed_wrap
        {
            return Err(RecoverError::Integrity(
                "signing keypair has wrong length".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Purpose bound into ML-DSA-87 (+ Ed25519) signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum SignaturePurpose {
    /// Snapshot manifest (`0x01`).
    SnapshotManifest = 0x01,
    /// Integrity attestation (`0x02`).
    IntegrityAttestation = 0x02,
    /// Export bundle attestation (`0x03`).
    ExportBundle = 0x03,
}

impl SignaturePurpose {
    /// Wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// FIPS 204 context string.
    #[must_use]
    pub const fn context(self) -> &'static [u8] {
        match self {
            Self::SnapshotManifest => b"bep-v1-sig-snapshot-manifest",
            Self::IntegrityAttestation => b"bep-v1-sig-integrity-attestation",
            Self::ExportBundle => b"bep-v1-sig-export-bundle",
        }
    }
}

/// Signature block inside `Signed<T>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSignature {
    /// Bound purpose.
    pub purpose: SignaturePurpose,
    /// Signature suite.
    pub suite: SignatureSuite,
    /// 32-byte lowercase hex `signing_key_id`.
    pub key_id: String,
    /// 4627-byte ML-DSA-87 signature.
    #[serde(with = "b64")]
    pub mldsa87: Vec<u8>,
    /// Optional 64-byte Ed25519 co-signature.
    #[serde(with = "b64::option")]
    pub ed25519: Option<Vec<u8>>,
}

impl VaultSignature {
    /// Validates suite and signature lengths.
    ///
    /// # Errors
    /// [`RecoverError::Integrity`] on mismatch.
    pub fn validate(&self) -> RecoverResult<()> {
        let ed_ok = match &self.ed25519 {
            Some(s) => self.suite.has_ed25519() && s.len() == 64,
            None => !self.suite.has_ed25519(),
        };
        if ed_ok && self.mldsa87.len() == 4627 {
            Ok(())
        } else {
            Err(RecoverError::Integrity(
                "signature lengths do not match its suite".to_owned(),
            ))
        }
    }
}

/// Envelope `{"signed": <exact raw JSON>, "signature": VaultSignature}` preserving exact signed bytes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRaw {
    /// Exact compact JSON bytes of the signed payload.
    pub signed: Box<RawValue>,
    /// Post-quantum signature over `signed`.
    pub signature: VaultSignature,
}

/// Read-only view of `SnapshotManifest` fields needed for verification and recovery.
#[derive(Debug, Deserialize)]
pub struct ManifestView {
    /// Must be `1`.
    pub format_version: u32,
    /// 1-based sequence number.
    pub seq: u64,
    /// Hex `blob_id` of manifest `seq - 1`, or `None` for `seq == 1`.
    pub parent: Option<String>,
    /// Whether `added` is a complete live-set checkpoint.
    pub checkpoint: bool,
    /// Must match header's `cipher_pipeline`.
    pub cipher_pipeline: CipherPipeline,
    /// Blobs added in this manifest (or all live blobs if checkpoint).
    pub added: Vec<ManifestBlobEntry>,
    /// Deleted blobs.
    pub tombstones: Vec<ManifestTombstone>,
}

/// One added entry in `SnapshotManifest`.
#[derive(Debug, Deserialize)]
pub struct ManifestBlobEntry {
    /// 32-byte lowercase hex `blob_id`.
    pub blob_id: String,
}

/// One tombstone entry in `SnapshotManifest`.
#[derive(Debug, Deserialize)]
pub struct ManifestTombstone {
    /// 32-byte lowercase hex `blob_id`.
    pub blob_id: String,
}

/// Signed export statement written beside an export as `<file>.bepsig.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportStatement {
    /// Vault id (lowercase hex).
    pub vault_id: String,
    /// Export timestamp (Unix seconds UTC).
    pub created_at_unix: i64,
    /// Embedded signing public key (verified against caller's trusted `signing_key_id`).
    pub signing_key: SigningPublicKey,
    /// Export file basename.
    pub file_name: String,
    /// Exact export size in bytes.
    pub size_bytes: u64,
    /// 64-byte SHA-512 digest of the export file.
    #[serde(with = "b64")]
    pub sha512: Vec<u8>,
    /// Number of messages in the export.
    pub message_count: u64,
}
