//! Zeroizing HMAC-SHA256, HMAC-SHA512, HKDF-SHA256, Argon2id key-slot unwrap, and vault
//! subkey derivation (`docs/vault-format.md`, Key hierarchy & Key slots).

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::{RecoverError, RecoverResult};
use crate::models::{KeySlot, KeySlotKind};

/// Zeroizing 32-byte secret key.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

impl SecretKey {
    /// Wraps 32 secret bytes.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrows the raw 32 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Vault subkeys derived from the Master Vault Key (`docs/vault-format.md`, Subkeys).
#[derive(Debug)]
pub struct VaultSubkeys {
    /// Parent of `Message` and `IndexSnapshot` blob stage keys.
    pub blob_key: SecretKey,
    /// Keyed BLAKE3 key computing every `blob_id`.
    pub dedup_key: SecretKey,
    /// Parent of `SnapshotManifest` blob stage keys.
    pub manifest_key: SecretKey,
    /// HMAC-SHA256 key authenticating `vault.json`.
    pub header_key: SecretKey,
    /// Parent of per-target outer-wrap keys.
    pub target_wrap_key: SecretKey,
}

impl VaultSubkeys {
    /// Derives all read-only vault subkeys from the 32-byte Master Vault Key and 16-byte `vault_id`.
    ///
    /// # Errors
    /// Never expected for fixed 32-byte outputs.
    pub fn derive(mvk: &SecretKey, vault_id: &[u8; 16]) -> RecoverResult<Self> {
        let prk = hkdf_extract(vault_id, mvk.as_bytes());
        Ok(Self {
            blob_key: SecretKey::new(hkdf_expand_32(&prk, &[b"backupemailpro/v1/blob_key"])?),
            dedup_key: SecretKey::new(hkdf_expand_32(&prk, &[b"backupemailpro/v1/dedup_key"])?),
            manifest_key: SecretKey::new(hkdf_expand_32(
                &prk,
                &[b"backupemailpro/v1/manifest_key"],
            )?),
            header_key: SecretKey::new(hkdf_expand_32(&prk, &[b"backupemailpro/v1/header_key"])?),
            target_wrap_key: SecretKey::new(hkdf_expand_32(
                &prk,
                &[b"backupemailpro/v1/target_wrap_key"],
            )?),
        })
    }
}

/// Computes `HMAC-SHA256(key, concat(parts))` with zeroized pads.
#[must_use]
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    const BLOCK: usize = 64;
    let mut padded = Zeroizing::new([0_u8; BLOCK]);
    if key.len() > BLOCK {
        padded[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36_u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5c_u8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad[..]);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = Zeroizing::new(inner.finalize());
    let mut outer = Sha256::new();
    outer.update(&opad[..]);
    outer.update(&inner_hash[..]);
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(&outer.finalize());
    out
}

/// Computes `HMAC-SHA512(key, concat(parts))` with zeroized pads.
#[must_use]
pub fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    const BLOCK: usize = 128;
    let mut padded = Zeroizing::new([0_u8; BLOCK]);
    if key.len() > BLOCK {
        padded[..64].copy_from_slice(&Sha512::digest(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36_u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5c_u8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }
    let mut inner = Sha512::new();
    inner.update(&ipad[..]);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = Zeroizing::new(inner.finalize());
    let mut outer = Sha512::new();
    outer.update(&opad[..]);
    outer.update(&inner_hash[..]);
    let mut out = Zeroizing::new([0_u8; 64]);
    out.copy_from_slice(&outer.finalize());
    out
}

/// `HKDF-SHA256-Extract(salt, ikm)` (RFC 5869).
#[must_use]
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let salt_bytes: &[u8] = if salt.is_empty() { &[0_u8; 32] } else { salt };
    hmac_sha256(salt_bytes, &[ikm])
}

/// `HKDF-SHA256-Expand(prk, concat(info_parts), out_len)` (RFC 5869).
///
/// # Errors
/// [`RecoverError::Integrity`] if `out_len` exceeds HKDF-SHA256 maximum (`255 * 32`).
pub fn hkdf_expand(
    prk: &[u8; 32],
    info_parts: &[&[u8]],
    out_len: usize,
) -> RecoverResult<Zeroizing<Vec<u8>>> {
    let blocks = out_len.div_ceil(32);
    if blocks > 255 {
        return Err(RecoverError::Integrity(
            "HKDF output length too large".to_owned(),
        ));
    }
    let mut okm = Zeroizing::new(Vec::with_capacity(out_len));
    let mut prev = Zeroizing::new([0_u8; 32]);
    for idx in 1..=blocks {
        let counter = [u8::try_from(idx)
            .map_err(|_| RecoverError::Integrity("HKDF counter overflow".to_owned()))?];
        let mut parts: Vec<&[u8]> = Vec::with_capacity(info_parts.len() + 2);
        if idx > 1 {
            parts.push(&prev[..]);
        }
        parts.extend_from_slice(info_parts);
        parts.push(&counter);
        prev = hmac_sha256(prk, &parts);
        let take = (out_len - okm.len()).min(32);
        okm.extend_from_slice(&prev[..take]);
    }
    Ok(okm)
}

/// Convenience `HKDF-SHA256(salt, ikm, info_parts, out_len)`.
///
/// # Errors
/// [`RecoverError::Integrity`] if `out_len` is invalid.
pub fn hkdf(
    salt: &[u8],
    ikm: &[u8],
    info_parts: &[&[u8]],
    out_len: usize,
) -> RecoverResult<Zeroizing<Vec<u8>>> {
    let prk = hkdf_extract(salt, ikm);
    hkdf_expand(&prk, info_parts, out_len)
}

fn hkdf_expand_32(prk: &[u8; 32], info_parts: &[&[u8]]) -> RecoverResult<[u8; 32]> {
    let raw = hkdf_expand(prk, info_parts, 32)?;
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

/// Unwraps the 32-byte Master Vault Key from a validated [`KeySlot`] using a passphrase or
/// 32-byte recovery-key entropy.
///
/// # Errors
/// [`RecoverError::InvalidCredentials`] if the slot fails AEAD authentication.
pub fn open_key_slot(
    vault_id: &[u8; 16],
    slot: &KeySlot,
    secret_bytes: &[u8],
) -> RecoverResult<SecretKey> {
    let normalized: Zeroizing<Vec<u8>> = match slot.kind {
        KeySlotKind::Passphrase => {
            let text = std::str::from_utf8(secret_bytes).map_err(|_| {
                RecoverError::InvalidInput("passphrase must be valid UTF-8".to_owned())
            })?;
            Zeroizing::new(text.nfc().collect::<String>().into_bytes())
        }
        KeySlotKind::Recovery => Zeroizing::new(secret_bytes.to_vec()),
    };

    let params = Params::new(
        slot.kdf.memory_kib,
        slot.kdf.iterations,
        slot.kdf.parallelism,
        Some(32),
    )
    .map_err(|_| RecoverError::Integrity("invalid Argon2id parameters".to_owned()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0_u8; 32]);
    argon2
        .hash_password_into(&normalized, &slot.kdf.salt, &mut kek[..])
        .map_err(|_| RecoverError::Integrity("Argon2id key derivation failed".to_owned()))?;

    let mut aad = Vec::with_capacity(25 + 16 + 2 + 12 + 16);
    aad.extend_from_slice(b"backupemailpro/v1/keyslot");
    aad.extend_from_slice(vault_id);
    aad.push(slot.slot_id);
    aad.push(slot.kind.as_byte());
    aad.extend_from_slice(&slot.kdf.memory_kib.to_be_bytes());
    aad.extend_from_slice(&slot.kdf.iterations.to_be_bytes());
    aad.extend_from_slice(&slot.kdf.parallelism.to_be_bytes());
    aad.extend_from_slice(&slot.kdf.salt);

    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_ref())
        .map_err(|_| RecoverError::Integrity("invalid KEK length".to_owned()))?;
    let nonce = XNonce::try_from(slot.nonce.as_slice())
        .map_err(|_| RecoverError::Integrity("invalid key slot nonce".to_owned()))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &slot.wrapped_key,
                    aad: &aad,
                },
            )
            .map_err(|_| RecoverError::InvalidCredentials)?,
    );
    if plaintext.len() != 32 {
        return Err(RecoverError::Integrity(
            "unwrapped MVK has wrong length".to_owned(),
        ));
    }
    let mut mvk = [0_u8; 32];
    mvk.copy_from_slice(&plaintext);
    Ok(SecretKey::new(mvk))
}
