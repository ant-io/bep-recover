//! Read-only cryptographic verification and decryption primitives (`docs/vault-format.md`):
//! header MAC verification, per-target outer unwrap (`BEPW`), multi-stage cascade blob
//! opening (`BEPB`), bounded zstd decompression, keyed BLAKE3 content-address check, and
//! ML-DSA-87 (+ Ed25519) signature verification.

use std::io::Read as _;

use aes_gcm::{
    Aes256Gcm, Nonce as AesNonce,
    aead::{Aead as _, Payload},
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ctr::cipher::{InnerIvInit as _, KeyInit as CipherKeyInit, StreamCipher as _};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature as MlDsaSignature, VerifyingKey as MlDsaVk};
use serpent::Serpent;
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::{RecoverError, RecoverResult};
use crate::kdf::{SecretKey, VaultSubkeys, hkdf, hmac_sha256, hmac_sha512};
use crate::models::{
    BlobKind, CipherPipeline, CipherStage, SignaturePurpose, SigningPublicKey, TargetBinding,
    VaultHeader, VaultSignature, decode_hex_fixed,
};

type Serpent256Ctr = ctr::Ctr128BE<Serpent>;

const BLOB_MAGIC: &[u8; 4] = b"BEPB";
const WRAP_MAGIC: &[u8; 4] = b"BEPW";
const BLOB_HEADER_LEN: usize = 42;
const MAX_PLAINTEXT_LEN: u64 = 256 * 1024 * 1024;

/// Verifies `header.header_mac` in constant time under `header_key`.
///
/// # Errors
/// [`RecoverError::Integrity`] when the MAC does not match.
pub fn verify_header_mac(header: &VaultHeader, header_key: &SecretKey) -> RecoverResult<()> {
    let body = header.mac_body()?;
    let expected = hmac_sha256(header_key.as_bytes(), &[b"backupemailpro/v1/header", &body]);
    if bool::from(expected.as_slice().ct_eq(&header.header_mac)) {
        Ok(())
    } else {
        Err(RecoverError::Integrity(
            "vault.json header_mac verification failed".to_owned(),
        ))
    }
}

/// Unwraps a per-target `BEPW` outer envelope when `binding.policy.outer_wrap` is set,
/// or enforces an unwrapped `BEPB` blob when `outer_wrap` is `None`.
///
/// # Errors
/// [`RecoverError::Integrity`] on missing/unexpected wrap, bad AAD, or failed tag.
pub fn target_unwrap(
    vault_id: &[u8; 16],
    target_wrap_key: &SecretKey,
    binding: &TargetBinding,
    object_key: &str,
    raw: &[u8],
) -> RecoverResult<Vec<u8>> {
    let Some(stage) = binding.policy.outer_wrap else {
        if raw.len() >= 4 && &raw[..4] == BLOB_MAGIC {
            return Ok(raw.to_vec());
        }
        return Err(RecoverError::Integrity(format!(
            "object {object_key} does not start with BEPB"
        )));
    };

    let tid_bytes = binding.target_id.as_bytes();
    let tid_len = tid_bytes.len();
    let header_len = 10 + tid_len + 32;
    if raw.len() < header_len + stage.nonce_len() + stage.tag_len()
        || &raw[..4] != WRAP_MAGIC
        || u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) != 1
        || raw[8] != stage.as_byte()
        || usize::from(raw[9]) != tid_len
        || &raw[10..10 + tid_len] != tid_bytes
    {
        return Err(RecoverError::Integrity(format!(
            "outer wrap header mismatch on {object_key}"
        )));
    }

    let wrap_salt = &raw[10 + tid_len..header_len];
    let body = &raw[header_len..];
    let tid_len_u8 = u8::try_from(tid_len)
        .map_err(|_| RecoverError::Integrity("target_id too long".to_owned()))?;
    let target_key = hkdf(
        vault_id,
        target_wrap_key.as_bytes(),
        &[b"bep-v1-target-wrap", &[tid_len_u8], tid_bytes],
        32,
    )?;
    let stage_info = format!("bep-v1-target-wrap-stage-{}", stage.cipher_id());
    let okm = hkdf(
        wrap_salt,
        &target_key,
        &[stage_info.as_bytes()],
        stage.key_len(),
    )?;

    let key_bytes = object_key.as_bytes();
    let key_len_u16 = u16::try_from(key_bytes.len())
        .map_err(|_| RecoverError::Integrity("object_key too long".to_owned()))?;
    let mut aad = Vec::with_capacity(16 + 4 + 1 + 1 + tid_len + 2 + key_bytes.len());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&1_u32.to_be_bytes());
    aad.push(stage.as_byte());
    aad.push(tid_len_u8);
    aad.extend_from_slice(tid_bytes);
    aad.extend_from_slice(&key_len_u16.to_be_bytes());
    aad.extend_from_slice(key_bytes);

    let inner = open_stage(stage, &okm, &aad, body)?;
    if inner.len() < 4 || &inner[..4] != BLOB_MAGIC {
        return Err(RecoverError::Integrity(format!(
            "unwrapped object {object_key} does not start with BEPB"
        )));
    }
    Ok(inner.to_vec())
}

/// Opens a `BEPB` sealed blob, authenticates every stage outermost-first, unframes and
/// decompresses bounded by `plaintext_len`, and verifies the keyed BLAKE3 `blob_id`.
///
/// # Errors
/// [`RecoverError::Integrity`] on any cryptographic, framing, or content-address failure.
pub fn open_blob(
    vault_id: &[u8; 16],
    pipeline: CipherPipeline,
    subkeys: &VaultSubkeys,
    kind: BlobKind,
    expected_blob_id: &[u8; 32],
    sealed: &[u8],
) -> RecoverResult<Zeroizing<Vec<u8>>> {
    if sealed.len() < BLOB_HEADER_LEN + pipeline.overhead() + 9
        || &sealed[..4] != BLOB_MAGIC
        || u32::from_be_bytes([sealed[4], sealed[5], sealed[6], sealed[7]]) != 1
        || sealed[8] != kind.as_byte()
        || sealed[9] != pipeline.as_byte()
    {
        return Err(RecoverError::Integrity(
            "invalid BEPB blob header".to_owned(),
        ));
    }

    let seal_salt = &sealed[10..BLOB_HEADER_LEN];
    let parent = match kind {
        BlobKind::Message => subkeys.blob_key.as_bytes(),
        BlobKind::SnapshotManifest => subkeys.manifest_key.as_bytes(),
    };

    let stages = pipeline.stages();
    let mut current = Zeroizing::new(sealed[BLOB_HEADER_LEN..].to_vec());
    for (idx, &stage) in stages.iter().enumerate().rev() {
        let stage_idx = u8::try_from(idx)
            .map_err(|_| RecoverError::Integrity("stage index overflow".to_owned()))?;
        let info = format!("bep-v1-blob-stage-{stage_idx}-{}", stage.cipher_id());
        let okm = hkdf(seal_salt, parent, &[info.as_bytes()], stage.key_len())?;
        let mut aad = [0_u8; 55];
        aad[..16].copy_from_slice(vault_id);
        aad[16..48].copy_from_slice(expected_blob_id);
        aad[48] = kind.as_byte();
        aad[49..53].copy_from_slice(&1_u32.to_be_bytes());
        aad[53] = pipeline.as_byte();
        aad[54] = stage_idx;
        current = open_stage(stage, &okm, &aad, &current)?;
    }

    let plaintext = unframe(&current)?;
    let computed = keyed_blake3(&subkeys.dedup_key, &plaintext);
    if !bool::from(computed.as_slice().ct_eq(expected_blob_id)) {
        return Err(RecoverError::Integrity(
            "decrypted blob content address mismatch".to_owned(),
        ));
    }
    Ok(plaintext)
}

/// Computes `BLAKE3-keyed(dedup_key, plaintext)`.
#[must_use]
pub fn keyed_blake3(dedup_key: &SecretKey, plaintext: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(dedup_key.as_bytes());
    hasher.update(plaintext);
    let out = *hasher.finalize().as_bytes();
    hasher.zeroize();
    out
}

/// Verifies an ML-DSA-87 (+ optional Ed25519) signature (`docs/vault-format.md`, Signatures).
///
/// # Errors
/// [`RecoverError::Integrity`] on any key-id, suite, purpose, or signature mismatch.
pub fn verify_signature(
    key: &SigningPublicKey,
    trusted_key_id: &[u8; 32],
    vault_id: &[u8; 16],
    purpose: SignaturePurpose,
    body: &[u8],
    sig: &VaultSignature,
) -> RecoverResult<()> {
    key.validate()?;
    let key_id = key.key_id();
    if !bool::from(key_id.as_slice().ct_eq(trusted_key_id)) {
        return Err(RecoverError::Integrity(
            "signing key does not match trusted signing_key_id".to_owned(),
        ));
    }
    sig.validate()?;
    let sig_key_id = decode_hex_fixed::<32>(&sig.key_id, "signature.key_id")?;
    if sig.purpose != purpose
        || sig.suite != key.suite
        || !bool::from(sig_key_id.as_slice().ct_eq(&key_id))
    {
        return Err(RecoverError::Integrity(
            "signature purpose, suite, or key_id mismatch".to_owned(),
        ));
    }

    let body_len = u64::try_from(body.len())
        .map_err(|_| RecoverError::Integrity("signed body too large".to_owned()))?;
    let mut message = Vec::with_capacity(24 + 1 + 16 + 1 + 32 + 8 + body.len());
    message.extend_from_slice(b"backupemailpro/v1/signed");
    message.push(purpose.as_byte());
    message.extend_from_slice(vault_id);
    message.push(key.suite.as_byte());
    message.extend_from_slice(&key_id);
    message.extend_from_slice(&body_len.to_be_bytes());
    message.extend_from_slice(body);

    let encoded_vk = EncodedVerifyingKey::<MlDsa87>::try_from(key.mldsa87_verifying_key.as_slice())
        .map_err(|_| RecoverError::Integrity("invalid ML-DSA-87 verifying key".to_owned()))?;
    let vk = MlDsaVk::<MlDsa87>::decode(&encoded_vk);
    let mldsa_sig = MlDsaSignature::<MlDsa87>::try_from(sig.mldsa87.as_slice())
        .map_err(|_| RecoverError::Integrity("malformed ML-DSA-87 signature".to_owned()))?;
    if !vk.verify_with_context(&message, purpose.context(), &mldsa_sig) {
        return Err(RecoverError::Integrity(
            "ML-DSA-87 signature verification failed".to_owned(),
        ));
    }

    if let (Some(ed_pub), Some(ed_sig)) = (&key.ed25519_verifying_key, &sig.ed25519) {
        verify_ed25519_cosign(ed_pub, ed_sig, purpose.context(), &message)?;
    }
    Ok(())
}

fn verify_ed25519_cosign(
    ed_pub: &[u8],
    ed_sig: &[u8],
    ctx: &[u8],
    message: &[u8],
) -> RecoverResult<()> {
    let pub_arr: [u8; 32] = ed_pub
        .try_into()
        .map_err(|_| RecoverError::Integrity("invalid Ed25519 key length".to_owned()))?;
    let sig_arr: [u8; 64] = ed_sig
        .try_into()
        .map_err(|_| RecoverError::Integrity("invalid Ed25519 sig length".to_owned()))?;
    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(&pub_arr)
        .map_err(|_| RecoverError::Integrity("invalid Ed25519 verifying key".to_owned()))?;
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| RecoverError::Integrity("context too long".to_owned()))?;
    let mut cosign = Vec::with_capacity(21 + 1 + ctx.len() + message.len());
    cosign.extend_from_slice(b"bep-v1-ed25519-cosign");
    cosign.push(ctx_len);
    cosign.extend_from_slice(ctx);
    cosign.extend_from_slice(message);
    ed_vk
        .verify_strict(&cosign, &ed25519_dalek::Signature::from_bytes(&sig_arr))
        .map_err(|_| RecoverError::Integrity("Ed25519 co-signature verification failed".to_owned()))
}

fn open_stage(
    stage: CipherStage,
    okm: &[u8],
    aad: &[u8],
    input: &[u8],
) -> RecoverResult<Zeroizing<Vec<u8>>> {
    let nonce_len = stage.nonce_len();
    let tag_len = stage.tag_len();
    if input.len() < nonce_len + tag_len {
        return Err(RecoverError::Integrity("truncated cipher stage".to_owned()));
    }
    match stage {
        CipherStage::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(okm)
                .map_err(|_| RecoverError::Integrity("invalid XChaCha20 key".to_owned()))?;
            let nonce = XNonce::try_from(&input[..nonce_len])
                .map_err(|_| RecoverError::Integrity("invalid XChaCha20 nonce".to_owned()))?;
            let ct = &input[nonce_len..];
            cipher
                .decrypt(&nonce, Payload { msg: ct, aad })
                .map(Zeroizing::new)
                .map_err(|_| RecoverError::Integrity("XChaCha20-Poly1305 auth failed".to_owned()))
        }
        CipherStage::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(okm)
                .map_err(|_| RecoverError::Integrity("invalid AES-256-GCM key".to_owned()))?;
            let nonce = AesNonce::try_from(&input[..nonce_len])
                .map_err(|_| RecoverError::Integrity("invalid AES-256-GCM nonce".to_owned()))?;
            let ct = &input[nonce_len..];
            cipher
                .decrypt(&nonce, Payload { msg: ct, aad })
                .map(Zeroizing::new)
                .map_err(|_| RecoverError::Integrity("AES-256-GCM auth failed".to_owned()))
        }
        CipherStage::Serpent256CtrHmacSha512 => {
            open_serpent_stage(okm, aad, input, nonce_len, tag_len)
        }
    }
}

fn open_serpent_stage(
    okm: &[u8],
    aad: &[u8],
    input: &[u8],
    nonce_len: usize,
    tag_len: usize,
) -> RecoverResult<Zeroizing<Vec<u8>>> {
    let iv = &input[..nonce_len];
    let ct = &input[nonce_len..input.len() - tag_len];
    let tag = &input[input.len() - tag_len..];
    let enc_key = &okm[..32];
    let mac_key = &okm[32..96];
    let aad_len = u32::try_from(aad.len())
        .map_err(|_| RecoverError::Integrity("AAD too large".to_owned()))?;
    let expected = hmac_sha512(
        mac_key,
        &[
            b"bep-v1-serpent256ctr-hmacsha512",
            &aad_len.to_be_bytes(),
            aad,
            iv,
            ct,
        ],
    );
    if !bool::from(expected.as_slice().ct_eq(tag)) {
        return Err(RecoverError::Integrity(
            "Serpent-256-CTR HMAC-SHA-512 auth failed".to_owned(),
        ));
    }
    let mut out = Zeroizing::new(ct.to_vec());
    let serpent = <Serpent as CipherKeyInit>::new_from_slice(enc_key)
        .map_err(|_| RecoverError::Integrity("invalid Serpent-256 key".to_owned()))?;
    let core = ctr::CtrCore::<Serpent, ctr::flavors::Ctr128BE>::inner_iv_slice_init(serpent, iv)
        .map_err(|_| RecoverError::Integrity("invalid Serpent-256 IV".to_owned()))?;
    let mut cipher = Serpent256Ctr::from_core(core);
    cipher.apply_keystream(&mut out);
    Ok(out)
}

fn unframe(framed: &[u8]) -> RecoverResult<Zeroizing<Vec<u8>>> {
    if framed.len() < 9 {
        return Err(RecoverError::Integrity("truncated blob framing".to_owned()));
    }
    let compression = framed[0];
    let expected_len = u64::from_be_bytes([
        framed[1], framed[2], framed[3], framed[4], framed[5], framed[6], framed[7], framed[8],
    ]);
    if expected_len > MAX_PLAINTEXT_LEN {
        return Err(RecoverError::Integrity(
            "blob plaintext exceeds 256 MiB".to_owned(),
        ));
    }
    let expected_usize = usize::try_from(expected_len)
        .map_err(|_| RecoverError::Integrity("blob length overflow".to_owned()))?;
    let payload = &framed[9..];
    match compression {
        0x00 => {
            if payload.len() != expected_usize {
                return Err(RecoverError::Integrity(
                    "uncompressed blob length mismatch".to_owned(),
                ));
            }
            Ok(Zeroizing::new(payload.to_vec()))
        }
        0x01 => {
            let decoder = zstd::stream::read::Decoder::new(payload)
                .map_err(|_| RecoverError::Integrity("invalid zstd frame".to_owned()))?;
            let mut bounded = decoder.take(expected_len.saturating_add(1));
            let mut out = Zeroizing::new(Vec::with_capacity(expected_usize));
            bounded
                .read_to_end(&mut out)
                .map_err(|_| RecoverError::Integrity("zstd decompression failed".to_owned()))?;
            if out.len() != expected_usize {
                return Err(RecoverError::Integrity(
                    "decompressed blob length mismatch".to_owned(),
                ));
            }
            Ok(out)
        }
        _ => Err(RecoverError::Integrity(
            "unknown compression flag".to_owned(),
        )),
    }
}
