//! BIP-39 24-word English recovery key decoder (`docs/vault-format.md`, Key slots).
//! Accepts 24 words (or unique 4-letter prefixes), case- and whitespace-insensitive,
//! and verifies the 8-bit SHA-256 checksum before returning the 32 entropy bytes.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{RecoverError, RecoverResult};

const WORDLIST_RAW: &str = include_str!("bip39_english.txt");
const EXPECTED_WORDS: usize = 24;

/// Decodes a 24-word BIP-39 recovery key into its 32 entropy bytes.
///
/// # Errors
/// [`RecoverError::InvalidInput`] for wrong word count, unknown word, or checksum mismatch.
pub fn decode_recovery_key(phrase: &str) -> RecoverResult<Zeroizing<[u8; 32]>> {
    let list: Vec<&str> = WORDLIST_RAW.lines().filter(|l| !l.is_empty()).collect();
    if list.len() != 2048 {
        return Err(RecoverError::Integrity(
            "embedded BIP-39 wordlist is corrupted".to_owned(),
        ));
    }

    let lowered = Zeroizing::new(phrase.to_ascii_lowercase());
    let words: Vec<&str> = lowered
        .split(|c: char| c.is_ascii_whitespace() || c == '-')
        .filter(|token| !token.is_empty())
        .collect();
    if words.len() != EXPECTED_WORDS {
        return Err(RecoverError::InvalidInput(format!(
            "recovery key must have {EXPECTED_WORDS} words (found {})",
            words.len()
        )));
    }

    let mut bits = Zeroizing::new([0_u8; 33]);
    let mut bit_pos = 0_usize;
    for (idx, word) in words.iter().enumerate() {
        let code = lookup_word(&list, word).ok_or_else(|| {
            RecoverError::InvalidInput(format!(
                "word {} is not in the BIP-39 English list",
                idx + 1
            ))
        })?;
        for shift in (0..11).rev() {
            if (code >> shift) & 1 == 1 {
                bits[bit_pos / 8] |= 1_u8 << (7 - (bit_pos % 8));
            }
            bit_pos += 1;
        }
    }

    let mut entropy = Zeroizing::new([0_u8; 32]);
    entropy.copy_from_slice(&bits[..32]);
    let checksum = Sha256::digest(&entropy[..])[0];
    if checksum != bits[32] {
        return Err(RecoverError::InvalidInput(
            "recovery key checksum mismatch (check for a typo or swapped words)".to_owned(),
        ));
    }
    Ok(entropy)
}

fn lookup_word(list: &[&str], word: &str) -> Option<u16> {
    if let Ok(pos) = list.binary_search(&word) {
        return u16::try_from(pos).ok();
    }
    if word.len() >= 4 {
        let mut matches = list
            .iter()
            .enumerate()
            .filter(|(_, candidate)| candidate.starts_with(word));
        let (pos, _) = matches.next()?;
        if matches.next().is_none() {
            return u16::try_from(pos).ok();
        }
    }
    None
}
