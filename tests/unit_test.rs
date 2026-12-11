//! Unit tests for `bep-recover` cryptographic primitives, BIP-39 decoding,
//! pre-auth header bounds, and lossless `mboxrd` serialization.

use std::error::Error;

use bep_recover::bip39::decode_recovery_key;
use bep_recover::kdf::{hkdf, hmac_sha256, hmac_sha512};
use bep_recover::models::VaultHeader;
use bep_recover::vault::write_mboxrd_message;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn bip39_decodes_known_24_word_vector_and_prefixes() -> TestResult {
    // Standard BIP-39 test vector: 256-bit all-zero entropy.
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon \
                    abandon abandon abandon abandon abandon abandon abandon abandon \
                    abandon abandon abandon abandon abandon abandon abandon art";
    let entropy = decode_recovery_key(mnemonic)?;
    assert_eq!(&*entropy, &[0_u8; 32]);

    // 4-letter prefixes, uppercase, and hyphen separators must normalize identically.
    let prefixed = "ABAN-aban-ABAN-aban aban aban aban aban \
                    aban aban aban aban aban aban aban aban \
                    aban aban aban aban aban aban aban art";
    let entropy_prefixed = decode_recovery_key(prefixed)?;
    assert_eq!(&*entropy_prefixed, &[0_u8; 32]);

    // Flipping the checksum word ("art" -> "abandon") must be rejected.
    let bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon abandon abandon abandon abandon abandon";
    assert!(decode_recovery_key(bad_checksum).is_err());

    // Wrong word count and unknown word must be rejected.
    assert!(decode_recovery_key("abandon abandon art").is_err());
    assert!(
        decode_recovery_key(
            "notaword abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon art"
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn rfc4231_hmac_and_rfc5869_hkdf_match_standard_vectors() -> TestResult {
    // RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?").
    let key = b"Jefe";
    let data = b"what do ya want for nothing?";

    let mac256 = hmac_sha256(key, &[data]);
    assert_eq!(
        hex::encode(*mac256),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    let mac512 = hmac_sha512(key, &[data]);
    assert_eq!(
        hex::encode(*mac512),
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
         9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
    );

    // RFC 5869 Test Case 1 (SHA-256).
    let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")?;
    let salt = hex::decode("000102030405060708090a0b0c")?;
    let info = hex::decode("f0f1f2f3f4f5f6f7f8f9")?;
    let okm = hkdf(&salt, &ikm, &[info.as_slice()], 42)?;
    assert_eq!(
        hex::encode(&*okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
         34007208d5b887185865"
    );
    Ok(())
}

#[test]
fn untrusted_vault_header_rejects_oversize_and_invalid_json() {
    let huge = vec![b' '; 300_000];
    assert!(VaultHeader::parse_untrusted(&huge).is_err());

    let wrong_format = br#"{"format":"other","format_version":1}"#;
    assert!(VaultHeader::parse_untrusted(wrong_format).is_err());
}

#[test]
fn mboxrd_escapes_from_lines_losslessly() -> TestResult {
    let msg = b"Subject: Test\r\n\r\nFrom Alice\n>From Bob\n>>From Carol\nNotFrom line";
    let mut out = Vec::new();
    let written = write_mboxrd_message(&mut out, msg)?;
    assert_eq!(written, out.len() as u64);

    let text = String::from_utf8(out)?;
    assert!(text.starts_with("From MAILER-DAEMON Thu Jan  1 00:00:00 1970\n"));
    assert!(text.contains("\n>From Alice\n"));
    assert!(text.contains("\n>>From Bob\n"));
    assert!(text.contains("\n>>>From Carol\n"));
    assert!(text.contains("\nNotFrom line\n\n"));
    Ok(())
}
