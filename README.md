# bep-recover

Open-source, standalone, read-only recovery and verification tool for
[BackupEmailPro](https://backupemailpro.com) encrypted vaults (Vault Format v1).

- **Zero lock-in:** Decrypt any BackupEmailPro vault and export every message as
  standard RFC 5322 `.eml` files or lossless `mboxrd` `.mbox` on **macOS, Linux,
  or Windows**, with no license, no account, and no network connection.
- **Full cryptographic verification:** Verifies `vault.json` HMAC-SHA256,
  Argon2id key slots (passphrase or 24-word BIP-39 Recovery Key), ML-DSA-87
  (+ Ed25519) signed snapshot manifests, per-target outer wraps (`BEPW`),
  single / dual / triple cascade AEAD pipelines (`XChaCha20-Poly1305`,
  `AES-256-GCM`, `Serpent-256-CTR + HMAC-SHA-512`), keyed BLAKE3 content
  addresses, and `.bepsig.json` export attestations.
- **Auditable & memory-safe:** `#![forbid(unsafe_code)]`, zero network code,
  zero telemetry, `zeroize` on all secret buffers.

## Build from source

Requires Rust 1.88+ (no macOS-only or Unix-only dependencies):

```sh
cargo build --release
```

## Usage

### 1. Inspect a vault header (no secret required)

```sh
bep-recover inspect /path/to/vault
```

Prints the vault ID, cipher pipeline, target policy, header revision, and
`signing_key_id` fingerprint.

### 2. Verify a vault end-to-end

Checks `vault.json`, verifies the entire ML-DSA-87 manifest chain, and decrypts
and authenticates every live email blob to detect silent disk corruption:

```sh
bep-recover verify /path/to/vault --passphrase-file ./passphrase.txt
bep-recover verify /path/to/vault --recovery-key-file ./recovery-key.txt
```

### 3. Export every live message as `.eml` or lossless `.mbox`

```sh
# Individual RFC 5322 .eml files (one file per message)
bep-recover export /path/to/vault --eml ./recovered-mail --recovery-key-file ./recovery-key.txt

# Single lossless mboxrd archive (importable into Apple Mail, Thunderbird, etc.)
bep-recover export /path/to/vault --mbox ./recovered.mbox --recovery-key-file ./recovery-key.txt
```

You can also pipe a secret on stdin with `--passphrase-stdin` or
`--recovery-key-stdin` (avoid passing secrets as CLI arguments so they never
appear in shell history or process lists).

### 4. Verify a signed `.bepsig.json` export attestation (zero vault keys needed)

```sh
bep-recover verify-export ./all.mbox --signing-key-id <64-hex-signing-key-id>
```

Verifies the ML-DSA-87 (+ Ed25519) signature on `all.mbox.bepsig.json`, then
streams `all.mbox` to confirm its filename, byte size, and SHA-512 digest match.

## Specification & License

- Normative specification: <https://backupemailpro.com/spec/vault-format>
- Licensed under the **MIT License** (`LICENSE-MIT`).
