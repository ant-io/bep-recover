//! `bep-recover` CLI: cross-platform (macOS, Linux, Windows), open-source, read-only recovery
//! and verification for BackupEmailPro Vault Format v1.

use std::env;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bep_recover::{RecoverError, RecoverResult, UnlockSecret, Vault, verify_export};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> RecoverResult<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err(RecoverError::InvalidInput("missing subcommand".to_owned()));
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        "inspect" => cmd_inspect(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "export" => cmd_export(&args[1..]),
        "verify-export" => cmd_verify_export(&args[1..]),
        other => Err(RecoverError::InvalidInput(format!(
            "unknown subcommand '{other}' (run with --help)"
        ))),
    }
}

fn cmd_inspect(args: &[String]) -> RecoverResult<()> {
    let path = args.first().ok_or_else(|| {
        RecoverError::InvalidInput("usage: bep-recover inspect <vault-dir>".to_owned())
    })?;
    let summary = Vault::inspect(Path::new(path))?;
    print_json(&summary)
}

fn cmd_verify(args: &[String]) -> RecoverResult<()> {
    let vault_dir = args.first().ok_or_else(|| {
        RecoverError::InvalidInput("usage: bep-recover verify <vault-dir> [secret flag]".to_owned())
    })?;
    let secret = read_secret(&args[1..])?;
    let vault = Vault::open(Path::new(vault_dir), secret.as_unlock_secret())?;
    let summary = vault.verify()?;
    print_json(&summary)
}

fn cmd_export(args: &[String]) -> RecoverResult<()> {
    let vault_dir = args.first().ok_or_else(|| {
        RecoverError::InvalidInput(
            "usage: bep-recover export <vault-dir> (--eml <dir> | --mbox <file>) [secret flag]"
                .to_owned(),
        )
    })?;
    let mut eml_out: Option<PathBuf> = None;
    let mut mbox_out: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--eml" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    RecoverError::InvalidInput("--eml requires a path".to_owned())
                })?;
                eml_out = Some(PathBuf::from(v));
            }
            "--mbox" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    RecoverError::InvalidInput("--mbox requires a path".to_owned())
                })?;
                mbox_out = Some(PathBuf::from(v));
            }
            _ => {}
        }
        i += 1;
    }

    let secret = read_secret(&args[1..])?;
    let vault = Vault::open(Path::new(vault_dir), secret.as_unlock_secret())?;
    let summary = match (eml_out, mbox_out) {
        (Some(dir), None) => vault.export_eml(&dir)?,
        (None, Some(file)) => vault.export_mbox(&file)?,
        _ => {
            return Err(RecoverError::InvalidInput(
                "pass exactly one of --eml <dir> or --mbox <file>".to_owned(),
            ));
        }
    };
    print_json(&summary)
}

fn cmd_verify_export(args: &[String]) -> RecoverResult<()> {
    let export_file = args.first().ok_or_else(|| {
        RecoverError::InvalidInput(
            "usage: bep-recover verify-export <export-file> --signing-key-id <hex> [--sidecar <path>]"
                .to_owned(),
        )
    })?;
    let mut signing_key_id: Option<String> = None;
    let mut sidecar: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--signing-key-id" => {
                i += 1;
                signing_key_id = args.get(i).cloned();
            }
            "--sidecar" => {
                i += 1;
                sidecar = args.get(i).map(PathBuf::from);
            }
            other => {
                return Err(RecoverError::InvalidInput(format!(
                    "unexpected flag '{other}'"
                )));
            }
        }
        i += 1;
    }
    let key_id = signing_key_id.ok_or_else(|| {
        RecoverError::InvalidInput("--signing-key-id <64-hex> is required".to_owned())
    })?;
    let export_path = Path::new(export_file);
    let sidecar_path =
        sidecar.unwrap_or_else(|| PathBuf::from(format!("{export_file}.bepsig.json")));
    let report = verify_export(export_path, &sidecar_path, &key_id)?;
    print_json(&report)
}

enum OwnedSecret {
    Passphrase(Zeroizing<String>),
    RecoveryKey(Zeroizing<String>),
}

impl OwnedSecret {
    fn as_unlock_secret(&self) -> UnlockSecret<'_> {
        match self {
            Self::Passphrase(s) => UnlockSecret::Passphrase(s.as_str()),
            Self::RecoveryKey(s) => UnlockSecret::RecoveryKey(s.as_str()),
        }
    }
}

fn read_secret(args: &[String]) -> RecoverResult<OwnedSecret> {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--passphrase-file" => {
                let p = args.get(i + 1).ok_or_else(|| {
                    RecoverError::InvalidInput("--passphrase-file requires a path".to_owned())
                })?;
                return Ok(OwnedSecret::Passphrase(read_trimmed_file(Path::new(p))?));
            }
            "--recovery-key-file" => {
                let p = args.get(i + 1).ok_or_else(|| {
                    RecoverError::InvalidInput("--recovery-key-file requires a path".to_owned())
                })?;
                return Ok(OwnedSecret::RecoveryKey(read_trimmed_file(Path::new(p))?));
            }
            "--passphrase-stdin" => {
                return Ok(OwnedSecret::Passphrase(read_trimmed_stdin()?));
            }
            "--recovery-key-stdin" => {
                return Ok(OwnedSecret::RecoveryKey(read_trimmed_stdin()?));
            }
            _ => {}
        }
        i += 1;
    }
    Err(RecoverError::InvalidInput(
        "specify one of --passphrase-file, --recovery-key-file, --passphrase-stdin, or --recovery-key-stdin"
            .to_owned(),
    ))
}

fn read_trimmed_file(path: &Path) -> RecoverResult<Zeroizing<String>> {
    let raw = Zeroizing::new(fs::read_to_string(path)?);
    Ok(Zeroizing::new(
        raw.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

fn read_trimmed_stdin() -> RecoverResult<Zeroizing<String>> {
    let mut buf = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut buf)?;
    Ok(Zeroizing::new(
        buf.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

fn print_json<T: serde::Serialize>(val: &T) -> RecoverResult<()> {
    let text = serde_json::to_string_pretty(val)
        .map_err(|_| RecoverError::Integrity("failed to format JSON output".to_owned()))?;
    println!("{text}");
    Ok(())
}

fn print_usage() {
    println!(
        "bep-recover — Open-source read-only recovery & verification for BackupEmailPro vaults\n\n\
         USAGE:\n\
           bep-recover inspect <vault-dir>\n\
           bep-recover verify <vault-dir> (--passphrase-file P | --recovery-key-file P | --passphrase-stdin | --recovery-key-stdin)\n\
           bep-recover export <vault-dir> (--eml <dir> | --mbox <file>) (--passphrase-file P | --recovery-key-file P | --passphrase-stdin | --recovery-key-stdin)\n\
           bep-recover verify-export <export-file> --signing-key-id <64-hex> [--sidecar <path>]"
    );
}
