use anyhow::{Context, Result};
use clap::Parser;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::path::PathBuf;
use wasm_integrity_core::bytes_to_hex;

/// keygen: Generate an Ed25519 keypair for WASM module signing.
///
/// Produces two files:
///   <output-dir>/signing.key   — the private signing key (keep this SECRET)
///   <output-dir>/verifying.key — the public verifying key (distribute freely)
///
/// The signing key is used by `hash-gen --signing-key` to sign a manifest.
/// The verifying key is embedded in the manifest so any consumer can verify
/// the signature without needing the private key.
///
/// ⚠  NEVER share your signing.key. Anyone with it can forge signatures.
#[derive(Parser, Debug)]
#[command(name = "keygen", version, about)]
struct Cli {
    /// Directory where signing.key and verifying.key will be written
    #[arg(long = "output-dir", default_value = ".")]
    output_dir: PathBuf,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║             WASM Integrity — Ed25519 Key Generator          ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();

    // Create output directory if it doesn't exist
    std::fs::create_dir_all(&cli.output_dir)
        .with_context(|| format!("Failed to create output directory: {}", cli.output_dir.display()))?;

    // Generate a fresh Ed25519 keypair using the OS random source
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();

    // Encode as hex (human-readable, easy to inspect)
    let signing_hex = bytes_to_hex(&signing_key.to_bytes());
    let verifying_hex = bytes_to_hex(&verifying_key.to_bytes());

    // Write signing key (PRIVATE — 32 bytes / 64 hex chars)
    let signing_path = cli.output_dir.join("signing.key");
    std::fs::write(&signing_path, &signing_hex)
        .with_context(|| format!("Failed to write signing key to: {}", signing_path.display()))?;

    // Write verifying key (PUBLIC — 32 bytes / 64 hex chars)
    let verifying_path = cli.output_dir.join("verifying.key");
    std::fs::write(&verifying_path, &verifying_hex)
        .with_context(|| format!("Failed to write verifying key to: {}", verifying_path.display()))?;

    println!("  Algorithm:     Ed25519");
    println!("  Key size:      256-bit (32 bytes each)");
    println!();
    println!("  ┌─────────────────────────────────────────────────────────┐");
    println!("  │  Files written:                                         │");
    println!("  │                                                         │");
    println!("  │  🔐 {} │", signing_path.display());
    println!("  │     (PRIVATE — keep this secret, never share)          │");
    println!("  │                                                         │");
    println!("  │  🔑 {} │", verifying_path.display());
    println!("  │     (PUBLIC  — embed in manifests, share freely)       │");
    println!("  └─────────────────────────────────────────────────────────┘");
    println!();
    println!("  Public key (verifying.key):");
    println!("    {}", verifying_hex);
    println!();
    println!("  Next step — sign your manifest during hash generation:");
    println!("    hash-gen --wasm <module.wasm> --output manifest.json \\");
    println!("             --signing-key {}", signing_path.display());
    println!();

    Ok(())
}
