use anyhow::{Context, Result};
use chrono::Utc;
use clap::Parser;
use std::path::PathBuf;
use std::process::Command;
use wasm_integrity_core::{bytes_to_hex, compute_sha256, load_signing_key, sign_manifest_hash, Manifest};

/// hash-gen: Generate an integrity (and optionally authenticity) manifest for a WASM module.
///
/// Phase 1 — Integrity only (no --signing-key):
///   Hashes the .wasm file and writes a manifest with the SHA-256 hash.
///   Confirms the file wasn't corrupted, but not who created it.
///
/// Phase 2 — Integrity + Authenticity (with --signing-key):
///   Also signs the hash with your Ed25519 private key (from `keygen`).
///   Consumers can now verify both the hash AND that you signed it.
#[derive(Parser, Debug)]
#[command(name = "hash-gen", version, about)]
struct Cli {
    /// Path to the .wasm file to hash
    #[arg(long = "wasm")]
    wasm_path: PathBuf,

    /// Path where the manifest JSON will be written
    #[arg(long = "output")]
    output_path: PathBuf,

    /// Module name to record in the manifest (defaults to the .wasm filename stem)
    #[arg(long = "name")]
    module_name: Option<String>,

    /// (Phase 2) Path to your Ed25519 signing key file produced by `keygen`.
    /// If provided, the manifest will include a digital signature for authenticity.
    #[arg(long = "signing-key")]
    signing_key_path: Option<PathBuf>,
}

/// Attempts to read the current git commit hash via `git rev-parse HEAD`.
/// Returns None if git is unavailable or the directory is not a git repo.
fn get_git_commit() -> Option<String> {
    Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .and_then(|output| {
            if output.status.success() {
                Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
            } else {
                None
            }
        })
}

/// Reads the Rust toolchain version from `rustc --version`.
fn get_rust_version() -> String {
    Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let module_name = cli.module_name.unwrap_or_else(|| {
        cli.wasm_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown-module".to_string())
    });

    let phase = if cli.signing_key_path.is_some() {
        "Phase 2 — Integrity + Authenticity (signed)"
    } else {
        "Phase 1 — Integrity only (no signature)"
    };

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║                    WASM Integrity Hash Generator            ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();
    println!("  Mode:      {}", phase);
    println!("  Module:    {}", module_name);
    println!("  WASM file: {}", cli.wasm_path.display());
    println!();

    if !cli.wasm_path.exists() {
        anyhow::bail!("WASM file not found: {}", cli.wasm_path.display());
    }

    // ── Step 1: Compute SHA-256 hash ─────────────────────────────────────────
    print!("  [1/{}] Computing SHA-256 hash... ", if cli.signing_key_path.is_some() { "2" } else { "1" });
    let hash = compute_sha256(&cli.wasm_path)
        .context("Failed to compute hash of WASM file")?;
    println!("done.");
    println!();

    // ── Step 2 (optional): Sign the hash with Ed25519 ────────────────────────
    let (signature, signer_public_key) = if let Some(ref key_path) = cli.signing_key_path {
        print!("  [2/2] Signing hash with Ed25519 key... ");
        let signing_key = load_signing_key(key_path)
            .with_context(|| format!("Failed to load signing key from: {}", key_path.display()))?;
        let verifying_key = signing_key.verifying_key();

        let sig_hex = sign_manifest_hash(&hash, &signing_key);
        let pk_hex = bytes_to_hex(&verifying_key.to_bytes());
        println!("done.");
        println!();
        (Some(sig_hex), Some(pk_hex))
    } else {
        (None, None)
    };

    // ── Build and write manifest ──────────────────────────────────────────────
    let rust_version = get_rust_version();
    let git_commit = get_git_commit();
    let timestamp = Utc::now().to_rfc3339();

    let manifest = Manifest {
        module_name: module_name.clone(),
        hash_algorithm: "SHA-256".to_string(),
        hash: hash.clone(),
        build_timestamp: timestamp,
        rust_toolchain_version: rust_version.clone(),
        wasm_target: "wasm32-unknown-unknown".to_string(),
        git_commit: git_commit.clone(),
        signature: signature.clone(),
        signer_public_key: signer_public_key.clone(),
    };

    let json = serde_json::to_string_pretty(&manifest)
        .context("Failed to serialize manifest")?;
    std::fs::write(&cli.output_path, &json)
        .with_context(|| format!("Failed to write manifest to: {}", cli.output_path.display()))?;

    // ── Print results ─────────────────────────────────────────────────────────
    println!("  ┌─────────────────────────────────────────────────────────┐");
    println!("  │ SHA-256 Hash:                                          │");
    println!("  │ {}  │", hash);
    println!("  └─────────────────────────────────────────────────────────┘");
    println!();

    if let Some(ref sig) = signature {
        println!("  ┌─────────────────────────────────────────────────────────┐");
        println!("  │ Ed25519 Signature (first 64 chars):                    │");
        println!("  │ {}...  │", &sig[..64]);
        println!("  │ Public key embedded in manifest for verification.      │");
        println!("  └─────────────────────────────────────────────────────────┘");
        println!();
    }

    println!("  Metadata:");
    println!("    Toolchain:  {}", rust_version);
    println!("    Target:     wasm32-unknown-unknown");
    println!("    Git commit: {}", git_commit.as_deref().unwrap_or("N/A (not a git repo)"));
    println!("    Timestamp:  {}", manifest.build_timestamp);
    if signature.is_some() {
        println!("    Signed:     ✅ Yes (Ed25519)");
    } else {
        println!("    Signed:     ⚠  No — run with --signing-key for Phase 2 authenticity");
    }
    println!();
    println!("  ✓ Manifest written to: {}", cli.output_path.display());
    println!();

    Ok(())
}
