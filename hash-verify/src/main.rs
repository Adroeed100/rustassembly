use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::process;
use wasm_integrity_core::{compute_sha256, Manifest};

/// hash-verify: Verify a WASM module's integrity against a manifest.
///
/// Re-computes the SHA-256 hash of a .wasm file and compares it against
/// the hash stored in a previously generated manifest. Reports PASS if
/// the hashes match (integrity confirmed) or FAIL if they don't
/// (module may have been altered or corrupted).
#[derive(Parser, Debug)]
#[command(name = "hash-verify", version, about)]
struct Cli {
    /// Path to the .wasm file to verify
    #[arg(long = "wasm")]
    wasm_path: PathBuf,

    /// Path to the manifest JSON file containing the expected hash
    #[arg(long = "manifest")]
    manifest_path: PathBuf,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║                  WASM Integrity Hash Verifier               ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();

    // Verify input files exist
    if !cli.wasm_path.exists() {
        anyhow::bail!("WASM file not found: {}", cli.wasm_path.display());
    }
    if !cli.manifest_path.exists() {
        anyhow::bail!("Manifest file not found: {}", cli.manifest_path.display());
    }

    // Load manifest
    let manifest_json = std::fs::read_to_string(&cli.manifest_path)
        .with_context(|| format!("Failed to read manifest: {}", cli.manifest_path.display()))?;
    let manifest: Manifest = serde_json::from_str(&manifest_json)
        .context("Failed to parse manifest JSON")?;

    println!("  Module:    {}", manifest.module_name);
    println!("  WASM file: {}", cli.wasm_path.display());
    println!("  Manifest:  {}", cli.manifest_path.display());
    println!("  Algorithm: {}", manifest.hash_algorithm);
    println!();

    // Re-compute hash independently
    print!("  Computing SHA-256 hash... ");
    let computed_hash = compute_sha256(&cli.wasm_path)
        .context("Failed to compute hash of WASM file")?;
    println!("done.");
    println!();

    // Compare hashes
    let expected_hash = &manifest.hash;

    if computed_hash == *expected_hash {
        println!("  ┌─────────────────────────────────────────────────────────┐");
        println!("  │  ✅  PASS: Hash matches — WASM module integrity        │");
        println!("  │            confirmed.                                   │");
        println!("  └─────────────────────────────────────────────────────────┘");
        println!();
        println!("  Hash: {}", computed_hash);
        println!();
        println!("  Build metadata from manifest:");
        println!("    Toolchain:  {}", manifest.rust_toolchain_version);
        println!("    Target:     {}", manifest.wasm_target);
        println!("    Git commit: {}", manifest.git_commit.as_deref().unwrap_or("N/A"));
        println!("    Generated:  {}", manifest.build_timestamp);
        println!();
    } else {
        println!("  ┌─────────────────────────────────────────────────────────┐");
        println!("  │  ❌  FAIL: Hash mismatch — module may have been        │");
        println!("  │            altered or corrupted.                        │");
        println!("  └─────────────────────────────────────────────────────────┘");
        println!();
        println!("  Expected (from manifest): {}", expected_hash);
        println!("  Computed (from file):     {}", computed_hash);
        println!();
        println!("  ⚠  Do NOT load or execute this module.");
        println!();

        process::exit(1);
    }

    Ok(())
}
