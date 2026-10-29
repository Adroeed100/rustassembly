use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::process;
use wasm_integrity_core::{compute_sha256, verify_manifest_signature, Manifest};

/// hash-verify: Verify a WASM module's integrity AND authenticity against a manifest.
///
/// Always checks integrity (SHA-256 hash). If the manifest contains a signature
/// from the developer (Phase 2), also verifies authenticity via Ed25519.
///
/// Exit codes:
///   0 — all checks passed
///   1 — integrity or signature check failed
#[derive(Parser, Debug)]
#[command(name = "hash-verify", version, about)]
struct Cli {
    /// Path to the .wasm file to verify
    #[arg(long = "wasm")]
    wasm_path: PathBuf,

    /// Path to the manifest JSON file (produced by hash-gen)
    #[arg(long = "manifest")]
    manifest_path: PathBuf,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║                  WASM Integrity Hash Verifier               ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();

    if !cli.wasm_path.exists() {
        anyhow::bail!("WASM file not found: {}", cli.wasm_path.display());
    }
    if !cli.manifest_path.exists() {
        anyhow::bail!("Manifest file not found: {}", cli.manifest_path.display());
    }

    // ── Load manifest ─────────────────────────────────────────────────────────
    let manifest_json = std::fs::read_to_string(&cli.manifest_path)
        .with_context(|| format!("Failed to read manifest: {}", cli.manifest_path.display()))?;
    let manifest: Manifest = serde_json::from_str(&manifest_json)
        .context("Failed to parse manifest JSON")?;

    let has_signature = manifest.signature.is_some();
    let mode = if has_signature {
        "Phase 2 — Integrity + Authenticity"
    } else {
        "Phase 1 — Integrity only (no signature in manifest)"
    };

    println!("  Module:    {}", manifest.module_name);
    println!("  WASM file: {}", cli.wasm_path.display());
    println!("  Manifest:  {}", cli.manifest_path.display());
    println!("  Mode:      {}", mode);
    println!();

    let mut all_passed = true;

    // ── Check 1: Integrity (SHA-256) ──────────────────────────────────────────
    print!("  [1/{}] Computing SHA-256 hash... ", if has_signature { "2" } else { "1" });
    let computed_hash = compute_sha256(&cli.wasm_path)
        .context("Failed to compute hash of WASM file")?;
    println!("done.");

    let integrity_pass = computed_hash == manifest.hash;

    if integrity_pass {
        println!("       ✅ PASS — Hash matches.");
        println!("          Hash: {}", computed_hash);
    } else {
        println!("       ❌ FAIL — Hash mismatch!");
        println!("          Expected (manifest): {}", manifest.hash);
        println!("          Computed (file):      {}", computed_hash);
        all_passed = false;
    }
    println!();

    // ── Check 2: Authenticity (Ed25519 signature) — Phase 2 only ─────────────
    if has_signature {
        print!("  [2/2] Verifying Ed25519 signature... ");
        let sig_hex = manifest.signature.as_deref().unwrap();
        let pk_hex = manifest.signer_public_key.as_deref().unwrap_or_default();

        match verify_manifest_signature(&manifest.hash, sig_hex, pk_hex) {
            Ok(true) => {
                println!("done.");
                println!("       ✅ PASS — Signature valid.");
                println!("          Signer key: {}...{}", &pk_hex[..8], &pk_hex[pk_hex.len().saturating_sub(8)..]);
            }
            Ok(false) => {
                println!("done.");
                println!("       ❌ FAIL — Signature INVALID!");
                println!("          The manifest may have been tampered with after signing.");
                all_passed = false;
            }
            Err(e) => {
                println!("error.");
                println!("       ❌ ERROR — Could not verify signature: {}", e);
                all_passed = false;
            }
        }
        println!();
    }

    // ── Summary ───────────────────────────────────────────────────────────────
    if all_passed {
        println!("  ┌─────────────────────────────────────────────────────────┐");
        if has_signature {
            println!("  │  ✅  PASS: Hash matches AND signature is valid.        │");
            println!("  │       Integrity confirmed. Authenticity confirmed.     │");
        } else {
            println!("  │  ✅  PASS: Hash matches — WASM module integrity        │");
            println!("  │       confirmed. (No signature — authenticity not      │");
            println!("  │       checked. Use `keygen` + `hash-gen --signing-key` │");
            println!("  │       to add Phase 2 authenticity verification.)       │");
        }
        println!("  └─────────────────────────────────────────────────────────┘");
        println!();
        println!("  Build metadata from manifest:");
        println!("    Toolchain:  {}", manifest.rust_toolchain_version);
        println!("    Target:     {}", manifest.wasm_target);
        println!("    Git commit: {}", manifest.git_commit.as_deref().unwrap_or("N/A"));
        println!("    Generated:  {}", manifest.build_timestamp);
        println!();
    } else {
        println!("  ┌─────────────────────────────────────────────────────────┐");
        println!("  │  ❌  FAIL: One or more checks failed.                   │");
        println!("  │       Do NOT load or execute this module.               │");
        println!("  └─────────────────────────────────────────────────────────┘");
        println!();
        process::exit(1);
    }

    Ok(())
}
