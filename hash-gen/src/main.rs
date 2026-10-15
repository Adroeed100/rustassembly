use anyhow::{Context, Result};
use chrono::Utc;
use clap::Parser;
use std::path::PathBuf;
use std::process::Command;
use wasm_integrity_core::{compute_sha256, Manifest};

/// hash-gen: Generate an integrity manifest for a WASM module.
///
/// Reads a .wasm file, computes its SHA-256 hash, and writes a JSON manifest
/// containing the hash and build metadata. This manifest is later consumed by
/// hash-verify to confirm the module hasn't been altered.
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
}

/// Attempts to read the current git commit hash via `git rev-parse HEAD`.
/// Returns None if git is not available or the directory is not a git repo.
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

    // Derive module name from the filename if not explicitly provided
    let module_name = cli.module_name.unwrap_or_else(|| {
        cli.wasm_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown-module".to_string())
    });

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║                    WASM Integrity Hash Generator            ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();

    // Verify the .wasm file exists
    if !cli.wasm_path.exists() {
        anyhow::bail!(
            "WASM file not found: {}",
            cli.wasm_path.display()
        );
    }

    println!("  Module:    {}", module_name);
    println!("  WASM file: {}", cli.wasm_path.display());
    println!();

    // Compute SHA-256 hash
    print!("  Computing SHA-256 hash... ");
    let hash = compute_sha256(&cli.wasm_path)
        .context("Failed to compute hash of WASM file")?;
    println!("done.");
    println!();

    // Gather metadata
    let rust_version = get_rust_version();
    let git_commit = get_git_commit();
    let timestamp = Utc::now().to_rfc3339();

    // Build manifest
    let manifest = Manifest {
        module_name: module_name.clone(),
        hash_algorithm: "SHA-256".to_string(),
        hash: hash.clone(),
        build_timestamp: timestamp,
        rust_toolchain_version: rust_version.clone(),
        wasm_target: "wasm32-unknown-unknown".to_string(),
        git_commit: git_commit.clone(),
    };

    // Write manifest to JSON file
    let json = serde_json::to_string_pretty(&manifest)
        .context("Failed to serialize manifest")?;
    std::fs::write(&cli.output_path, &json)
        .with_context(|| format!("Failed to write manifest to: {}", cli.output_path.display()))?;

    // Print results
    println!("  ┌─────────────────────────────────────────────────────────┐");
    println!("  │ SHA-256 Hash:                                          │");
    println!("  │ {}  │", hash);
    println!("  └─────────────────────────────────────────────────────────┘");
    println!();
    println!("  Metadata:");
    println!("    Toolchain: {}", rust_version);
    println!("    Target:    wasm32-unknown-unknown");
    println!("    Git commit: {}", git_commit.as_deref().unwrap_or("N/A (not a git repo)"));
    println!("    Timestamp: {}", manifest.build_timestamp);
    println!();
    println!("  ✓ Manifest written to: {}", cli.output_path.display());
    println!();

    Ok(())
}
