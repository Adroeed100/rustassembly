use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::process;
use wasmtime::{Engine, Linker, Module, Store};
use wasm_integrity_core::{compute_sha256, verify_manifest_signature, Manifest};

/// wasm-runner: Phase 3 — Runtime Policy Enforcer.
///
/// Enforces a security policy before loading any WASM module into a sandbox:
///
///   1. Integrity check  — SHA-256 hash must match the manifest
///   2. Authenticity check — Ed25519 signature must be valid (required if
///      the manifest contains a signature, or if --require-signature is set)
///
/// Only when ALL configured policy checks pass is the module loaded into
/// a Wasmtime sandbox and allowed to execute. On any failure, the module
/// is unconditionally refused — it is never loaded or instantiated.
///
/// This demonstrates the "verify before execute" principle for supply-chain
/// security of portable defense software modules.
#[derive(Parser, Debug)]
#[command(name = "wasm-runner", version, about)]
struct Cli {
    /// Path to the .wasm file to verify and execute
    #[arg(long = "wasm")]
    wasm_path: PathBuf,

    /// Path to the manifest JSON (produced by hash-gen)
    #[arg(long = "manifest")]
    manifest_path: PathBuf,

    /// Enforce that the manifest must contain a valid Ed25519 signature.
    /// If set and the manifest has no signature, execution is denied.
    /// Without this flag, unsigned manifests are accepted if integrity passes.
    #[arg(long = "require-signature", default_value_t = false)]
    require_signature: bool,
}

// ─── Policy check result ──────────────────────────────────────────────────────

#[derive(Debug)]
enum PolicyOutcome {
    Authorized,
    Denied(String),
}

// ─── Verification logic ───────────────────────────────────────────────────────

fn run_policy_checks(
    cli: &Cli,
    manifest: &Manifest,
) -> Result<PolicyOutcome> {
    let has_signature = manifest.signature.is_some();
    let total_checks = if has_signature { 2 } else { 1 };

    // ── Check 1: Integrity (SHA-256) ──────────────────────────────────────
    print!("  [{}/{}] Integrity check (SHA-256)... ", 1, total_checks);
    let computed_hash = compute_sha256(&cli.wasm_path)
        .context("Failed to compute hash of WASM file")?;

    if computed_hash != manifest.hash {
        println!("FAIL.");
        println!("       Expected (manifest): {}", manifest.hash);
        println!("       Computed (file):      {}", computed_hash);
        return Ok(PolicyOutcome::Denied(
            "SHA-256 hash mismatch — module may have been altered or corrupted.".to_string(),
        ));
    }
    println!("PASS.");
    println!("         ✅ Hash: {}", computed_hash);

    // ── Check 2: Authenticity (Ed25519) — if manifest has signature ───────
    if has_signature {
        print!("  [{}/{}] Authenticity check (Ed25519)... ", 2, total_checks);
        let sig_hex = manifest.signature.as_deref().unwrap();
        let pk_hex = manifest.signer_public_key.as_deref().unwrap_or("");

        match verify_manifest_signature(&manifest.hash, sig_hex, pk_hex) {
            Ok(true) => {
                println!("PASS.");
                println!(
                    "         ✅ Signer: {}...{}",
                    &pk_hex[..8.min(pk_hex.len())],
                    &pk_hex[pk_hex.len().saturating_sub(8)..]
                );
            }
            Ok(false) => {
                println!("FAIL.");
                return Ok(PolicyOutcome::Denied(
                    "Ed25519 signature is INVALID — manifest may have been tampered with after signing.".to_string(),
                ));
            }
            Err(e) => {
                println!("ERROR.");
                return Ok(PolicyOutcome::Denied(format!(
                    "Signature verification error: {}",
                    e
                )));
            }
        }
    } else if cli.require_signature {
        // Manifest has no signature but policy requires one
        println!("  [1/1] Authenticity check (Ed25519)... DENIED.");
        println!("         ⚠  No signature found in manifest.");
        return Ok(PolicyOutcome::Denied(
            "--require-signature is set but the manifest contains no signature.\n\
             Re-run `hash-gen` with `--signing-key` to produce a signed manifest."
                .to_string(),
        ));
    }

    Ok(PolicyOutcome::Authorized)
}

// ─── Sandbox execution ────────────────────────────────────────────────────────

fn execute_in_sandbox(wasm_path: &PathBuf) -> Result<()> {
    println!("  Initializing Wasmtime engine...");
    let engine = Engine::default();

    println!("  Loading WASM module into sandbox...");
    let module = Module::from_file(&engine, wasm_path)
        .context("Failed to load WASM module into Wasmtime")?;

    let mut store = Store::new(&engine, ());
    let linker = Linker::new(&engine);

    println!("  Instantiating module (no host imports required)...");
    let instance = linker
        .instantiate(&mut store, &module)
        .context("Failed to instantiate WASM module")?;

    println!();
    println!("  ┌─────────────────────────────────────────────────────────┐");
    println!("  │  Sandbox Execution — Calling Exported Functions         │");
    println!("  └─────────────────────────────────────────────────────────┘");
    println!();

    // Call add(a, b)
    match instance.get_typed_func::<(i32, i32), i32>(&mut store, "add") {
        Ok(func) => {
            let result = func.call(&mut store, (5, 3))?;
            println!("    add(5, 3)      = {}  (expected: 8)", result);
            assert_eq!(result, 8, "add() returned wrong result");
        }
        Err(_) => println!("    add()          — not exported by this module"),
    }

    // Call multiply(a, b)
    match instance.get_typed_func::<(i32, i32), i32>(&mut store, "multiply") {
        Ok(func) => {
            let result = func.call(&mut store, (7, 6))?;
            println!("    multiply(7, 6) = {}  (expected: 42)", result);
            assert_eq!(result, 42, "multiply() returned wrong result");
        }
        Err(_) => println!("    multiply()     — not exported by this module"),
    }

    // Call abs_val(x)
    match instance.get_typed_func::<i32, i32>(&mut store, "abs_val") {
        Ok(func) => {
            let result = func.call(&mut store, -99)?;
            println!("    abs_val(-99)   = {}  (expected: 99)", result);
            assert_eq!(result, 99, "abs_val() returned wrong result");
        }
        Err(_) => println!("    abs_val()      — not exported by this module"),
    }

    println!();

    Ok(())
}

// ─── Main ─────────────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    let cli = Cli::parse();

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║           WASM Runtime Policy Enforcer  (Phase 3)           ║");
    println!("╚══════════════════════════════════════════════════════════════╝");
    println!();

    // Validate file paths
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
        .context("Failed to parse manifest JSON — file may be corrupt")?;

    let signed = manifest.signature.is_some();
    println!("  Module:            {}", manifest.module_name);
    println!("  WASM file:         {}", cli.wasm_path.display());
    println!("  Manifest:          {}", cli.manifest_path.display());
    println!(
        "  Signed manifest:   {}",
        if signed { "Yes (Phase 2)" } else { "No (Phase 1 — hash only)" }
    );
    println!(
        "  Require signature: {}",
        if cli.require_signature { "Yes (policy enforced)" } else { "No" }
    );
    println!();

    println!("  ┌─────────────────────────────────────────────────────────┐");
    println!("  │  Pre-Execution Verification Checks                      │");
    println!("  └─────────────────────────────────────────────────────────┘");
    println!();

    // Run all policy checks
    let outcome = run_policy_checks(&cli, &manifest)?;

    println!();

    match outcome {
        // ── AUTHORIZED: all checks passed — load and run ──────────────────
        PolicyOutcome::Authorized => {
            println!("  ┌─────────────────────────────────────────────────────────┐");
            println!("  │  🔓 POLICY: Execution AUTHORIZED                        │");
            println!("  │     All verification checks passed.                     │");
            println!("  │     Loading module into isolated Wasmtime sandbox...    │");
            println!("  └─────────────────────────────────────────────────────────┘");
            println!();

            execute_in_sandbox(&cli.wasm_path)
                .context("Sandbox execution failed")?;

            println!("  ┌─────────────────────────────────────────────────────────┐");
            println!("  │  ✅ Execution complete.                                  │");
            println!("  │     The module ran entirely within the Wasmtime sandbox. │");
            println!("  │     The host system was NOT directly accessed.           │");
            println!("  └─────────────────────────────────────────────────────────┘");
            println!();
        }

        // ── DENIED: verification failed — refuse to load ──────────────────
        PolicyOutcome::Denied(reason) => {
            println!("  ┌─────────────────────────────────────────────────────────┐");
            println!("  │  🚫 POLICY: Execution DENIED                            │");
            println!("  │     Verification failed — module will NOT be loaded.    │");
            println!("  └─────────────────────────────────────────────────────────┘");
            println!();
            println!("  Reason: {}", reason);
            println!();
            println!("  ⚠  The WASM module was never instantiated or executed.");
            println!();
            process::exit(1);
        }
    }

    Ok(())
}
