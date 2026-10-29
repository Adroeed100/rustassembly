//! Integration tests for the WASM integrity verification toolkit.
//!
//! Phase 1 tests — Integrity (SHA-256 hashing):
//!   1. Generate a hash and verify — should PASS
//!   2. Tamper with the .wasm file — should FAIL
//!   3. Tamper with the manifest hash field — should FAIL
//!   4. Validate the manifest JSON structure
//!
//! Phase 2 tests — Authenticity (Ed25519 signing):
//!   5. Generate a keypair, sign the manifest, verify — should PASS
//!   6. Tamper with .wasm after signing — should FAIL on integrity
//!   7. Use wrong public key in manifest — should FAIL on signature
//!   8. Tamper with the signature in manifest — should FAIL on signature

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use wasm_integrity_core::bytes_to_hex;

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn bin_path(name: &str) -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("target");
    path.push("release");
    path.push(name);
    path
}

fn ensure_binaries_built() {
    let project_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let status = Command::new("cargo")
        .args(["build", "--release", "-p", "hash-gen", "-p", "hash-verify", "-p", "keygen"])
        .current_dir(&project_root)
        .status()
        .expect("Failed to run cargo build");
    assert!(status.success(), "cargo build for binaries failed");
}

fn create_test_wasm(dir: &Path, content: &[u8]) -> PathBuf {
    let path = dir.join("test_module.wasm");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(content).unwrap();
    path
}

// ─── Phase 1 Tests ───────────────────────────────────────────────────────────

#[test]
fn test_generate_and_verify_pass() {
    ensure_binaries_built();

    let tmp = tempfile::tempdir().unwrap();
    let wasm = create_test_wasm(tmp.path(), b"\x00asm\x01\x00\x00\x00mock wasm content");
    let manifest = tmp.path().join("manifest.json");

    let gen = Command::new(bin_path("hash-gen"))
        .args(["--wasm", wasm.to_str().unwrap(), "--output", manifest.to_str().unwrap(), "--name", "test-module"])
        .output().unwrap();
    assert!(gen.status.success(), "hash-gen failed: {}", String::from_utf8_lossy(&gen.stderr));
    assert!(manifest.exists());

    let verify = Command::new(bin_path("hash-verify"))
        .args(["--wasm", wasm.to_str().unwrap(), "--manifest", manifest.to_str().unwrap()])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(verify.status.success(), "hash-verify should PASS. stdout: {}", stdout);
    assert!(stdout.contains("PASS"), "Output should contain PASS. Got: {}", stdout);
}

#[test]
fn test_tampered_wasm_file_fails() {
    ensure_binaries_built();

    let tmp = tempfile::tempdir().unwrap();
    let wasm = create_test_wasm(tmp.path(), b"\x00asm\x01\x00\x00\x00original content");
    let manifest = tmp.path().join("manifest.json");

    let gen = Command::new(bin_path("hash-gen"))
        .args(["--wasm", wasm.to_str().unwrap(), "--output", manifest.to_str().unwrap()])
        .output().unwrap();
    assert!(gen.status.success());

    // Flip the last byte
    let mut content = fs::read(&wasm).unwrap();
    *content.last_mut().unwrap() ^= 0xFF;
    fs::write(&wasm, &content).unwrap();

    let verify = Command::new(bin_path("hash-verify"))
        .args(["--wasm", wasm.to_str().unwrap(), "--manifest", manifest.to_str().unwrap()])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(!verify.status.success(), "Should FAIL for tampered file. stdout: {}", stdout);
    assert!(stdout.contains("FAIL"));
}

#[test]
fn test_tampered_manifest_hash_fails() {
    ensure_binaries_built();

    let tmp = tempfile::tempdir().unwrap();
    let wasm = create_test_wasm(tmp.path(), b"\x00asm\x01\x00\x00\x00another test module");
    let manifest = tmp.path().join("manifest.json");

    let gen = Command::new(bin_path("hash-gen"))
        .args(["--wasm", wasm.to_str().unwrap(), "--output", manifest.to_str().unwrap()])
        .output().unwrap();
    assert!(gen.status.success());

    // Replace hash with zeros
    let mut m: serde_json::Value = serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();
    m["hash"] = serde_json::Value::String("0".repeat(64));
    fs::write(&manifest, serde_json::to_string_pretty(&m).unwrap()).unwrap();

    let verify = Command::new(bin_path("hash-verify"))
        .args(["--wasm", wasm.to_str().unwrap(), "--manifest", manifest.to_str().unwrap()])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(!verify.status.success(), "Should FAIL for tampered manifest. stdout: {}", stdout);
    assert!(stdout.contains("FAIL"));
}

#[test]
fn test_manifest_json_structure() {
    ensure_binaries_built();

    let tmp = tempfile::tempdir().unwrap();
    let wasm = create_test_wasm(tmp.path(), b"\x00asm\x01\x00\x00\x00structure test");
    let manifest = tmp.path().join("manifest.json");

    Command::new(bin_path("hash-gen"))
        .args(["--wasm", wasm.to_str().unwrap(), "--output", manifest.to_str().unwrap(), "--name", "my-module"])
        .output().unwrap();

    let m: serde_json::Value = serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();
    assert_eq!(m["module_name"], "my-module");
    assert_eq!(m["hash_algorithm"], "SHA-256");
    assert_eq!(m["wasm_target"], "wasm32-unknown-unknown");
    let hash = m["hash"].as_str().unwrap();
    assert_eq!(hash.len(), 64, "SHA-256 hash should be 64 hex chars");
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    // Phase 1 manifest — no signature
    assert!(m["signature"].is_null(), "Phase 1 manifest should have null signature");
}

// ─── Phase 2 Tests ───────────────────────────────────────────────────────────

/// Write a fresh Ed25519 signing key to a temp file for use in tests.
/// Returns (signing_key_path, verifying_key_hex).
fn write_test_signing_key(dir: &Path) -> (PathBuf, String) {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let signing_hex = bytes_to_hex(&signing_key.to_bytes());
    let verifying_hex = bytes_to_hex(&verifying_key.to_bytes());
    let key_path = dir.join("signing.key");
    fs::write(&key_path, &signing_hex).unwrap();
    (key_path, verifying_hex)
}

#[test]
fn test_phase2_sign_and_verify_pass() {
    ensure_binaries_built();

    let tmp = tempfile::tempdir().unwrap();
    let wasm = create_test_wasm(tmp.path(), b"\x00asm\x01\x00\x00\x00phase2 test module");
    let manifest = tmp.path().join("manifest.json");
    let (key_path, _) = write_test_signing_key(tmp.path());

    // hash-gen with signing key
    let gen = Command::new(bin_path("hash-gen"))
        .args([
            "--wasm", wasm.to_str().unwrap(),
            "--output", manifest.to_str().unwrap(),
            "--signing-key", key_path.to_str().unwrap(),
            "--name", "phase2-module",
        ])
        .output().unwrap();
    assert!(gen.status.success(), "hash-gen (signed) failed: {}", String::from_utf8_lossy(&gen.stderr));

    // Manifest should have signature fields
    let m: serde_json::Value = serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();
    assert!(m["signature"].is_string(), "Signed manifest should have a signature");
    assert!(m["signer_public_key"].is_string(), "Signed manifest should have signer_public_key");
    let sig = m["signature"].as_str().unwrap();
    assert_eq!(sig.len(), 128, "Ed25519 signature is 64 bytes = 128 hex chars");

    // hash-verify should PASS both integrity and authenticity
    let verify = Command::new(bin_path("hash-verify"))
        .args(["--wasm", wasm.to_str().unwrap(), "--manifest", manifest.to_str().unwrap()])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(verify.status.success(), "Should PASS integrity+authenticity. stdout: {}", stdout);
    assert!(stdout.contains("PASS"));
    // Should mention both checks
    assert!(stdout.contains("Hash matches") || stdout.contains("signature is valid") || stdout.contains("Integrity + Authenticity"),
        "Output should confirm both checks. Got: {}", stdout);
}

#[test]
fn test_phase2_tampered_wasm_fails_integrity() {
    ensure_binaries_built();

    let tmp = tempfile::tempdir().unwrap();
    let wasm = create_test_wasm(tmp.path(), b"\x00asm\x01\x00\x00\x00phase2 tamper wasm");
    let manifest = tmp.path().join("manifest.json");
    let (key_path, _) = write_test_signing_key(tmp.path());

    Command::new(bin_path("hash-gen"))
        .args([
            "--wasm", wasm.to_str().unwrap(),
            "--output", manifest.to_str().unwrap(),
            "--signing-key", key_path.to_str().unwrap(),
        ])
        .output().unwrap();

    // Tamper with the .wasm
    let mut content = fs::read(&wasm).unwrap();
    *content.last_mut().unwrap() ^= 0xFF;
    fs::write(&wasm, &content).unwrap();

    let verify = Command::new(bin_path("hash-verify"))
        .args(["--wasm", wasm.to_str().unwrap(), "--manifest", manifest.to_str().unwrap()])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(!verify.status.success(), "Should FAIL when .wasm tampered. stdout: {}", stdout);
    assert!(stdout.contains("FAIL"));
}

#[test]
fn test_phase2_wrong_public_key_in_manifest_fails() {
    ensure_binaries_built();

    let tmp = tempfile::tempdir().unwrap();
    let wasm = create_test_wasm(tmp.path(), b"\x00asm\x01\x00\x00\x00phase2 wrong pk");
    let manifest = tmp.path().join("manifest.json");
    let (key_path, _) = write_test_signing_key(tmp.path());

    Command::new(bin_path("hash-gen"))
        .args([
            "--wasm", wasm.to_str().unwrap(),
            "--output", manifest.to_str().unwrap(),
            "--signing-key", key_path.to_str().unwrap(),
        ])
        .output().unwrap();

    // Replace the public key in the manifest with a different (randomly generated) key
    let wrong_key = SigningKey::generate(&mut OsRng);
    let wrong_pk_hex = bytes_to_hex(&wrong_key.verifying_key().to_bytes());
    let mut m: serde_json::Value = serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();
    m["signer_public_key"] = serde_json::Value::String(wrong_pk_hex);
    fs::write(&manifest, serde_json::to_string_pretty(&m).unwrap()).unwrap();

    let verify = Command::new(bin_path("hash-verify"))
        .args(["--wasm", wasm.to_str().unwrap(), "--manifest", manifest.to_str().unwrap()])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(!verify.status.success(), "Should FAIL with wrong public key. stdout: {}", stdout);
    assert!(stdout.contains("FAIL"));
}

#[test]
fn test_phase2_tampered_signature_in_manifest_fails() {
    ensure_binaries_built();

    let tmp = tempfile::tempdir().unwrap();
    let wasm = create_test_wasm(tmp.path(), b"\x00asm\x01\x00\x00\x00phase2 tamper sig");
    let manifest = tmp.path().join("manifest.json");
    let (key_path, _) = write_test_signing_key(tmp.path());

    Command::new(bin_path("hash-gen"))
        .args([
            "--wasm", wasm.to_str().unwrap(),
            "--output", manifest.to_str().unwrap(),
            "--signing-key", key_path.to_str().unwrap(),
        ])
        .output().unwrap();

    // Zero-out the signature in the manifest
    let mut m: serde_json::Value = serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();
    m["signature"] = serde_json::Value::String("0".repeat(128));
    fs::write(&manifest, serde_json::to_string_pretty(&m).unwrap()).unwrap();

    let verify = Command::new(bin_path("hash-verify"))
        .args(["--wasm", wasm.to_str().unwrap(), "--manifest", manifest.to_str().unwrap()])
        .output().unwrap();
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(!verify.status.success(), "Should FAIL with tampered signature. stdout: {}", stdout);
    assert!(stdout.contains("FAIL"));
}

#[test]
fn test_keygen_binary_produces_valid_key_files() {
    ensure_binaries_built();

    let tmp = tempfile::tempdir().unwrap();

    let keygen = Command::new(bin_path("keygen"))
        .args(["--output-dir", tmp.path().to_str().unwrap()])
        .output().unwrap();
    assert!(keygen.status.success(), "keygen failed: {}", String::from_utf8_lossy(&keygen.stderr));

    let signing_path = tmp.path().join("signing.key");
    let verifying_path = tmp.path().join("verifying.key");
    assert!(signing_path.exists(), "signing.key should exist");
    assert!(verifying_path.exists(), "verifying.key should exist");

    let signing_hex = fs::read_to_string(&signing_path).unwrap();
    let verifying_hex = fs::read_to_string(&verifying_path).unwrap();
    assert_eq!(signing_hex.len(), 64, "Signing key should be 32 bytes = 64 hex chars");
    assert_eq!(verifying_hex.len(), 64, "Verifying key should be 32 bytes = 64 hex chars");
    assert!(signing_hex.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(verifying_hex.chars().all(|c| c.is_ascii_hexdigit()));
    // Keys should be different (signing seed vs public key)
    assert_ne!(signing_hex, verifying_hex, "Signing and verifying keys should differ");
}
