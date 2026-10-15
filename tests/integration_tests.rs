//! Integration tests for the WASM integrity verification toolkit.
//!
//! These tests exercise the end-to-end workflow:
//!   1. Hash a known file and verify it passes
//!   2. Tamper with the file and confirm verification fails
//!   3. Tamper with the manifest and confirm verification fails

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Helper: get the path to a built binary in the workspace target directory.
fn bin_path(name: &str) -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("target");
    path.push("release");
    path.push(name);
    path
}

/// Helper: ensure the native binaries are built in release mode.
fn ensure_binaries_built() {
    let project_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let status = Command::new("cargo")
        .args(["build", "--release", "-p", "hash-gen", "-p", "hash-verify"])
        .current_dir(&project_root)
        .status()
        .expect("Failed to run cargo build");

    assert!(status.success(), "cargo build for binaries failed");
}

/// Helper: create a fake .wasm file with known content for testing.
/// We don't need a real WASM binary for hash tests — any bytes will do,
/// since compute_sha256 just hashes raw bytes.
fn create_test_wasm(dir: &Path, content: &[u8]) -> PathBuf {
    let wasm_path = dir.join("test_module.wasm");
    let mut file = fs::File::create(&wasm_path).expect("Failed to create test .wasm");
    file.write_all(content).expect("Failed to write test .wasm");
    wasm_path
}

#[test]
fn test_generate_and_verify_pass() {
    ensure_binaries_built();

    let tmp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let wasm_path = create_test_wasm(tmp_dir.path(), b"\x00asm\x01\x00\x00\x00mock wasm content here");
    let manifest_path = tmp_dir.path().join("manifest.json");

    // Generate manifest
    let gen_output = Command::new(bin_path("hash-gen"))
        .args([
            "--wasm", wasm_path.to_str().unwrap(),
            "--output", manifest_path.to_str().unwrap(),
            "--name", "test-module",
        ])
        .output()
        .expect("Failed to run hash-gen");

    assert!(
        gen_output.status.success(),
        "hash-gen failed: {}",
        String::from_utf8_lossy(&gen_output.stderr)
    );

    // Verify the manifest was created
    assert!(manifest_path.exists(), "Manifest file should exist");

    // Verify — should PASS
    let verify_output = Command::new(bin_path("hash-verify"))
        .args([
            "--wasm", wasm_path.to_str().unwrap(),
            "--manifest", manifest_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to run hash-verify");

    let stdout = String::from_utf8_lossy(&verify_output.stdout);
    assert!(
        verify_output.status.success(),
        "hash-verify should PASS for unmodified file. stdout: {}",
        stdout
    );
    assert!(
        stdout.contains("PASS"),
        "Output should contain PASS. Got: {}",
        stdout
    );
}

#[test]
fn test_tampered_wasm_file_fails() {
    ensure_binaries_built();

    let tmp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let wasm_path = create_test_wasm(tmp_dir.path(), b"\x00asm\x01\x00\x00\x00original content");
    let manifest_path = tmp_dir.path().join("manifest.json");

    // Generate manifest for the original file
    let gen_output = Command::new(bin_path("hash-gen"))
        .args([
            "--wasm", wasm_path.to_str().unwrap(),
            "--output", manifest_path.to_str().unwrap(),
            "--name", "test-module",
        ])
        .output()
        .expect("Failed to run hash-gen");
    assert!(gen_output.status.success(), "hash-gen should succeed");

    // Tamper with the .wasm file: flip a byte
    let mut content = fs::read(&wasm_path).unwrap();
    if let Some(byte) = content.last_mut() {
        *byte ^= 0xFF; // flip all bits of the last byte
    }
    fs::write(&wasm_path, &content).unwrap();

    // Verify — should FAIL
    let verify_output = Command::new(bin_path("hash-verify"))
        .args([
            "--wasm", wasm_path.to_str().unwrap(),
            "--manifest", manifest_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to run hash-verify");

    let stdout = String::from_utf8_lossy(&verify_output.stdout);
    assert!(
        !verify_output.status.success(),
        "hash-verify should FAIL for tampered file. stdout: {}",
        stdout
    );
    assert!(
        stdout.contains("FAIL"),
        "Output should contain FAIL. Got: {}",
        stdout
    );
    // Verify both hashes are shown for debugging
    assert!(
        stdout.contains("Expected") && stdout.contains("Computed"),
        "Output should show both expected and computed hashes. Got: {}",
        stdout
    );
}

#[test]
fn test_tampered_manifest_hash_fails() {
    ensure_binaries_built();

    let tmp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let wasm_path = create_test_wasm(tmp_dir.path(), b"\x00asm\x01\x00\x00\x00another test module");
    let manifest_path = tmp_dir.path().join("manifest.json");

    // Generate manifest
    let gen_output = Command::new(bin_path("hash-gen"))
        .args([
            "--wasm", wasm_path.to_str().unwrap(),
            "--output", manifest_path.to_str().unwrap(),
            "--name", "test-module",
        ])
        .output()
        .expect("Failed to run hash-gen");
    assert!(gen_output.status.success(), "hash-gen should succeed");

    // Tamper with the manifest: replace the hash with a fake one
    let manifest_json = fs::read_to_string(&manifest_path).unwrap();
    let mut manifest: serde_json::Value = serde_json::from_str(&manifest_json).unwrap();
    manifest["hash"] = serde_json::Value::String(
        "0000000000000000000000000000000000000000000000000000000000000000".to_string()
    );
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();

    // Verify — should FAIL because manifest hash no longer matches
    let verify_output = Command::new(bin_path("hash-verify"))
        .args([
            "--wasm", wasm_path.to_str().unwrap(),
            "--manifest", manifest_path.to_str().unwrap(),
        ])
        .output()
        .expect("Failed to run hash-verify");

    let stdout = String::from_utf8_lossy(&verify_output.stdout);
    assert!(
        !verify_output.status.success(),
        "hash-verify should FAIL for tampered manifest. stdout: {}",
        stdout
    );
    assert!(
        stdout.contains("FAIL"),
        "Output should contain FAIL. Got: {}",
        stdout
    );
}

#[test]
fn test_manifest_json_structure() {
    ensure_binaries_built();

    let tmp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let wasm_path = create_test_wasm(tmp_dir.path(), b"\x00asm\x01\x00\x00\x00structure test");
    let manifest_path = tmp_dir.path().join("manifest.json");

    let gen_output = Command::new(bin_path("hash-gen"))
        .args([
            "--wasm", wasm_path.to_str().unwrap(),
            "--output", manifest_path.to_str().unwrap(),
            "--name", "my-module",
        ])
        .output()
        .expect("Failed to run hash-gen");
    assert!(gen_output.status.success());

    // Parse the manifest and validate its structure
    let manifest_json = fs::read_to_string(&manifest_path).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_json).unwrap();

    assert_eq!(manifest["module_name"], "my-module");
    assert_eq!(manifest["hash_algorithm"], "SHA-256");
    assert_eq!(manifest["wasm_target"], "wasm32-unknown-unknown");
    assert!(manifest["hash"].is_string());
    assert!(manifest["build_timestamp"].is_string());
    assert!(manifest["rust_toolchain_version"].is_string());

    // hash should be 64 hex characters (SHA-256 = 256 bits = 32 bytes = 64 hex chars)
    let hash = manifest["hash"].as_str().unwrap();
    assert_eq!(hash.len(), 64, "SHA-256 hash should be 64 hex characters");
    assert!(
        hash.chars().all(|c| c.is_ascii_hexdigit()),
        "Hash should contain only hex characters"
    );
}
