//! # WASM Integrity Core
//!
//! Shared types and hashing/signing logic for WASM module integrity and
//! authenticity verification.
//!
//! **Phase 1** — Integrity: SHA-256 hashing via `compute_sha256`.
//! **Phase 2** — Authenticity: Ed25519 signing/verification via
//!   `sign_manifest_hash` and `verify_manifest_signature`.

use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

// ─── Manifest ────────────────────────────────────────────────────────────────

/// A manifest recording the cryptographic hash, signature, and build metadata
/// of a WASM module.
///
/// Serialized to/from JSON. Produced by `hash-gen`, consumed by `hash-verify`.
///
/// The two optional signing fields (`signature`, `signer_public_key`) are
/// populated only when the developer runs `hash-gen` with a signing key
/// (Phase 2). Manifests without these fields are treated as integrity-only
/// (Phase 1) — they confirm the file wasn't corrupted, but not who signed it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    /// Human-readable name of the module (e.g. "sample-module")
    pub module_name: String,

    /// The hash algorithm used (always "SHA-256")
    pub hash_algorithm: String,

    /// The computed hash as a lowercase hex string (64 chars, SHA-256)
    pub hash: String,

    /// RFC 3339 timestamp of when the manifest was generated
    pub build_timestamp: String,

    /// Rust toolchain version string (e.g. "rustc 1.98.1 (48a229cea 2026-09-01)")
    pub rust_toolchain_version: String,

    /// WASM compilation target (e.g. "wasm32-unknown-unknown")
    pub wasm_target: String,

    /// Git commit hash at build time, if the directory is a git repo
    pub git_commit: Option<String>,

    // ── Phase 2: Authenticity fields ──────────────────────────────────────

    /// Ed25519 signature over the `hash` field bytes, hex-encoded (128 chars).
    /// Present only when the manifest was produced with a signing key.
    pub signature: Option<String>,

    /// Ed25519 verifying (public) key that can verify `signature`, hex-encoded (64 chars).
    /// Distribute this alongside the manifest so consumers can verify authenticity.
    pub signer_public_key: Option<String>,
}

// ─── Hashing ─────────────────────────────────────────────────────────────────

/// Reads a file and returns its SHA-256 hash as a lowercase hex string.
///
/// Operates on raw bytes — works identically on `.wasm` files, native
/// binaries, or any other file type.
///
/// # Errors
/// Returns an error if the file cannot be read.
pub fn compute_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path)
        .with_context(|| format!("Failed to read file: {}", path.display()))?;

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let result = hasher.finalize();

    Ok(format!("{:x}", result))
}

// ─── Signing ─────────────────────────────────────────────────────────────────

/// Signs the `hash` string (the SHA-256 of the `.wasm` file) using an
/// Ed25519 signing key. Returns the signature as a lowercase hex string.
///
/// The signing key file is produced by the `keygen` CLI and should be kept
/// secret by the developer. Only the corresponding verifying key is shared.
pub fn sign_manifest_hash(hash: &str, signing_key: &SigningKey) -> String {
    let signature: Signature = signing_key.sign(hash.as_bytes());
    bytes_to_hex(&signature.to_bytes())
}

/// Verifies an Ed25519 signature against the hash string and the signer's
/// public key. Returns `true` on a valid signature, `false` otherwise.
///
/// # Arguments
/// * `hash`          — the SHA-256 hex string that was signed
/// * `signature_hex` — hex-encoded 64-byte Ed25519 signature (128 hex chars)
/// * `public_key_hex`— hex-encoded 32-byte Ed25519 verifying key (64 hex chars)
///
/// # Errors
/// Returns an error if the hex strings are malformed or have wrong lengths.
pub fn verify_manifest_signature(
    hash: &str,
    signature_hex: &str,
    public_key_hex: &str,
) -> Result<bool> {
    // Decode signature bytes
    let sig_bytes = hex_to_bytes(signature_hex)
        .context("Signature is not valid hex")?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Signature must be 64 bytes (128 hex chars)"))?;
    let signature = Signature::from_bytes(&sig_array);

    // Decode public key bytes
    let pk_bytes = hex_to_bytes(public_key_hex)
        .context("Public key is not valid hex")?;
    let pk_array: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Public key must be 32 bytes (64 hex chars)"))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_array)
        .context("Public key bytes are not a valid Ed25519 verifying key")?;

    // Verify: sign() was called on `hash.as_bytes()`
    Ok(verifying_key.verify(hash.as_bytes(), &signature).is_ok())
}

/// Reads a signing key from a `.key` file (hex-encoded 32-byte seed).
/// These files are produced by the `keygen` CLI.
///
/// # Errors
/// Returns an error if the file cannot be read or contains invalid data.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let hex = fs::read_to_string(path)
        .with_context(|| format!("Failed to read signing key: {}", path.display()))?;
    let hex = hex.trim();
    let bytes = hex_to_bytes(hex)
        .context("Signing key file contains invalid hex")?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Signing key must be 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&array))
}

// ─── Hex helpers ─────────────────────────────────────────────────────────────

/// Encodes a byte slice as a lowercase hex string.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Decodes a lowercase hex string into bytes.
///
/// # Errors
/// Returns an error if the string contains non-hex characters or has odd length.
pub fn hex_to_bytes(hex: &str) -> Result<Vec<u8>> {
    if hex.len() % 2 != 0 {
        anyhow::bail!("Hex string has odd length: {}", hex.len());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .with_context(|| format!("Invalid hex byte at position {}: '{}'", i, &hex[i..i + 2]))
        })
        .collect()
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::io::Write;
    use tempfile::NamedTempFile;

    // ── Hashing ──────────────────────────────────────────────────────────────

    #[test]
    fn test_compute_sha256_deterministic() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(b"hello world").unwrap();
        file.flush().unwrap();

        let hash1 = compute_sha256(file.path()).unwrap();
        let hash2 = compute_sha256(file.path()).unwrap();

        assert_eq!(hash1, hash2);
        // Known SHA-256 of "hello world"
        assert_eq!(
            hash1,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn test_compute_sha256_different_content() {
        let mut file_a = NamedTempFile::new().unwrap();
        file_a.write_all(b"content A").unwrap();
        file_a.flush().unwrap();

        let mut file_b = NamedTempFile::new().unwrap();
        file_b.write_all(b"content B").unwrap();
        file_b.flush().unwrap();

        assert_ne!(
            compute_sha256(file_a.path()).unwrap(),
            compute_sha256(file_b.path()).unwrap()
        );
    }

    #[test]
    fn test_compute_sha256_nonexistent_file() {
        assert!(compute_sha256(Path::new("/nonexistent/file.wasm")).is_err());
    }

    // ── Manifest roundtrip ───────────────────────────────────────────────────

    #[test]
    fn test_manifest_roundtrip_no_signature() {
        let manifest = Manifest {
            module_name: "test-module".to_string(),
            hash_algorithm: "SHA-256".to_string(),
            hash: "abc123".to_string(),
            build_timestamp: "2026-01-01T00:00:00Z".to_string(),
            rust_toolchain_version: "1.98.1".to_string(),
            wasm_target: "wasm32-unknown-unknown".to_string(),
            git_commit: Some("deadbeef".to_string()),
            signature: None,
            signer_public_key: None,
        };

        let json = serde_json::to_string_pretty(&manifest).unwrap();
        let de: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(manifest, de);
        assert!(json.contains("\"signature\": null"));
    }

    #[test]
    fn test_manifest_roundtrip_with_signature() {
        let manifest = Manifest {
            module_name: "test-module".to_string(),
            hash_algorithm: "SHA-256".to_string(),
            hash: "abc123".to_string(),
            build_timestamp: "2026-01-01T00:00:00Z".to_string(),
            rust_toolchain_version: "1.98.1".to_string(),
            wasm_target: "wasm32-unknown-unknown".to_string(),
            git_commit: None,
            signature: Some("deadbeef".repeat(8)),
            signer_public_key: Some("cafebabe".repeat(4) + "00000000"),
        };

        let json = serde_json::to_string_pretty(&manifest).unwrap();
        let de: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(manifest, de);
    }

    // ── Signing / verification ───────────────────────────────────────────────

    #[test]
    fn test_sign_and_verify_round_trip() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();

        let hash = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        let sig_hex = sign_manifest_hash(hash, &signing_key);
        let pk_hex = bytes_to_hex(&verifying_key.to_bytes());

        assert!(
            verify_manifest_signature(hash, &sig_hex, &pk_hex).unwrap(),
            "Valid signature should verify"
        );
    }

    #[test]
    fn test_wrong_key_fails_verification() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let wrong_key = SigningKey::generate(&mut OsRng);
        let wrong_verifying_key = wrong_key.verifying_key();

        let hash = "abc123deadbeef";
        let sig_hex = sign_manifest_hash(hash, &signing_key);
        let wrong_pk_hex = bytes_to_hex(&wrong_verifying_key.to_bytes());

        assert!(
            !verify_manifest_signature(hash, &sig_hex, &wrong_pk_hex).unwrap(),
            "Signature verified with wrong key should fail"
        );
    }

    #[test]
    fn test_tampered_hash_fails_verification() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();

        let original_hash = "aabbccdd00112233";
        let tampered_hash = "aabbccdd00112234"; // one digit different
        let sig_hex = sign_manifest_hash(original_hash, &signing_key);
        let pk_hex = bytes_to_hex(&verifying_key.to_bytes());

        assert!(
            !verify_manifest_signature(tampered_hash, &sig_hex, &pk_hex).unwrap(),
            "Signature over a different hash should fail"
        );
    }

    #[test]
    fn test_hex_helpers() {
        let original = b"\xde\xad\xbe\xef\x00\xff";
        let hex = bytes_to_hex(original);
        assert_eq!(hex, "deadbeef00ff");
        assert_eq!(hex_to_bytes(&hex).unwrap(), original);
    }

    #[test]
    fn test_hex_to_bytes_invalid() {
        assert!(hex_to_bytes("xyz").is_err());
        assert!(hex_to_bytes("abc").is_err()); // odd length
    }
}
