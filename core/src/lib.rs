//! # WASM Integrity Core
//!
//! Shared types and hashing logic for WASM module integrity verification.
//! This crate provides the `Manifest` struct for recording build metadata
//! and a SHA-256 hashing function for verifying file integrity.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

/// A manifest recording the cryptographic hash and build metadata of a WASM module.
///
/// This is serialized to/from JSON and serves as the integrity record that
/// hash-gen produces and hash-verify consumes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    /// Human-readable name of the module (e.g. "sample-module")
    pub module_name: String,

    /// The hash algorithm used (always "SHA-256" for now)
    pub hash_algorithm: String,

    /// The computed hash as a lowercase hex string
    pub hash: String,

    /// RFC 3339 timestamp of when the hash was generated
    pub build_timestamp: String,

    /// Rust toolchain version used for the build (e.g. "1.98.1")
    pub rust_toolchain_version: String,

    /// The WASM compilation target (e.g. "wasm32-unknown-unknown")
    pub wasm_target: String,

    /// Git commit hash at time of build, if available
    pub git_commit: Option<String>,
}

/// Reads a file at the given path and returns its SHA-256 hash as a lowercase hex string.
///
/// This operates on raw bytes, so it works identically on any file type
/// (.wasm, native binaries, text files, etc.).
///
/// # Errors
///
/// Returns an error if the file cannot be read.
pub fn compute_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path)
        .with_context(|| format!("Failed to read file: {}", path.display()))?;

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let result = hasher.finalize();

    Ok(format!("{:x}", result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_compute_sha256_deterministic() {
        // Write known content and verify the hash is deterministic
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(b"hello world").unwrap();
        file.flush().unwrap();

        let hash1 = compute_sha256(file.path()).unwrap();
        let hash2 = compute_sha256(file.path()).unwrap();

        assert_eq!(hash1, hash2, "Same file should produce the same hash");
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

        let hash_a = compute_sha256(file_a.path()).unwrap();
        let hash_b = compute_sha256(file_b.path()).unwrap();

        assert_ne!(hash_a, hash_b, "Different content should produce different hashes");
    }

    #[test]
    fn test_compute_sha256_nonexistent_file() {
        let result = compute_sha256(Path::new("/nonexistent/file.wasm"));
        assert!(result.is_err());
    }

    #[test]
    fn test_manifest_roundtrip() {
        let manifest = Manifest {
            module_name: "test-module".to_string(),
            hash_algorithm: "SHA-256".to_string(),
            hash: "abc123".to_string(),
            build_timestamp: "2026-01-01T00:00:00Z".to_string(),
            rust_toolchain_version: "1.98.1".to_string(),
            wasm_target: "wasm32-unknown-unknown".to_string(),
            git_commit: Some("deadbeef".to_string()),
        };

        let json = serde_json::to_string_pretty(&manifest).unwrap();
        let deserialized: Manifest = serde_json::from_str(&json).unwrap();

        assert_eq!(manifest, deserialized);
    }

    #[test]
    fn test_manifest_optional_git_commit() {
        let manifest = Manifest {
            module_name: "test-module".to_string(),
            hash_algorithm: "SHA-256".to_string(),
            hash: "abc123".to_string(),
            build_timestamp: "2026-01-01T00:00:00Z".to_string(),
            rust_toolchain_version: "1.98.1".to_string(),
            wasm_target: "wasm32-unknown-unknown".to_string(),
            git_commit: None,
        };

        let json = serde_json::to_string_pretty(&manifest).unwrap();
        assert!(json.contains("\"git_commit\": null"));

        let deserialized: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.git_commit, None);
    }
}
