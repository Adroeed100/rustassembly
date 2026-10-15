# WASM Integrity Verification Toolkit

> **Phase 1** of a supply-chain attestation project for sandboxed, portable defense software modules.

## What This Does

This toolkit provides **integrity checking** for WebAssembly (WASM) modules. It allows a developer to:

1. **Publish** a `.wasm` module alongside a cryptographic hash manifest
2. **Verify** — on the consumer side — that the downloaded `.wasm` file matches the original hash before loading or executing it

### What It Does NOT Do (Yet)

This is **integrity only**, not authenticity. It confirms a `.wasm` file **wasn't altered or corrupted** in transit, but it does **not** confirm **who created** the file. There is no signing, no public/private key infrastructure, and no certificate chain.

> Cryptographic signing (Ed25519 or similar) will be layered on top in **Phase 2** to add authenticity verification.

## Why WASM?

| Property | Benefit |
|---|---|
| **Portability** | The same `.wasm` module runs identically across platforms (Linux, macOS, Windows, embedded) — no recompilation needed |
| **Sandboxing** | WASM runs in an isolated runtime (e.g., Wasmtime), not directly on the host OS. A compromised module can't escape the sandbox |
| **Determinism** | Bit-identical output from the same source, making hash-based integrity verification reliable |

These properties make WASM ideal for distributing defense software modules where supply-chain integrity is critical.

## Project Structure

```
rustassembly/
├── Cargo.toml              # Workspace root
├── core/                   # Shared library — Manifest type + SHA-256 hashing
│   └── src/lib.rs
├── hash-gen/               # CLI tool — generates integrity manifests
│   └── src/main.rs
├── hash-verify/            # CLI tool — verifies .wasm against manifests
│   └── src/main.rs
├── sample-module/          # Trivial WASM module (the artifact being protected)
│   └── src/lib.rs
├── tests/                  # Integration tests
│   └── integration_tests.rs
├── scripts/
│   └── build-sample.sh     # One-command build + hash generation
└── README.md
```

## Quick Start

### Prerequisites

- Rust toolchain (`rustup` + `cargo`)
- The `wasm32-unknown-unknown` target (the build script installs it automatically)

### 1. Build the Sample Module and Generate Its Manifest

```bash
chmod +x scripts/build-sample.sh
./scripts/build-sample.sh
```

This will:
- Install the `wasm32-unknown-unknown` target if needed
- Compile `sample-module` to `target/wasm32-unknown-unknown/release/sample_module.wasm`
- Generate an integrity manifest at `target/sample_module_manifest.json`

### 2. Verify the Module

```bash
cargo run --release --bin hash-verify -- \
  --wasm target/wasm32-unknown-unknown/release/sample_module.wasm \
  --manifest target/sample_module_manifest.json
```

Expected output:
```
  ✅  PASS: Hash matches — WASM module integrity confirmed.
```

### 3. Simulate Tampering (to see FAIL)

```bash
# Corrupt the .wasm file
cp target/wasm32-unknown-unknown/release/sample_module.wasm /tmp/tampered.wasm
printf '\xff' | dd of=/tmp/tampered.wasm bs=1 seek=10 count=1 conv=notrunc 2>/dev/null

# Verify the tampered file against the original manifest
cargo run --release --bin hash-verify -- \
  --wasm /tmp/tampered.wasm \
  --manifest target/sample_module_manifest.json
```

Expected output:
```
  ❌  FAIL: Hash mismatch — module may have been altered or corrupted.

  Expected (from manifest): <original hash>
  Computed (from file):     <different hash>
```

## Manual CLI Usage

### hash-gen

```bash
cargo run --release --bin hash-gen -- \
  --wasm <path/to/module.wasm> \
  --output <manifest_path.json> \
  [--name <module-name>]
```

| Flag | Description |
|---|---|
| `--wasm` | Path to the `.wasm` file to hash |
| `--output` | Where to write the manifest JSON |
| `--name` | (Optional) Module name; defaults to the `.wasm` filename |

### hash-verify

```bash
cargo run --release --bin hash-verify -- \
  --wasm <path/to/module.wasm> \
  --manifest <manifest_path.json>
```

| Flag | Description |
|---|---|
| `--wasm` | Path to the `.wasm` file to verify |
| `--manifest` | Path to the manifest JSON to verify against |
| Exit code | `0` = PASS, non-zero = FAIL |

## Manifest Format

```json
{
  "module_name": "sample-module",
  "hash_algorithm": "SHA-256",
  "hash": "a1b2c3d4e5f6...  (64 hex chars)",
  "build_timestamp": "2026-10-15T09:00:00+00:00",
  "rust_toolchain_version": "rustc 1.98.1 (...)",
  "wasm_target": "wasm32-unknown-unknown",
  "git_commit": "abc123def456..."
}
```

## Running Tests

```bash
# Unit tests (core library)
cargo test --lib

# Integration tests (end-to-end generate + verify + tamper scenarios)
cargo test --test integration_tests --release

# All tests
cargo test --release
```

The integration tests cover:
1. ✅ Generate a hash and verify it — should PASS
2. ❌ Tamper with the `.wasm` file (flip a byte) — should FAIL
3. ❌ Tamper with the manifest hash field — should FAIL
4. 🔍 Validate the manifest JSON structure and field types

## Dependencies

| Crate | Purpose |
|---|---|
| `sha2` | SHA-256 hash computation |
| `serde` / `serde_json` | Manifest serialization/deserialization |
| `clap` | CLI argument parsing |
| `anyhow` | Error handling |
| `chrono` | RFC 3339 timestamps |

No `unsafe` code is used in the CLI tools. Dependencies are kept minimal intentionally.

## Roadmap

This is **Phase 1** of a larger supply-chain attestation project:

| Phase | Focus | Status |
|---|---|---|
| **Phase 1** | Integrity (SHA-256 hashing) | ✅ This project |
| **Phase 2** | Authenticity (cryptographic signing, e.g. Ed25519) | 🔜 Planned |
| Phase 3 | Runtime policy enforcement | 📋 Future |

Phase 2 will add digital signatures so that consumers can verify not just that a module is unaltered, but that it was **signed by a trusted developer**. The manifest format is designed to be extended with signature fields without breaking backward compatibility.

## License

This project is for research and demonstration purposes.
