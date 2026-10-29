# WASM Supply-Chain Attestation Toolkit

A complete supply-chain security toolkit for WebAssembly modules — covering integrity, authenticity, and runtime policy enforcement.

| Phase | Capability | Status |
|---|---|---|
| **Phase 1** | Integrity — SHA-256 hashing confirms a module wasn't altered | ✅ Complete |
| **Phase 2** | Authenticity — Ed25519 signing confirms who produced the module | ✅ Complete |
| **Phase 3** | Enforcement — Wasmtime sandbox only runs fully verified modules | ✅ Complete |

---

## What This Does

This toolkit lets a **developer** publish a `.wasm` module alongside a cryptographic manifest, and lets a **consumer** verify and safely execute it:

1. **`keygen`** — Generate an Ed25519 keypair (developer, once)
2. **`hash-gen`** — Compute SHA-256 hash + sign with private key → `manifest.json`
3. **`hash-verify`** — Re-hash the file + verify the signature against the manifest
4. **`wasm-runner`** — Policy enforcer: only loads a module into Wasmtime **after** all checks pass

### What This Does NOT Do

- No certificate chains or PKI — the verifying key is embedded in the manifest directly
- No encrypted storage of the signing key — keep `signing.key` secret yourself
- No network distribution of manifests — this is local verification only

---

## Why WASM?

| Property | Benefit |
|---|---|
| **Portability** | The same `.wasm` runs identically on Linux, macOS, Windows, embedded — no recompilation |
| **Sandboxing** | Wasmtime runs WASM in an isolated sandbox; a compromised module can't access the host OS |
| **Determinism** | Bit-identical builds from the same source make hash verification reliable |

---

## Project Structure

```
rustassembly/
├── Cargo.toml              # Workspace root
├── core/                   # Shared library: Manifest + SHA-256 + Ed25519 helpers
│   └── src/lib.rs
├── keygen/                 # CLI: generate Ed25519 keypair
│   └── src/main.rs
├── hash-gen/               # CLI: hash + sign → manifest.json
│   └── src/main.rs
├── hash-verify/            # CLI: verify integrity + authenticity
│   └── src/main.rs
├── wasm-runner/            # CLI (Phase 3): policy enforcer + Wasmtime sandbox executor
│   └── src/main.rs
├── sample-module/          # Trivial WASM artifact (add, multiply, abs_val)
│   └── src/lib.rs
├── tests/
│   └── integration_tests.rs
├── scripts/
│   └── build-sample.sh     # Full 3-phase demo in one command
└── README.md
```

---

## Quick Start — Full Demo

```bash
chmod +x scripts/build-sample.sh
./scripts/build-sample.sh
```

This runs all 7 steps automatically:
1. Installs the `wasm32-unknown-unknown` target
2. Compiles `sample-module` → `.wasm`
3. Builds all native binaries
4. Generates an Ed25519 keypair (`keygen`)
5. Computes hash + signs manifest (`hash-gen --signing-key`)
6. Verifies integrity + authenticity (`hash-verify`)
7. Runs in Wasmtime sandbox via policy enforcer (`wasm-runner --require-signature`)

---

## Manual CLI Usage

### Step 1 — Generate Keypair (`keygen`)

```bash
cargo run --release -p keygen -- --output-dir ./keys
```

Produces:
- `./keys/signing.key` — **PRIVATE** — 32-byte Ed25519 seed, hex-encoded. **Never share this.**
- `./keys/verifying.key` — **PUBLIC** — embedded in manifests so consumers can verify signatures

---

### Step 2 — Hash + Sign (`hash-gen`)

**Phase 1 only (integrity, no signing):**
```bash
cargo run --release -p hash-gen -- \
  --wasm target/wasm32-unknown-unknown/release/sample_module.wasm \
  --output manifest.json
```

**Phase 1 + 2 (integrity + authenticity):**
```bash
cargo run --release -p hash-gen -- \
  --wasm target/wasm32-unknown-unknown/release/sample_module.wasm \
  --output manifest.json \
  --signing-key ./keys/signing.key
```

| Flag | Description |
|---|---|
| `--wasm` | Path to the `.wasm` file to hash |
| `--output` | Where to write the manifest JSON |
| `--name` | (Optional) Module name; defaults to the filename stem |
| `--signing-key` | (Optional) Path to `signing.key` from `keygen`; enables Phase 2 |

---

### Step 3 — Verify (`hash-verify`)

```bash
cargo run --release -p hash-verify -- \
  --wasm target/wasm32-unknown-unknown/release/sample_module.wasm \
  --manifest manifest.json
```

- If the manifest **has** a signature: verifies both hash AND signature
- If the manifest has **no** signature: verifies hash only (Phase 1 mode)
- Exit code `0` = all checks passed, non-zero = any check failed

---

### Step 4 — Run in Sandbox (`wasm-runner`) — Phase 3

```bash
cargo run --release -p wasm-runner -- \
  --wasm target/wasm32-unknown-unknown/release/sample_module.wasm \
  --manifest manifest.json \
  --require-signature
```

| Flag | Description |
|---|---|
| `--wasm` | Path to the `.wasm` file |
| `--manifest` | Path to the manifest JSON |
| `--require-signature` | Deny execution if manifest has no Ed25519 signature |

**On AUTHORIZED** (all checks pass):
```
  🔓 POLICY: Execution AUTHORIZED
     All verification checks passed.
     Loading module into isolated Wasmtime sandbox...

    add(5, 3)      = 8   (expected: 8)
    multiply(7, 6) = 42  (expected: 42)
    abs_val(-99)   = 99  (expected: 99)

  ✅ Execution complete. The host system was NOT directly accessed.
```

**On DENIED** (any check fails):
```
  🚫 POLICY: Execution DENIED
     Verification failed — module will NOT be loaded.

  Reason: SHA-256 hash mismatch — module may have been altered or corrupted.
```

**The WASM module is never instantiated on DENIED** — it is loaded into Wasmtime only after all policy gates pass.

---

### Simulate Tampering

```bash
# Copy the module and flip a byte
cp target/wasm32-unknown-unknown/release/sample_module.wasm /tmp/tampered.wasm
printf '\xff' | dd of=/tmp/tampered.wasm bs=1 seek=10 count=1 conv=notrunc 2>/dev/null

# The enforcer will DENY execution
cargo run --release -p wasm-runner -- \
  --wasm /tmp/tampered.wasm \
  --manifest target/sample_module_manifest.json \
  --require-signature
```

---

## Manifest Format

```json
{
  "module_name": "sample-module",
  "hash_algorithm": "SHA-256",
  "hash": "bb58cfc7db3b...  (64 hex chars)",
  "build_timestamp": "2026-10-29T03:48:04Z",
  "rust_toolchain_version": "rustc 1.98.1 (48a229cea 2026-09-01)",
  "wasm_target": "wasm32-unknown-unknown",
  "git_commit": "7f63593ace0c...",
  "signature": "c70698c9c51c...  (128 hex chars, Ed25519)",
  "signer_public_key": "f8ca0297749c...  (64 hex chars, Ed25519)"
}
```

Phase 1 manifests have `"signature": null` and `"signer_public_key": null`.

---

## Running Tests

```bash
# Unit tests — core library (hashing, signing, hex helpers)
cargo test --release -p wasm-integrity-core

# Integration tests — end-to-end CLI tests (Phase 1 + Phase 2)
cargo test --release --test integration_tests

# All tests
cargo test --release --workspace
```

### Test coverage

| Test | What it verifies |
|---|---|
| `test_generate_and_verify_pass` | Hash round-trip PASS |
| `test_tampered_wasm_file_fails` | Flipped byte → FAIL |
| `test_tampered_manifest_hash_fails` | Zeroed hash → FAIL |
| `test_manifest_json_structure` | All fields present and correctly typed |
| `test_phase2_sign_and_verify_pass` | Signed manifest → PASS both checks |
| `test_phase2_tampered_wasm_fails_integrity` | Tampered .wasm with signed manifest → FAIL |
| `test_phase2_wrong_public_key_in_manifest_fails` | Wrong public key → signature FAIL |
| `test_phase2_tampered_signature_in_manifest_fails` | Zeroed signature → FAIL |
| `test_keygen_binary_produces_valid_key_files` | keygen writes 32-byte hex key files |

---

## Dependencies

| Crate | Used by | Purpose |
|---|---|---|
| `sha2` | core | SHA-256 hashing |
| `ed25519-dalek` | core, keygen | Ed25519 key generation, signing, verification |
| `rand` | core, keygen | Cryptographically secure random source for key generation |
| `serde` / `serde_json` | core, all CLIs | Manifest JSON serialization |
| `clap` | all CLIs | CLI argument parsing |
| `anyhow` | all | Error handling |
| `chrono` | hash-gen | RFC 3339 timestamps |
| `wasmtime` | wasm-runner | WASM sandbox runtime (Phase 3) |

No `unsafe` code in any CLI tool. `sample-module` uses `#[no_mangle] pub extern "C"` for clean WASM exports without `wasm-bindgen`.

---

## Security Model

```
Developer side                      Consumer side
─────────────                       ─────────────
signing.key (SECRET)                verifying.key (from manifest)
     │                                     │
     ▼                                     ▼
hash-gen ──── manifest.json ────► hash-verify
  • SHA-256                          • Re-hash file
  • Ed25519 sign                     • Verify signature
     │                                     │
     ▼                                     ▼
.wasm file ──────────────────────► wasm-runner
                                     • Policy check
                                     • AUTHORIZED? → Wasmtime sandbox
                                     • DENIED?     → Refuse, never load
```

---

## License

This project is for research and demonstration purposes.
