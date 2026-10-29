#!/usr/bin/env bash
#
# build-sample.sh — Full demo of all three phases:
#
#   Phase 1 — Integrity:   SHA-256 hash generation + verification
#   Phase 2 — Authenticity: Ed25519 signing + signature verification
#   Phase 3 — Enforcement:  Policy-gated Wasmtime sandbox execution
#
# Steps:
#   1. Ensure the wasm32-unknown-unknown target is installed
#   2. Build sample-module to .wasm
#   3. Build all native binaries
#   4. Generate Ed25519 keypair (keygen)
#   5. Hash + sign the manifest (hash-gen --signing-key)
#   6. Verify integrity + authenticity (hash-verify)
#   7. Run in Wasmtime sandbox via policy enforcer (wasm-runner)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
WASM_TARGET="wasm32-unknown-unknown"
WASM_FILE="$PROJECT_ROOT/target/$WASM_TARGET/release/sample_module.wasm"
KEYS_DIR="$PROJECT_ROOT/target/keys"
MANIFEST_FILE="$PROJECT_ROOT/target/sample_module_manifest.json"

echo "============================================================"
echo "  WASM Supply-Chain Attestation — Full Demo"
echo "  Phase 1: Integrity | Phase 2: Authenticity | Phase 3: Enforcement"
echo "============================================================"
echo

# Step 1: Ensure WASM target is installed
echo "[1/7] Ensuring $WASM_TARGET target is installed..."
rustup target add "$WASM_TARGET"
echo

# Step 2: Build sample-module to WASM
echo "[2/7] Building sample-module for $WASM_TARGET (release)..."
cargo build \
    --manifest-path "$PROJECT_ROOT/sample-module/Cargo.toml" \
    --target "$WASM_TARGET" \
    --release

if [ ! -f "$WASM_FILE" ]; then
    echo "ERROR: Expected .wasm file not found at: $WASM_FILE"
    exit 1
fi

WASM_SIZE=$(wc -c < "$WASM_FILE" | tr -d ' ')
echo "  Built: $WASM_FILE ($WASM_SIZE bytes)"
echo

# Step 3: Build all native binaries
echo "[3/7] Building native binaries (keygen, hash-gen, hash-verify, wasm-runner)..."
cargo build --release -p keygen -p hash-gen -p hash-verify -p wasm-runner
echo

# Step 4: Generate Ed25519 keypair
echo "[4/7] Generating Ed25519 keypair (Phase 2)..."
mkdir -p "$KEYS_DIR"
"$PROJECT_ROOT/target/release/keygen" --output-dir "$KEYS_DIR"

# Step 5: Hash + sign the manifest
echo "[5/7] Generating signed integrity manifest (Phase 1 + 2)..."
"$PROJECT_ROOT/target/release/hash-gen" \
    --wasm "$WASM_FILE" \
    --output "$MANIFEST_FILE" \
    --name "sample-module" \
    --signing-key "$KEYS_DIR/signing.key"

# Step 6: Verify with hash-verify
echo "[6/7] Verifying integrity + authenticity (hash-verify)..."
"$PROJECT_ROOT/target/release/hash-verify" \
    --wasm "$WASM_FILE" \
    --manifest "$MANIFEST_FILE"

# Step 7: Run in sandbox via policy enforcer
echo "[7/7] Running in Wasmtime sandbox via policy enforcer (Phase 3)..."
"$PROJECT_ROOT/target/release/wasm-runner" \
    --wasm "$WASM_FILE" \
    --manifest "$MANIFEST_FILE" \
    --require-signature

echo "============================================================"
echo "  All phases complete!"
echo ""
echo "  Files:"
echo "    WASM module:     $WASM_FILE"
echo "    Signed manifest: $MANIFEST_FILE"
echo "    Signing key:     $KEYS_DIR/signing.key  ⚠  KEEP SECRET"
echo "    Verifying key:   $KEYS_DIR/verifying.key"
echo ""
echo "  To simulate a tampered module being DENIED by the enforcer:"
echo "    cp $WASM_FILE /tmp/tampered.wasm"
echo "    printf '\\xff' | dd of=/tmp/tampered.wasm bs=1 seek=10 conv=notrunc 2>/dev/null"
echo "    cargo run --release -p wasm-runner -- \\"
echo "      --wasm /tmp/tampered.wasm \\"
echo "      --manifest $MANIFEST_FILE \\"
echo "      --require-signature"
echo "============================================================"
