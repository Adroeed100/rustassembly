#!/usr/bin/env bash
#
# build-sample.sh — Build the sample WASM module and demonstrate the full
# Phase 1 (integrity) + Phase 2 (authenticity) workflow.
#
# Steps:
#   1. Ensure the wasm32-unknown-unknown target is installed
#   2. Build sample-module to .wasm
#   3. Generate Ed25519 keypair (Phase 2)
#   4. Run hash-gen with signing key — produces a signed manifest
#   5. Run hash-verify to confirm the full verification passes

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
WASM_TARGET="wasm32-unknown-unknown"
WASM_FILE="$PROJECT_ROOT/target/$WASM_TARGET/release/sample_module.wasm"
KEYS_DIR="$PROJECT_ROOT/target/keys"
MANIFEST_FILE="$PROJECT_ROOT/target/sample_module_manifest.json"

echo "============================================================"
echo "  WASM Integrity Verification — Full Build Demo"
echo "  (Phase 1: Integrity + Phase 2: Authenticity)"
echo "============================================================"
echo

# Step 1: Ensure WASM target is installed
echo "[1/5] Ensuring $WASM_TARGET target is installed..."
rustup target add "$WASM_TARGET"
echo

# Step 2: Build sample-module to WASM
echo "[2/5] Building sample-module for $WASM_TARGET (release)..."
cargo build \
    --manifest-path "$PROJECT_ROOT/sample-module/Cargo.toml" \
    --target "$WASM_TARGET" \
    --release

if [ ! -f "$WASM_FILE" ]; then
    echo "ERROR: Expected .wasm file not found at: $WASM_FILE"
    exit 1
fi

WASM_SIZE=$(wc -c < "$WASM_FILE" | tr -d ' ')
echo "  Built: $WASM_FILE"
echo "  Size:  $WASM_SIZE bytes"
echo

# Step 3: Build all native binaries
echo "[3/5] Building native binaries (keygen, hash-gen, hash-verify)..."
cargo build --release -p keygen -p hash-gen -p hash-verify
echo

# Step 4: Generate Ed25519 keypair (Phase 2)
echo "[4/5] Generating Ed25519 keypair for signing..."
mkdir -p "$KEYS_DIR"
"$PROJECT_ROOT/target/release/keygen" --output-dir "$KEYS_DIR"

# Step 5: Generate signed manifest with hash-gen
echo "[5/5] Generating signed integrity manifest..."
"$PROJECT_ROOT/target/release/hash-gen" \
    --wasm "$WASM_FILE" \
    --output "$MANIFEST_FILE" \
    --name "sample-module" \
    --signing-key "$KEYS_DIR/signing.key"

echo "============================================================"
echo "  Build complete! Running verification now..."
echo "============================================================"
echo

# Verify immediately as a smoke test
"$PROJECT_ROOT/target/release/hash-verify" \
    --wasm "$WASM_FILE" \
    --manifest "$MANIFEST_FILE"

echo "============================================================"
echo "  Summary of produced files:"
echo ""
echo "  WASM module:      $WASM_FILE"
echo "  Signed manifest:  $MANIFEST_FILE"
echo "  Signing key:      $KEYS_DIR/signing.key  ⚠  KEEP SECRET"
echo "  Verifying key:    $KEYS_DIR/verifying.key  (embedded in manifest)"
echo ""
echo "  To re-verify manually:"
echo "    cargo run --release -p hash-verify -- \\"
echo "      --wasm   $WASM_FILE \\"
echo "      --manifest $MANIFEST_FILE"
echo ""
echo "  To simulate tampering:"
echo "    cp $WASM_FILE /tmp/tampered.wasm"
echo "    printf '\\xff' | dd of=/tmp/tampered.wasm bs=1 seek=10 conv=notrunc 2>/dev/null"
echo "    cargo run --release -p hash-verify -- \\"
echo "      --wasm /tmp/tampered.wasm \\"
echo "      --manifest $MANIFEST_FILE"
echo "============================================================"
