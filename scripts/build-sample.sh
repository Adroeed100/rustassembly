#!/usr/bin/env bash
#
# build-sample.sh — Build the sample WASM module and generate its integrity manifest.
#
# This script:
#   1. Ensures the wasm32-unknown-unknown target is installed
#   2. Builds sample-module to .wasm (release mode)
#   3. Runs hash-gen to produce a manifest JSON alongside the .wasm file
#
# Usage:
#   ./scripts/build-sample.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
WASM_TARGET="wasm32-unknown-unknown"
WASM_FILE="$PROJECT_ROOT/target/$WASM_TARGET/release/sample_module.wasm"
MANIFEST_FILE="$PROJECT_ROOT/target/sample_module_manifest.json"

echo "============================================================"
echo "  WASM Integrity Verification — Sample Build Script"
echo "============================================================"
echo

# Step 1: Ensure the WASM target is installed
echo "[1/3] Ensuring $WASM_TARGET target is installed..."
rustup target add "$WASM_TARGET"
echo

# Step 2: Build the sample module to WASM
echo "[2/3] Building sample-module for $WASM_TARGET (release)..."
cargo build \
    --manifest-path "$PROJECT_ROOT/sample-module/Cargo.toml" \
    --target "$WASM_TARGET" \
    --release
echo
echo "  Built: $WASM_FILE"

if [ ! -f "$WASM_FILE" ]; then
    echo "ERROR: Expected .wasm file not found at: $WASM_FILE"
    exit 1
fi

WASM_SIZE=$(wc -c < "$WASM_FILE" | tr -d ' ')
echo "  Size:  $WASM_SIZE bytes"
echo

# Step 3: Build and run hash-gen to produce the manifest
echo "[3/3] Generating integrity manifest..."
cargo build --manifest-path "$PROJECT_ROOT/hash-gen/Cargo.toml" --release
echo

"$PROJECT_ROOT/target/release/hash-gen" \
    --wasm "$WASM_FILE" \
    --output "$MANIFEST_FILE" \
    --name "sample-module"

echo "============================================================"
echo "  Build complete!"
echo ""
echo "  WASM module:  $WASM_FILE"
echo "  Manifest:     $MANIFEST_FILE"
echo ""
echo "  To verify, run:"
echo "    cargo run --release --bin hash-verify -- \\"
echo "      --wasm $WASM_FILE \\"
echo "      --manifest $MANIFEST_FILE"
echo "============================================================"
