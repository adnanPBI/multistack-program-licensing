#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo test --locked --workspace
# Build the verifier independently; never distribute the issuer binary or key files.
cargo build --locked --release -p licensekit-ffi
cargo build --locked --release -p licensekit-issuer
python3 tests/native_smoke.py
