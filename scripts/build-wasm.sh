#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Install wasm-bindgen-cli 0.2.100, matching the Cargo dependency, first.
rustup target add wasm32-unknown-unknown
cargo build --locked --release -p licensekit-wasm --target wasm32-unknown-unknown
wasm-bindgen target/wasm32-unknown-unknown/release/licensekit_wasm.wasm --target web --out-dir dist/wasm/web
wasm-bindgen target/wasm32-unknown-unknown/release/licensekit_wasm.wasm --target nodejs --out-dir dist/wasm/node
