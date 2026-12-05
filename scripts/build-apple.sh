#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v xcodebuild >/dev/null
for t in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin; do
  rustup target add "$t"
  cargo build --locked --release -p licensekit-ffi --target "$t"
done
mkdir -p dist/apple/{ios-sim,macos}
lipo -create target/aarch64-apple-ios-sim/release/liblicensekit.a target/x86_64-apple-ios/release/liblicensekit.a -output dist/apple/ios-sim/liblicensekit.a
lipo -create target/aarch64-apple-darwin/release/liblicensekit.a target/x86_64-apple-darwin/release/liblicensekit.a -output dist/apple/macos/liblicensekit.a
if [[ -e dist/apple/LicenseKit.xcframework ]]; then echo 'Remove previous XCFramework explicitly before rebuilding.' >&2; exit 1; fi
xcodebuild -create-xcframework \
 -library target/aarch64-apple-ios/release/liblicensekit.a -headers include \
 -library dist/apple/ios-sim/liblicensekit.a -headers include \
 -library dist/apple/macos/liblicensekit.a -headers include \
 -output dist/apple/LicenseKit.xcframework
