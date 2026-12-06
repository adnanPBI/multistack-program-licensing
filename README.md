# LicenseKit 0.3.0 — acceptance release candidate

A standalone, Rust-first software licensing toolkit for native, mobile and JavaScript/TypeScript applications. **Start with [Acceptance and integration](docs/ACCEPTANCE.md)** for verified build results, exact commands, host callback protocol, deployment steps and limitations.

## Included

- Explicit optional Python engine for applications where a Rust library cannot be shipped. Rust remains the default; see [hybrid integration](docs/HYBRID.md).

- Rust public-key verifier (Ed25519), private issuer CLI, native C ABI and WebAssembly.
- Shared Rust native managed activation, refresh, release, feature checking and crash-recovery rules. Host supplies TLS transport, secure atomic persistence and CSPRNG identity.
- Source bindings for C, C++, C#, Python, Rust, Swift, Objective-C, Kotlin/JNI, JavaScript and TypeScript. JS includes an Electron adapter and separate managed lifecycle orchestrator calling actual Rust WASM.
- Managed activation service (Python/SQLite, single-node) with transactionally enforced registration limits, revocation, device release, audit and bounded signed leases.
- Windows DPAPI, Apple Keychain, Android Keystore, Linux OS keyring and Electron storage paths. Actual Windows DPAPI acceptance passed; other OS secure-storage checks remain.
- Exact Windows-tested `Cargo.lock`, cross-platform scripts, CI, test fixtures, deployment templates and QA evidence.

## Verified release scope

Windows x64 release build and Rust unit/ABI tests, native lifecycle (8/8) against real HTTP activation including genuine DPAPI, WASM Node bindings and actual JS/WASM lifecycle (8/8), service regression (12/12). Browser WASM generated but not browser runtime-tested. Other platform binaries, device testing, CI execution, security audit, signing and live deployment are still acceptance gates. This is not an all-platform production certification.

## Build and verify

Install Rust 1.88.0 (the tested toolchain), appropriate compiler/linker, Python 3.12+, and Node.js 22+. In this directory:

```sh
python -m pip install -r server/requirements.txt
cargo test --locked --workspace
cargo build --locked --release -p licensekit-ffi -p licensekit-issuer
python tests/native_smoke.py
PYTHONPATH=. python tests/managed/native_acceptance.py
cargo install wasm-bindgen-cli --version 0.2.100 --locked
bash scripts/build-wasm.sh
PYTHONPATH=. LK_WASM="$PWD/dist/wasm/node/licensekit_wasm.js" python tests/managed/run_js_http.py
```

See `docs/ACCEPTANCE.md`, `docs/MANAGED.md`, `docs/SECURITY.md` and `docs/INTEGRATION.md`. The first document supersedes historical v0.1/v0.2 test-status descriptions. No private production key or live activation credential is distributed. Client bundles must exclude the issuer. Keep protected SaaS features enforced on the backend, not solely through JS/WASM.

Independent architecture inspired by the MIT-licensed [Navi Apps software-licensing](https://github.com/naviapps/software-licensing); not a fork or wire-compatible replacement. Reference notice in `docs/REFERENCE-LICENSE.txt`. A licensing decision for this new project and dependency review are required before public publication.
