# LicenseKit v0.3.0 acceptance and operator handoff

## Verified builds (December 5, 2026)
Windows RND PC, Rust 1.88.0 x86_64-pc-windows-msvc, Visual Studio 2022 17.14.45. Exact Rust source hashes matched the working source package. `cargo test --workspace --offline`, `cargo build --release --locked --offline -p licensekit-ffi -p licensekit-issuer` succeeded. Nine existing Rust tests (8 core, 1 ABI). Node and web WASM bindings built using wasm-bindgen-cli 0.2.100. Node fixture validation and expiry succeeded. Real Rust DLL + Python callback wrapper + actual service/HTTP, 8/8 acceptance tests passed, including actual Windows current-user DPAPI (wrong namespace and tampered record denied). Actual Rust WASM + JS lifecycle + actual service/HTTP 8/8 passed. Test secrets generated ephemerally and not included in this source archive.

## Native managed API
The original `lk_abi_version()` is still 1 for verification. `lk_managed_version()` must be 1 for managed licensing; absence means an older native library and must deny. New `lk_managed_execute` accepts UTF-8 JSON command and invokes synchronous host callback, no allocation ownership transfer. Host must serialize access across all managers/processes sharing a namespace; callbacks must not reenter, log, throw across FFI, or retain temporary buffers. Run on a worker thread, not UI thread. Input contains `op`, `product`, `trusted_keys`, `lease_max_seconds`, optional `activation_code` and `feature`. The keys and product must be app-pinned. Return codes are existing status enum: only zero from `check` authorizes protected features. Zero from deactivate means release complete, not entitlement. Use check immediately before protected operations.

Host callback messages and responses:

| Request kind | Response |
| --- | --- |
| load | `{"ok":true,"state":null}` only for absent storage; otherwise confidential state object |
| save | atomically persist entire `state`, then `{"ok":true}`; never acknowledge before durable commit |
| identity | `{"ok":true,"device_id":"random-uuid","device_secret":"32-byte-base64url"}` from OS CSPRNG |
| post | HTTPS POST `/v1/{route}` with given body, `{"ok":true,"data":{...}}` on valid 2xx; `{"ok":false,"transient":true}` only confirmed transport/408/429/5xx failure; otherwise deny |

Callback returns number of bytes written to reply buffer (maximum 262144), zero on error. New activation saves an intent before remote effect; retry with same stored code or no code. Denial or interrupted refresh cannot restore an unverified cached grant. Release saves a deny marker before network mutation. Malformed records block access. Rust validates signed product/device/license identity, lease cap, timestamps, features, signature and persistence before check succeeds. Time rollback detection does not stop restoring older storage snapshots or binary patching. All stores require namespace isolation and trusted host code.

### Python integration (tested on Windows)
```python
from managed import ManagedLicense, HttpTransport
from python_dpapi import DpapiStore
# Import the app-bundled DLL by absolute path; use an ACL-protected app directory.
client = ManagedLicense(dll_path, 'com.example', pinned_keys,
    DpapiStore(record_path, 'com.example'), HttpTransport('https://YOUR-LICENSE-HOST'), 3600)
# Activate only on explicit user request; retry pending activation without changing its identity.
client.activate(activation_code)
if client.check('export') == 0:
    export_document()
```
C uses `include/licensekit.h`, C++ uses `bindings/cpp/managed.hpp`, Rust uses `licensekit_core::managed::execute_json`, .NET uses `ManagedLicense` in `bindings/dotnet/Managed.cs`, Kotlin/JNI uses `ManagedLicense.kt` and JNI glue, Swift uses `ManagedLicense.swift`, Objective-C uses `LKManaged.h/.m`. Native host callbacks must implement actual transport and platform secure storage; except Python the adapters are bridging source and still require host-specific integration/runtime QA. JS and TS use the already tested JS manager and actual Rust WASM. Browser UI cannot be trusted for SaaS authorization.

## Build/release commands
```sh
cargo test --workspace --locked
cargo build --release --locked -p licensekit-ffi -p licensekit-issuer
python tests/native_smoke.py
PYTHONPATH=. python tests/managed/native_acceptance.py
cargo install wasm-bindgen-cli --version 0.2.100 --locked
bash scripts/build-wasm.sh
PYTHONPATH=. LK_WASM="$PWD/dist/wasm/node/licensekit_wasm.js" python tests/managed/run_js_http.py
```
Windows can use PowerShell `$env:PYTHONPATH=(Get-Location).Path` and `$env:LK_WASM=...`. Build iOS/macOS only on Mac with Xcode; Android requires NDK and cargo-ndk. `ci.yml` specifies automated build and acceptance jobs. Do not mark a target passed merely because a workflow exists. The tested Cargo.lock is included; action references and cargo-ndk installation still require final supply-chain review. Release artifacts should be signed separately; no signing credentials bundled. Never ship issuer/private key with client artifacts.

## Deployment (not live yet)
The service is Python/SQLite single-node, not Axum/Postgres, HA or distributed seat enforcement. See `deployment/` for a loopback WSGI worker systemd template, env template, public-route-only TLS/rate-limiting Nginx example, and SQLite backup utility. Provision a dedicated unprivileged service account and private paths, install pinned reviewed dependencies, bootstrap keys locally on target host, verify ACL and backups, then configure actual domain/certificate and reverse proxy. Never upload database or private keys into web document root or Git. SSH tunnel for admin API only; no public admin endpoints. Validate public health endpoint, activation/renewal/revoke/release, rate limits, restore in isolation, TLS and rollback before live customer data. No public host/domain or writable target GitHub repo was specified/available. Do not deploy into unrelated ERP or public service without an approved destination. Templates have not been exercised on a live host.

## Unpassed gates
- MacBook remote start process twice timed out; Apple binaries and Keychain physical-device test not verified.
- RND Ubuntu WSL did not have a compiler or Cargo in PATH; privileged toolchain install was blocked by the remote policy. Linux binary/Secret Service still unverified.
- Android NDK/adb not located on RND; Android JNI/Keystore build and physical-device test not verified.
- .NET/Objective-C wrapper compilation and independent C/C++/Swift/Kotlin full runtime integration remain to verify. Swift, Kotlin/JNI and C++ source checks passed in local environment; this is not platform runtime testing.
- Electron secure storage tests use injected encryption provider; actual OS Electron secure-storage testing remains.
- GitHub Actions not run remotely; no publication and no public deployment. Dependency audit, signed releases, independent security review, hardware and store-policy acceptance remain. Do not label as fully production-certified.
