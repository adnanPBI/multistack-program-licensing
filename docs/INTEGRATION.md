# Integration guide

## Shared request and lifecycle

A request is JSON built by the trusted application, not downloaded or loaded from the customer. The example below has placeholders; never ship them as trust pins.

```json
{"token":"LK1....","trusted_keys":[{"kid":"prod-2026","public_key":"REPLACE_WITH_REAL_PUBLIC_KEY"}],"product":"com.digitavision.example","device_id":null,"feature":"export","last_seen_unix":null}
```

The last three fields are optional. The core validates all policy fields, signature, exact product, optional binding, time and feature. To check general activation omit `feature`; to authorize an actual action set it. To support several plans, issue different feature lists. A lifetime license has explicit null expiry, a trial/annual license has an expiry deadline. For renewal, issue a replacement signed token and atomically replace local saved token only after verification. A customer license file is not a trust anchor. Never overwrite a known good license if verification of the candidate fails. Re-check time at each protected action. On failure offer an activation/recovery UI and preserve user data.

### Status codes

0 Valid; 1 InvalidInput; 2 InvalidToken; 3 UnknownKey; 4 InvalidSignature; 5 WrongProduct; 6 WrongDevice; 7 NotYetValid; 8 Expired; 9 FeatureDenied; 10 ClockInvalid; 11 ClockRollback; 12 UnsupportedSchema; 99 Internal. Unknown values deny. Only 0 authorizes.

## C / C++

Build `cargo build --release -p licensekit-ffi`. Use `include/licensekit.h` and dynamic library from `target/release`, or static library with `LK_STATIC` defined and all Rust target-specific system link dependencies. Windows MSVC dynamic link uses Rust-generated import library (typically `licensekit.dll.lib`), deploy the matching DLL in the app directory and restrict DLL search paths. Linux:

```sh
cc -std=c11 -Iinclude examples/check.c -Ltarget/release -llicensekit -Wl,-rpath,'$ORIGIN/target/release' -o lk-check
c++ -std=c++17 -Iinclude -Ibindings/cpp examples/check.cpp -Ltarget/release -llicensekit -Wl,-rpath,'$ORIGIN/target/release' -o lk-check-cpp
```

These are developer harnesses accepting trusted JSON on stdin. In the product use your JSON serializer, embed trust pins and use `lk_abi_version()==1 && lk_verify_json(bytes,len)==LK_VALID`. C++ `licensekit::allowed(json)` wraps that contract. Qt applications can construct a JSON request using QJsonDocument. For cross-platform static link get system libraries using the relevant Rust target's native-static-libs linker information; don't assume Linux linkage on Windows.

## C# (.NET 8+)

Build `dotnet build bindings/dotnet/LicenseKit.csproj -c Release`. Add a project reference or copy the source into your .NET app. Deploy the architecture-specific Rust native library in a trusted app directory. Configure a trusted `NativeLibrary.SetDllImportResolver` if necessary; never search customer-selected paths. For NuGet packaging put native libraries under appropriate `runtimes/<rid>/native/` (e.g. win-x64, linux-x64, osx-arm64), after verifying each binary.

```csharp
using LicenseKitSdk;
var status = LicenseKit.Check(token, new[]{new TrustedKey("prod-2026", publicKey)},
    "com.digitavision.example", deviceId: installationId, feature: "export");
if (status == Status.Valid) { /* run export */ }
```

## Python

Add `bindings/python/licensekit.py` to your app; load only an absolute trusted path to the Rust dynamic library. See the root README. For PyInstaller/Nuitka package the native binary in the correct architecture, restrict extraction/library paths, verify code signing and test frozen builds. Python checks can be patched; server-side authorization remains necessary for server resources.

Pure-Python alternative: `bindings/python/licensekit_pure.py` verifies the same `LK1` format in-process with `cryptography`, no native library. It exposes the same `LicenseKit.check(...)`/`Status` surface plus `verify_json_at(bytes, now)` and `issue(kid, private_key, claims)` for tests. Use it where a Rust build is impractical, not as a replacement for server-side enforcement. Known gap: it does not reject small-order ("weak") trusted public keys, which the Rust core does; pin only keys you generated. Run `python tests/pure_python_verify.py` for its parity suite.

Managed activation without the native library: `bindings/python/managed_pure.py` mirrors the host-driven lifecycle in `crates/core/src/managed.rs` and talks to the `server/` WSGI service (`activate`/`refresh`/`check`/`deactivate`), verifying every returned lease with `licensekit_pure`. It keeps ``managed.py``'s `Status` contract, takes an injectable clock/transport/store/identity, and enforces the same phase and lease rules. Run `python tests/managed/pure_client_acceptance.py` for the in-process end-to-end test against the real service.

## Rust

```toml
[dependencies]
licensekit-core = { path = "../LicenseKit/crates/core", default-features = false }
```

Never enable the `issuer` feature in customer builds. Use `licensekit_core::verify(&request)` and act only on `Ok(claims)` (claims can be displayed after verification). `examples/rust.rs` is a test-key integration illustration, not a production app. `cargo run -p licensekit-core --example check < request.json` is the development harness. Build the verifier separately from the issuer to avoid feature unification. `verify_at` is for explicit trusted clock policies/tests; ordinary clients use `verify`.

## TypeScript / Node / browser

Install matching CLI: `cargo install wasm-bindgen-cli --version 0.2.100 --locked`. Run `bash scripts/build-wasm.sh`. It produces `dist/wasm/web` and `dist/wasm/node`. Copy `bindings/typescript/licensekit.ts` into your app. Browser ES module:

```ts
import init, * as wasm from './wasm/licensekit_wasm.js';
import { check, Status } from './licensekit';
await init();
const status = check(wasm, { token, trusted_keys: [{kid: 'prod-2026', public_key: publicKey}],
  product: 'com.digitavision.example', feature: 'export' });
if (status === Status.Valid) { /* display unlocked UX */ }
```

Node can load the generated Node-target CommonJS module using `require` or `createRequire`. WASM receives integer UTC seconds from JS because `SystemTime` is not portable to bare WASM. Web UI is not a security boundary; protect paid endpoints on the backend. For Electron keep verification and policy in the main process and expose narrow IPC, while treating the executable as patchable.

## Kotlin / Android and JVM

Install Rust, Android SDK/NDK (modern NDK), CMake and cargo-ndk. Set `ANDROID_NDK_HOME`, then run `bash scripts/build-android.sh` on a supported host. Copy `dist/android/jniLibs/<ABI>/*.so` into `app/src/main/jniLibs/<ABI>/`, `bindings/kotlin/LicenseKit.kt` into your Kotlin source and merge the supplied ProGuard keep rule. Match app minimum Android API (script uses 23). Generate a request using your JSON library with trusted pins/product compiled in, then call `com.licensekit.sdk.LicenseKit.allowed(requestJson)`. Do I/O outside the UI thread. Test JNI on release/R8 builds, all target ABIs, and a physical device. For desktop JVM, build the Rust shared library and the JNI C shim using CMake and JDK headers, set the appropriate native loader paths and use the same Kotlin wrapper.

## Swift / Objective-C (Apple)

Run `bash scripts/build-apple.sh` on a Mac with Xcode and appropriate Rust targets. It creates an iOS device, simulator universal and macOS universal static XCFramework. Add the XCFramework to the Xcode target (static: link, do not embed as a dynamic framework). Add `bindings/swift/LicenseKit.swift`; the header module `CLicenseKit` comes from `include/module.modulemap`. For manual linkage set the header/library search paths and target-specific system libraries. Test actual Xcode linking, code signing, device/simulator runs, minimum deployment OS and app entitlements. Swift:

```swift
let status = LicenseKit.check(token: token,
  trustedKeys: [TrustedKey(kid: "prod-2026", publicKey: publicKey)],
  product: "com.digitavision.example", deviceID: installationID, feature: "export")
if status == .valid { /* enable export */ }
```

Objective-C: add `bindings/objc/LKVerifier.h` and `.m`, link same XCFramework, and call `[LKVerifier checkRequest:trustedRequestDictionary] == LK_VALID`. Assemble dictionary via Foundation; use `NSNull` for optional null values or omit optional request fields. Store stable installation ID and clock high-water in an appropriate Keychain namespace. Do not use a random per-launch UUID. For C#, Python and native desktop apps use appropriate OS facilities, e.g. DPAPI on Windows, Keychain on macOS, and a supported secret storage service on Linux. This preview does not implement the stores.

## GitHub setup

Create a new private repository in your own account, e.g. `licensekit-rust`. After extracting this source tree, initialize and commit it (include a generated, reviewed lockfile). Add the destination remote you own and push. Do not use `naviapps/software-licensing` as the remote. The included Actions file tests Rust on Linux/Windows/macOS and a Node WASM fixture. It does not perform store publishing, HSM integration, complete mobile build tests or sign packages. Before production pin Actions and toolchains, run all OS/architecture consumers, confirm native library linkage, audit dependencies and publish only verifier artifacts.
