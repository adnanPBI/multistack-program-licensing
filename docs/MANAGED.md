> **v0.3 update:** Native managed lifecycle is now implemented in Rust. See [ACCEPTANCE.md](ACCEPTANCE.md) for callback protocol, Windows/DPAPI and actual WASM results. The following v0.2 documentation describes server/JS contracts; older native implementation and test-status descriptions are superseded.

# LicenseKit 0.2 managed activation

## Architecture and limits
The Rust core remains the authority for signed claims. The new WSGI Python/SQLite service uses the same Ed25519 wire format. This is an intentional alternative to the proposed Axum/PostgreSQL architecture, not a Rust server. It is a single-node pilot, not HA. Use dedicated managed signing keys, different from perpetual/offline issuer keys. In managed mode **always** pin those managed public keys and supply `lease_max_seconds` (60–86400 seconds) and the locally stored installation ID. Existing ABI version 1 still works; older libraries ignore/reject the new request field depending on implementation, so ship the matching 0.2 library. Never mix old and new libraries.

## Run locally
Python 3.12+, Rust/Cargo, Node 22. From repository root:

```sh
python -m pip install -r server/requirements.txt
python -m server.bootstrap /absolute/private-licensekit-dir
export LK_DB=/absolute/private-licensekit-dir/licenses.db
export LK_SIGNING_KEY_FILE=/absolute/private-licensekit-dir/lease.secret
export LK_ADMIN_TOKEN_FILE=/absolute/private-licensekit-dir/admin.secret
export LK_KEY_ID=managed-2026
export LK_LEASE_SECONDS=3600
python -m server.run
```

Use an absolute private path (Unix directory 0700, files 0600; Windows private ACL). Service listens at 127.0.0.1:8765. Put authenticated TLS and rate limiting in front; never expose admin routes to browsers or the public Internet. Do not log bodies or bearer headers. Do not place secret files in a website document root or Git. Bootstrap prints only the public key. Back up SQLite with its backup API and encrypt backups; preserve key and database together. Test restore before release. No customer identity, billing, plan modification, renewals, RBAC, or admin GUI in this milestone.

## HTTP contract
All routes POST JSON except GET /healthz. Admin routes require `Authorization: Bearer <admin secret>`.

| Path | JSON request | Result |
|---|---|---|
| /v1/admin/licenses | product,tier,features,seat_limit,expires_at (null for perpetual entitlement), optional license_id | license_id,activation_code (once) |
| /v1/admin/devices | license_id | product,seat_limit,revoked,devices |
| /v1/admin/revoke | license_id | revoked:true |
| /v1/admin/revoke-device | license_id,device_id | revoked:true |
| /v1/activate | activation_code,product,device_id,device_secret | license_id,token,expires_at,server_time |
| /v1/refresh | license_id,product,device_id,device_secret | same lease response |
| /v1/deactivate | same as refresh | released:true |

Identifiers 1–128 ASCII alphanumeric/._:-; secrets are random 32-byte base64url without padding. Device ID is a random installation UUID, not a hardware fingerprint. The host must generate and persist device ID, secret and activation intent before calling activate; retry exactly that intent after network loss. No automatic deletion/replacement when storage is corrupted. Released/revoked installations remain tombstones; use a new installation ID for deliberate new activation. Activation codes can be reused within seat limit; compromised codes require license revocation/reissue. A 409 seat-limit response is not permission to unlock. Audit covers creation/activation/release/revocation, not every refresh. A 403 refresh rejection blocks cached access. A confirmed transient failure permits an already committed, unexpired lease only. After interrupted refresh deny until successful online recovery. Offline revocation is bounded by lease expiry, not immediate. Released devices may still use a previously copied lease until it expires, so strict concurrent active usage is not guaranteed offline. Hardware cloning, restored storage snapshots and malicious local clock manipulation cannot be fully prevented by client licensing.

## JavaScript / TypeScript / Electron / Node
Build the Rust WASM module with `cargo install wasm-bindgen-cli --version 0.2.100 --locked` then `bash scripts/build-wasm.sh`. For Node import generated CommonJS with `createRequire`; for browser import the web module and await its default initializer. Import `ManagedClient`, `HttpTransport` from `bindings/javascript/index.js`. Supply the initialized WASM, pinned key array, product, lease maximum, store and transport. Call `activate(code)`, `refresh()`, `check('export')`, `deactivate()`. Only `check()===0` unlocks. One manager/writer per namespace, refresh on startup/resume and periodically before expiry; recheck before protected actions. Never use `MemoryStore` for real activation persistence. Electron `ElectronSecureStore` uses safeStorage in main process (deny Linux basic_text fallback); expose only narrow IPC actions to renderer, never tokens. Browser JS is user-controlled: keep real SaaS entitlements on your authenticated backend; do not use localStorage for activation secrets. Browser clients should use a same-origin backend, not direct cross-origin admin or activation calls. Node services should use a host-provided durable secret store or Electron adapter when applicable. React/Vue/Angular can consume the same ESM SDK; no framework-specific UI is included.

## Native applications
C/C++/Kotlin/Objective-C send JSON to the existing verifier with added `lease_max_seconds`; Python, Swift, C# and Rust use their updated fields. Implement the HTTP lifecycle in the host following the JavaScript state machine, with one atomic confidential record and fail-closed decisions. The full managed lifecycle is implemented for JavaScript; native lifecycle orchestration is a host integration task, not a completed shared native state machine. Platform secure storage source is in `bindings/storage`: Apple Keychain, current-user DPAPI, Android Keystore AES-GCM with AtomicFile, Python OS keyring. These adapters store data, not grant access. C/C++/Rust can bridge an OS store in host code; no C ABI secure-storage functions yet.

## Tests
`PYTHONPATH=. python -m unittest discover -s tests/managed -p 'test_*.py' -v` tests actual service. `PYTHONPATH=. python tests/managed/run_js_http.py` exercises JavaScript over loopback with a test-only independent Node Ed25519 verifier; set `LK_WASM` to absolute generated Node WASM JS path to exercise actual Rust. `node --test tests/managed/electron_store_test.mjs` tests persistence with a test encryption provider, not actual OS keychain. CI has Windows/Linux/macOS native, WASM, Apple and Android build jobs; CI is source only until run. Native smoke test requires actual release artifacts. Do not distribute a release before matching platform builds and real device secure-storage tests pass.
