# Python hybrid architecture

Rust remains the primary implementation for every supported language. The optional Python engine implements the LK1 wire format, status codes, signed lease policy and managed record format without loading the LicenseKit native library. It uses the pinned PyNaCl/libsodium wheel, so "Python-only" means no LicenseKit Rust/FFI distribution, not dependency-free Python.

    python -m pip install -r bindings/python/requirements-pure.txt

Add bindings/python and, for storage adapters, bindings/storage to the trusted application import path. Select once at startup using trusted configuration:

    from licensekit_hybrid import offline, managed, Status
    from managed import HttpTransport
    from python_dpapi import DpapiStore
    # Windows example: use a private absolute record path and fixed namespace.
    store = DpapiStore(record_path, "com.example.app")
    client = managed(engine="rust", library=absolute_library_path,
        product="com.example.app", trusted_keys=pins, store=store,
        transport=HttpTransport("https://license.example.com"), lease_max_seconds=3600)
    # Explicit optional Python mode:
    # client = managed(engine="python", product="com.example.app",
    #     trusted_keys=pins, store=store,
    #     transport=HttpTransport("https://license.example.com"), lease_max_seconds=3600)
    # Only Status.VALID permits an operation.

Use offline(library=absolute_library_path) for the native verifier or offline(engine="python") for the optional verifier. No implicit fallback is performed, even if the native library cannot load or rejects a signature. Never select the engine based on a token or user-editable policy. Exclude the test signing helpers and issuer from customer bundles.

Both engines reject noncanonical or small-order points and require membership in the prime-order subgroup for pinned Ed25519 keys and signature R. This deliberately tightens the old Rust policy for unusual external keys/signatures; normal keys and signatures from the existing issuer remain compatible. The optional engine uses the pinned PyNaCl wheel and the documented libsodium subgroup check (https://doc.libsodium.org/advanced/point-arithmetic). Strict UTF-8, duplicate-field rejection, typed JSON numbers, byte limits and signature/status checks are exercised by differential tests.

Managed records remain compatible. Every Python managed operation is serialized per instance. The hybrid facade and optional managed engine require store.operation_lock() to cover the entire read/network/write transaction. DPAPI uses a sibling advisory lock file in the private record directory. KeyringStore(service, account, lock_path=absolute_private_lock_path) requires every writer to use the same lock path for that record. Custom adapters must supply an equivalent exclusive cross-process lock and confidential, atomic, durable load/save. Do not delete lock files or use unrelated lock paths. Legacy native direct callers without an operation_lock remain responsible for exclusive host ownership. MemoryStore is only for tests. OS storage does not defeat privileged attackers or restore of old storage snapshots. Keep production keys and lease policy under owner control.

CI executes Python verifier and differential tests, managed recovery and DPAPI switching tests, and the existing native/WASM/platform matrix. Check Actions at the exact revision. Physical-device tests, signing, production HTTPS deployment and independent security audit are separate gates.
