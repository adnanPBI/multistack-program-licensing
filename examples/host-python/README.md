# Offline-only Python host

Reference consumer for the LicenseKit verifier. It checks a signed `LK1` file
before a protected action and exits non-zero on anything other than `VALID`.
There is no activation server and no managed lease in this example.

## Files

- `trust.py` — host-owned pins, product, engine and native library path.
- `licensing.py` — `LicenseConfig`, `build_verifier`, `check`, `check_file`, `require`.
- `app.py` — `verify` CLI used as the gate.
- `tests/host/test_host_integration.py` — offline gate tests.

## Configure

Edit `trust.py`:

1. Replace `PRODUCT` and the `TRUSTED_KEYS` pin with your own public key.
   The committed pin is the repository test key; never ship it.
2. Leave `ENGINE = "rust"` for production and set `NATIVE_LIBRARY` to the
   absolute path of the bundled verifier:
   `cargo build --release -p licensekit-ffi` produces
   `licensekit.dll` / `liblicensekit.so` / `liblicensekit.dylib`.
3. For development without a native build, set `ENGINE = "python"` and
   `python -m pip install -r bindings/python/requirements-pure.txt` (PyNaCl).
   The engine is fixed in configuration; it is never chosen per request and
   never falls back after a denial or load error.

## Run

```
python examples/host-python/app.py verify --license license.lk --feature export
python examples/host-python/app.py verify --license license.lk --feature export \
    --device installation-001 --last-seen 1800000000
```

Exit codes: `0` authorized, `1` denied (the status name is printed), `2` bad
input or engine/library configuration.

## Integrate in a real app

Call `licensing.require(...)` immediately before each protected action, pass the
durable clock high-water mark as `last_seen_unix`, and persist an updated value
only after successful verification. A failed candidate must never overwrite a
good record. Keep pins and the issuer out of the customer bundle; enforce paid
server resources on the backend.

## Tests

```
python tests/host/test_host_integration.py
```

The suite runs the Python engine everywhere; the Rust-engine parity test runs
when a built library is present under `target/release` or `LK_TEST_LIBRARY`.
