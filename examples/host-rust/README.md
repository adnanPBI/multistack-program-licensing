# Offline-only Rust host

Reference consumer of `licensekit-core`. Trust pins and product are compile-time
constants; `require` is the fail-closed guard to call before each protected
action. Only `Ok(claims)` authorizes.

## Run

```
cargo run -p licensekit-host-example -- verify --license license.lk --feature export
cargo run -p licensekit-host-example -- verify --license license.lk --feature export \
    --device installation-001 --last-seen 1800000000
```

Exit codes: `0` authorized, `1` denied (`Status` printed), `2` bad input.

## Tests

```
cargo test -p licensekit-host-example
```

The committed pin and token are the repository test fixtures; replace the pin
with your production public key and keep the issuer offline.
