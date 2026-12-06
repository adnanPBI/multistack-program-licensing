# Offline-only C# host

Reference consumer of the .NET binding (`bindings/dotnet/LicenseKit.cs`). The
trust pin and product are host constants; `LicenseKit.Check` is the fail-closed
guard. Only `Status.Valid` authorizes.

## Ship

Place `licensekit.dll` (or `liblicensekit.so` / `liblicensekit.dylib`) next to
the executable, or set `LK_NATIVE_LIBRARY` to an absolute path.

## Run

```
dotnet run --project examples/host-dotnet -- verify --license license.lk --feature export
dotnet run --project examples/host-dotnet -- verify --license license.lk \
    --device installation-001 --last-seen 1800000000
```

Exit codes: `0` authorized, `1` denied (`Status` printed), `2` bad input.

## Self-test

`selftest` mints a short-lived token with the `licensekit-issuer` binary and
checks the guard against expected denials. It needs the issuer and native
library built:

```
cargo build --release -p licensekit-issuer -p licensekit-ffi
dotnet run --project examples/host-dotnet -- selftest
```

`LK_ISSUER` / `LK_NATIVE_LIBRARY` override the auto-detected `target/release`
paths. The committed pin is the repository test fixture; replace it with your
production public key and keep the issuer offline.
