"""Host-owned trust configuration for the offline license gate.

Keep this file under source control with the *public* pins only. Never derive
pins, product or engine from a license token, environment, or user-editable
settings. The private issuer key stays offline and is never shipped.

The pin below is the repository TEST key (see tests/fixture-public.txt). Replace
it with your production public key before shipping.
"""

PRODUCT = "com.digitavision.example"

# kid -> base64url Ed25519 public key. Add a new entry per rotation; the token's
# kid selects which pin verifies it.
TRUSTED_KEYS = [
    {"kid": "test-1", "public_key": "6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw"},
]

# "rust" (default) or "python". Fixed at build time; never chosen per request.
ENGINE = "rust"

# Absolute path to the app-bundled native verifier for the Rust engine.
# Build it with: cargo build --release -p licensekit-ffi
# Then point this at licensekit.dll / liblicensekit.so / liblicensekit.dylib.
# Relative paths are rejected on purpose.
NATIVE_LIBRARY = None
