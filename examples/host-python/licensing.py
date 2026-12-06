"""Offline license gate for a host application.

The host chooses an engine once from trusted configuration and re-checks the
license before every protected action. There is no fallback: a denial, or a
native load failure, never causes a retry on the other engine.

Only ``Status.VALID`` authorizes. Call ``require`` at each feature boundary
rather than once at startup, because file checks are cheap and a single cached
"licensed" boolean hides expiry, clock rollback and revocation.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from licensekit_hybrid import Status, offline


class LicenseDenied(Exception):
    """Raised by ``require`` when the license does not authorize the request."""

    def __init__(self, status: Status):
        super().__init__(status.name)
        self.status = status


@dataclass(frozen=True)
class LicenseConfig:
    product: str
    trusted_keys: list[dict]
    engine: str = "rust"
    native_library: str | None = None


def build_verifier(config: LicenseConfig):
    """Construct the verifier for the configured engine; never fall back."""
    if config.engine == "rust":
        if not config.native_library:
            raise ValueError(
                "the Rust engine needs an absolute native library path; "
                "set trust.NATIVE_LIBRARY or use engine='python' explicitly"
            )
        return offline(engine="rust", library=config.native_library)
    if config.engine == "python":
        if config.native_library:
            raise ValueError("the Python engine does not load a native library")
        return offline(engine="python")
    raise ValueError(f"unknown engine: {config.engine!r}")


def check(
    config: LicenseConfig,
    token: str,
    *,
    device_id: str | None = None,
    feature: str | None = None,
    last_seen_unix: int | None = None,
    verifier=None,
) -> Status:
    """Verify one token. Pass a prebuilt ``verifier`` to reuse a loaded library."""
    kit = verifier if verifier is not None else build_verifier(config)
    return kit.check(
        token.strip(),
        config.trusted_keys,
        config.product,
        device_id,
        feature,
        last_seen_unix,
    )


def check_file(config: LicenseConfig, path: str | Path, **kwargs) -> Status:
    token = Path(path).read_text(encoding="ascii")
    return check(config, token, **kwargs)


def require(config: LicenseConfig, token: str, **kwargs) -> Status:
    """Fail-closed guard for a protected action."""
    status = check(config, token, **kwargs)
    if status != Status.VALID:
        raise LicenseDenied(status)
    return status
