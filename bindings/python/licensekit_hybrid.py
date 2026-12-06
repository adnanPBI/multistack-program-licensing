"""Explicit engine selection: Rust is the default; never retry a denial."""
from licensekit import LicenseKit as NativeLicenseKit, Status


def offline(*, engine="rust", library=None):
    if engine == "rust":
        if library is None:
            raise ValueError("a trusted absolute native library path is required")
        return NativeLicenseKit(library)
    if engine == "python":
        if library is not None:
            raise ValueError("Python engine does not load a native library")
        from licensekit_pure import LicenseKit
        return LicenseKit()
    raise ValueError("unknown engine")


def managed(*, engine="rust", library=None, product, trusted_keys, store, transport,
            lease_max_seconds=3600):
    if not callable(getattr(store, "operation_lock", None)):
        raise ValueError("hybrid managed storage requires an exclusive operation_lock()")
    if engine == "rust":
        if library is None:
            raise ValueError("a trusted absolute native library path is required")
        from managed import ManagedLicense
        return ManagedLicense(library, product, trusted_keys, store, transport, lease_max_seconds)
    if engine == "python":
        if library is not None:
            raise ValueError("Python engine does not load a native library")
        from managed_pure import ManagedLicense
        return ManagedLicense(product, trusted_keys, store, transport, lease_max_seconds)
    raise ValueError("unknown engine")
