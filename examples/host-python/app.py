"""Offline-only host CLI. Exit code 0 means the requested feature is authorized.

    python app.py verify --license LICENSE.lk --feature export --device DEVICE
    python app.py verify --license LICENSE.lk --feature export --last-seen 1800000000

Production hosts persist a clock high-water mark securely and pass it as
``--last-seen`` on each check; a failed candidate never overwrites a record.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import trust
from licensing import LicenseConfig, Status, check_file


def config_from_trust() -> LicenseConfig:
    return LicenseConfig(
        product=trust.PRODUCT,
        trusted_keys=trust.TRUSTED_KEYS,
        engine=trust.ENGINE,
        native_library=trust.NATIVE_LIBRARY,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="host-app", description="offline license gate")
    subs = parser.add_subparsers(dest="command", required=True)
    verify = subs.add_parser("verify", help="verify a license file")
    verify.add_argument("--license", required=True, help="path to the .lk token")
    verify.add_argument("--feature", help="feature required for this action")
    verify.add_argument("--device", help="device id this install is bound to")
    verify.add_argument(
        "--last-seen",
        type=int,
        help="durable clock high-water mark (unix seconds) from secure storage",
    )
    return parser


def main(argv=None, config: LicenseConfig | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = config if config is not None else config_from_trust()
    try:
        status = check_file(
            cfg,
            args.license,
            device_id=args.device,
            feature=args.feature,
            last_seen_unix=args.last_seen,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(status.name)
    return 0 if status == Status.VALID else 1


if __name__ == "__main__":
    raise SystemExit(main())
