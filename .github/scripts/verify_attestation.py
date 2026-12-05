#!/usr/bin/env python3
"""
verify_attestation.py: check a release's build attestation the way the app does.

The in-app updater refuses an update whose build attestation doesn't verify
(bridgepatcher/support/attestation.py). build-release.yml runs this on the bundle
actions/attest just made, before anything is uploaded: if the app would refuse it -
a mistake in the workflow, the attestation or the app's policy - the build fails and
the release is taken down, instead of reaching users who then can't update in-app.

The app's own attestation.py is loaded from its file, so the policy checked here is
exactly the one the app ships with. It only needs sigstore, which is in
.bridgepatcher-venv.

Usage:
  verify_attestation.py --bundle BUNDLE --repository OWNER/NAME --tag TAG PACKAGE [PACKAGE ...]

Exit code: 0 = every package verifies, 1 = at least one doesn't.
"""

import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

ATTESTATION_MODULE = Path(__file__).resolve().parents[2] / "bridgepatcher" / "support" / "attestation.py"


def load_attestation():
    """bridgepatcher/support/attestation.py, without importing the rest of the app"""
    spec = importlib.util.spec_from_file_location("attestation", ATTESTATION_MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256_of_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", required=True, type=Path, help="attestation bundle (.sigstore.json)")
    parser.add_argument("--repository", required=True, help="owner/name, as GitHub spells it")
    parser.add_argument("--tag", required=True, help="the release's tag")
    parser.add_argument("packages", nargs="+", type=Path)
    args = parser.parse_args()

    attestation = load_attestation()
    bundle = args.bundle.read_bytes()
    failed = False
    for package in args.packages:
        sha256 = sha256_of_file(package)
        try:
            attestation.verify_package(bundle, sha256, package.name, args.repository, args.tag)
        except attestation.AttestationError as e:
            print(f"::error::{package.name} ({sha256}): the app would refuse this attestation: {e}")
            failed = True
        else:
            print(f"{package.name} ({sha256}): verified")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
