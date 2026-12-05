"""
attestation.py: Check that an update package was built by the release workflow

For every package it uploads to a release, .github/workflows/build-release.yml
creates a GitHub artifact attestation (actions/attest): a SLSA build provenance
statement naming the package and its SHA256, signed through Sigstore with a
short-lived certificate for that workflow run, and recorded in Sigstore's public
transparency log. The signed bundle is uploaded next to the package as
"<package>.sigstore.json".

The SHA256 checksums published on a release (SHA256SUMS) only show that the download
wasn't corrupted: anyone who can upload release assets, for example with a stolen
token, can replace a package and its checksum together. An attestation can't be made
that way. Its certificate is only issued to a run of build-release.yml in the
release's own repository, started by publishing that release, for that release's tag,
on a GitHub-hosted runner - which is what verify_package() checks.

What it doesn't cover: someone who can change the release workflow itself and publish
a release with it.

Sigstore's trust root is refreshed through TUF (tuf-repo-cdn.sigstore.dev). If that
fails, the trust root sigstore-python ships with, or the one last refreshed on this
Mac, is used instead: both are trusted, the bundled one is part of the signed app.
"""

import json
import logging

from typing import Optional


ATTESTATION_SUFFIX = ".sigstore.json"

_GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com"
_RELEASE_WORKFLOW      = ".github/workflows/build-release.yml"
_RELEASE_TRIGGER       = "release"
_GITHUB_HOSTED_RUNNER  = "github-hosted"

_INTOTO_PAYLOAD_TYPE   = "application/vnd.in-toto+json"
_INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
_SLSA_PROVENANCE       = "https://slsa.dev/provenance/v1"

# Verifier built once per session: building it refreshes the trust root over the network
_verifier = None


class AttestationError(Exception):
    """
    The attestation couldn't be checked, or doesn't vouch for the package
    """


def bundle_name(asset_name: str) -> str:
    """
    File name of the attestation bundle uploaded next to a release asset
    """
    return f"{asset_name}{ATTESTATION_SUFFIX}"


def _production_verifier():
    """
    sigstore-python's verifier for Sigstore's public-good instance, which GitHub uses
    for attestations made in public repositories
    """
    global _verifier
    if _verifier is not None:
        return _verifier

    from sigstore.errors import Error as SigstoreError
    from sigstore.verify import Verifier

    try:
        _verifier = Verifier.production()
    except SigstoreError as e:
        logging.warning(f"Could not refresh Sigstore's trust root ({e}), using the local copy")
        _verifier = Verifier.production(offline=True)
    return _verifier


def verify_package(bundle_json: bytes, sha256: str, asset_name: str, repository: str, tag: str) -> None:
    """
    Check that an attestation bundle vouches for a release package

    Parameters:
        bundle_json (bytes): contents of the "<package>.sigstore.json" release asset
        sha256 (str):        SHA256 of the package, hex
        asset_name (str):    the package's file name on the release
        repository (str):    "owner/name" of the release's repository, as GitHub spells it
        tag (str):           the release's tag

    Raises:
        AttestationError if sigstore isn't available, the bundle's signature, certificate
        or transparency log entry doesn't verify, the certificate wasn't issued to a run
        of the release workflow for this repository and tag, or the attestation doesn't
        name this package with this SHA256.
    """
    try:
        from sigstore.errors import Error as SigstoreError
        from sigstore.models import Bundle
        from sigstore.verify import policy
    except ImportError as e:
        raise AttestationError(f"sigstore is not available in this build ({e})") from e

    repository_url = f"https://github.com/{repository}"
    ref = f"refs/tags/{tag}"
    verification_policy = policy.AllOf([
        policy.Identity(identity=f"{repository_url}/{_RELEASE_WORKFLOW}@{ref}", issuer=_GITHUB_ACTIONS_ISSUER),
        policy.OIDCSourceRepositoryURI(repository_url),
        policy.OIDCSourceRepositoryRef(ref),
        policy.OIDCBuildTrigger(_RELEASE_TRIGGER),
        policy.OIDCRunnerEnvironment(_GITHUB_HOSTED_RUNNER),
    ])

    try:
        bundle = Bundle.from_json(bundle_json)
        payload_type, payload = _production_verifier().verify_dsse(bundle, verification_policy)
    except (SigstoreError, ImportError, OSError, ValueError) as e:
        # ImportError: the trust root bundled with sigstore is missing from the build
        # (see BridgePatcher-GUI.spec). OSError: the trust root cache couldn't be read or
        # written. ValueError: malformed certificate or key data from cryptography.
        raise AttestationError(str(e) if isinstance(e, SigstoreError) else f"{type(e).__name__}: {e}") from e

    # verify_dsse() checks the signature only, the payload is up to the caller
    if payload_type != _INTOTO_PAYLOAD_TYPE:
        raise AttestationError(f"Unexpected payload type: {payload_type}")
    try:
        statement = json.loads(payload)
    except ValueError as e:
        raise AttestationError(f"The attestation's statement is not JSON: {e}") from e
    if not isinstance(statement, dict) or statement.get("_type") != _INTOTO_STATEMENT_TYPE:
        raise AttestationError("The attestation is not an in-toto statement")
    if statement.get("predicateType") != _SLSA_PROVENANCE:
        raise AttestationError(f"The attestation is not a build provenance statement ({statement.get('predicateType')})")

    # The name is checked too, so that an attested package can't be passed off as
    # another one of the same release (e.g. the uninstaller as the installer).
    if _subject_digest(statement, asset_name) != sha256.lower():
        raise AttestationError(f"The attestation doesn't cover {asset_name} with SHA256 {sha256}")


def _subject_digest(statement: dict, asset_name: str) -> Optional[str]:
    """
    SHA256 the statement names for a subject, lowercase hex
    """
    subjects = statement.get("subject")
    if not isinstance(subjects, list):
        return None
    for subject in subjects:
        if not isinstance(subject, dict) or subject.get("name") != asset_name:
            continue
        digest = subject.get("digest")
        if isinstance(digest, dict) and isinstance(digest.get("sha256"), str):
            return digest["sha256"].lower()
    return None
