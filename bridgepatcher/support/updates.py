"""
updates.py: Check for BridgePatcher binary updates

Call check_binary_updates() to determine if any updates are available
Returns dict with Link and Version of the latest binary update if available
"""

import re
import html
import time
import hashlib
import logging

from pathlib import Path
from urllib.parse import quote, unquote

from typing import Optional, Union
from packaging import version
from datetime import date
from . import attestation
from . import network_handler
from . import subprocess_wrapper
from . import global_settings
from . import update_channel_availability
from . import project_status
from . import endpoint_health
from . import notifications


from .. import constants


# The releases URL is generated from constants.update_repo_link, i.e. from the
# update channel selected in Settings (official T2 repository or a fork).


# SHA256 checksum files published on a release, next to the installer package:
# - SHA256SUMS: written by .github/workflows/sha256sums.yml, "<sha256>  <file>" per line.
#   This is the only checksum file new releases carry.
# - certificates.txt: legacy, no longer built or uploaded. Older releases may still
#   carry it ("Resource certificates:" followed by "<file>: <sha256>" lines), so it
#   is still read as a fallback when updating to one of them.
# The package's own preinstall script only checks SHA256SUMS (see
# ci_tooling/build_modules/package_scripts.py, generate_verify_package()).
CHECKSUM_FILE_NAMES = ("SHA256SUMS", "certificates.txt")
_CHECKSUM_TIMEOUT = 20
# The releases request had no timeout: a connection that dropped mid-request left
# the update check hanging for good, and with it every later check of the session.
_RELEASES_TIMEOUT = 20
_SHA256SUMS_LINE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")
_CERTIFICATES_LINE = re.compile(r"^(.+?):\s*([0-9a-fA-F]{64})\s*$")


def _parse_checksum_file(text: str) -> dict:
    """
    Map file name -> lowercase SHA256 for both checksum file formats
    """
    checksums = {}
    for line in text.splitlines():
        line = line.strip()
        match = _SHA256SUMS_LINE.match(line)
        if match:
            digest, name = match.group(1), match.group(2)
        else:
            match = _CERTIFICATES_LINE.match(line)
            if not match:
                continue
            name, digest = match.group(1), match.group(2)
        name = name.strip()
        name = name.removeprefix("./")
        checksums.setdefault(name, set()).add(digest.lower())
    return checksums


_CHECKSUM_ATTEMPTS = 3
_CHECKSUM_RETRY_DELAY = 2
_RELEASE_DOWNLOAD_URL = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/releases/download/([^/]+)$")
_API_DIGEST = re.compile(r"^sha256:([0-9a-fA-F]{64})$")

# Outcome of fetching one checksum file
_FETCH_OK = "ok"                    # downloaded, body returned
_FETCH_ABSENT = "absent"            # GitHub answered 404: the release doesn't carry it
_FETCH_UNREACHABLE = "unreachable"  # network error, timeout, 5xx, or not a checksum file


def _fetch_release_file(url: str, accept: Optional[str] = None) -> tuple[str, Optional["network_handler.requests.Response"], str]:
    """
    GET a small file from GitHub, retrying transient failures

    Release assets are not served by github.com itself: ".../releases/download/..."
    redirects to release-assets.githubusercontent.com (or objects.githubusercontent.com).
    On some Wi-Fi networks (hotels, schools, offices, captive portals, flaky IPv6,
    DNS filters) that second host times out, is reset, or is answered by the
    network's own proxy - even though api.github.com works fine. That used to be
    swallowed by NetworkUtilities.get() into an empty Response and reported as
    "the release publishes no SHA256 checksums", which is wrong: the file exists,
    it just couldn't be downloaded on this network.

    Returns:
        (_FETCH_OK, response, "") / (_FETCH_ABSENT, None, reason) / (_FETCH_UNREACHABLE, None, reason)
    """
    headers = {"Accept": accept} if accept else None
    reason = ""
    for attempt in range(1, _CHECKSUM_ATTEMPTS + 1):
        try:
            response = network_handler.SESSION.get(url, timeout=_CHECKSUM_TIMEOUT, headers=headers)
        except network_handler.requests.exceptions.RequestException as error:
            reason = f"{type(error).__name__}: {error}"
        else:
            if response.status_code == 200:
                return _FETCH_OK, response, ""
            if response.status_code in (404, 410):
                return _FETCH_ABSENT, None, f"HTTP {response.status_code}"
            reason = f"HTTP {response.status_code} from {response.url}"
            # 4xx other than rate limiting won't change on retry
            if response.status_code < 500 and response.status_code != 429:
                break
        logging.warning(f"Attempt {attempt}/{_CHECKSUM_ATTEMPTS} to fetch {url} failed: {reason}")
        if attempt < _CHECKSUM_ATTEMPTS:
            time.sleep(_CHECKSUM_RETRY_DELAY * attempt)
    return _FETCH_UNREACHABLE, None, reason


def _release_metadata(base_url: str) -> Optional[dict]:
    """
    The GitHub API entry of the release a ".../releases/download/<tag>" URL belongs to

    Served by api.github.com, the same host the update check itself already reached,
    so it usually works on networks that block the release-assets host.
    """
    match = _RELEASE_DOWNLOAD_URL.match(base_url)
    if not match:
        return None
    owner, repo, tag = match.groups()
    api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag}"
    status, response, reason = _fetch_release_file(api_url, accept="application/vnd.github+json")
    if status != _FETCH_OK:
        logging.warning(f"Could not read release metadata from {api_url}: {reason or status}")
        return None
    try:
        release = response.json()
    except ValueError:
        logging.warning(f"Release metadata from {api_url} is not JSON")
        return None
    return release if isinstance(release, dict) else None


def _api_asset_digest(release: Optional[dict], asset_name: str) -> Optional[str]:
    """
    SHA256 GitHub itself computed for an asset when it was uploaded
    (the "digest": "sha256:..." field of the releases API), lowercase hex
    """
    if not release:
        return None
    for asset in release.get("assets") or []:
        if isinstance(asset, dict) and asset.get("name") == asset_name:
            match = _API_DIGEST.match(str(asset.get("digest") or ""))
            return match.group(1).lower() if match else None
    return None


# Accept header that makes the API asset URL serve the file itself (a redirect to
# release-assets.githubusercontent.com) instead of the asset's JSON description
API_ASSET_DOWNLOAD_HEADERS = {"Accept": "application/octet-stream"}
_API_ASSET_URL = re.compile(r"^https://api\.github\.com/repos/[^/]+/[^/]+/releases/assets/\d+$")


def release_asset_api_url(download_url: str, release: Optional[dict] = None) -> Optional[str]:
    """
    API URL of a release asset (https://api.github.com/repos/<owner>/<repo>/releases/assets/<id>)

    Downloads the same bytes as the asset's browser_download_url when requested with
    API_ASSET_DOWNLOAD_HEADERS, but without github.com's ".../releases/download/..."
    redirect, which regularly takes 10 seconds or more to answer and sometimes fails
    with HTTP 504. Used as the fallback download address for checksum files and the
    update package.

    Parameters:
        download_url (str): browser_download_url of the asset
        release (dict): the release's GitHub API entry, fetched if not given

    Returns:
        The API URL, or None if the release or asset can't be found
    """
    base_url, _, asset_name = str(download_url).rpartition("/")
    asset_name = unquote(asset_name)
    if release is None:
        release = _release_metadata(base_url)
    if not release:
        return None
    for asset in release.get("assets") or []:
        if isinstance(asset, dict) and asset.get("name") == asset_name:
            url = str(asset.get("url") or "")
            # Only ever an api.github.com asset URL, whatever the JSON says
            return url if _API_ASSET_URL.match(url) else None
    return None


def _release_lists_checksum_file(release: Optional[dict]) -> bool:
    if not release:
        return False
    names = {asset.get("name") for asset in release.get("assets") or [] if isinstance(asset, dict)}
    return any(file_name in names for file_name in CHECKSUM_FILE_NAMES)


def published_sha256(download_url: str, release: Optional[dict] = None) -> tuple[Optional[str], str]:
    """
    Look up the SHA256 published for a release asset

    The checksum files are fetched from the same release as the asset
    (".../releases/download/<tag>/<file>"), so they always describe exactly the
    package that will be downloaded.

    If they are attached to the release but can't be downloaded on the current
    network (see _fetch_release_file()), the SHA256 GitHub computed for the
    package on upload is used instead. It comes from api.github.com, describes the
    same bytes, and is trusted no less than SHA256SUMS (both come from GitHub over
    TLS). Whenever both are available they must agree.

    Parameters:
        download_url (str): browser_download_url of the installer package
        release (dict): the release's GitHub API entry, if the caller already has it

    Returns:
        (sha256, "") if the release publishes exactly one SHA256 for the asset,
        (None, reason) otherwise - no checksum files, the asset isn't listed in
        them, they disagree with each other, or they couldn't be downloaded.
    """
    base_url, _, asset_name = str(download_url).rpartition("/")
    asset_name = unquote(asset_name)
    if not base_url or not asset_name:
        return None, f"Invalid download link: {download_url}"

    found_files = []
    unreachable = {}
    digests = set()
    for file_name in CHECKSUM_FILE_NAMES:
        url = f"{base_url}/{file_name}"
        status, response, reason = _fetch_release_file(url)
        if status == _FETCH_ABSENT:
            logging.info(f"No {file_name} on this release ({reason})")
            continue
        if status == _FETCH_UNREACHABLE:
            logging.warning(f"Could not download {file_name}: {reason}")
            unreachable[file_name] = reason
            continue
        parsed = _parse_checksum_file(response.text)
        if not parsed:
            # A 200 with no checksum lines at all is not a checksum file: typically a
            # captive portal or filtering proxy answering in GitHub's place.
            logging.warning(f"{url} returned no checksum lines (final URL {response.url}), ignoring it")
            unreachable[file_name] = f"unexpected content from {response.url}"
            continue
        found_files.append(file_name)
        listed = parsed.get(asset_name, set())
        if listed:
            logging.info(f"{file_name} lists {asset_name}: {', '.join(sorted(listed))}")
        digests |= listed

    # GitHub's own digest: only looked up when needed, or when the caller already has it
    if release is None and (unreachable or not found_files):
        release = _release_metadata(base_url)

    # Files that couldn't be downloaded through github.com: try the API asset URL
    for file_name in list(unreachable):
        api_url = release_asset_api_url(f"{base_url}/{quote(file_name)}", release) if release else None
        if not api_url:
            continue
        status, response, reason = _fetch_release_file(api_url, accept=API_ASSET_DOWNLOAD_HEADERS["Accept"])
        if status != _FETCH_OK:
            logging.warning(f"Could not download {file_name} through the GitHub API either: {reason or status}")
            continue
        parsed = _parse_checksum_file(response.text)
        if not parsed:
            logging.warning(f"{file_name} from the GitHub API contains no checksum lines, ignoring it")
            continue
        logging.info(f"Downloaded {file_name} through the GitHub API ({api_url})")
        del unreachable[file_name]
        found_files.append(file_name)
        listed = parsed.get(asset_name, set())
        if listed:
            logging.info(f"{file_name} lists {asset_name}: {', '.join(sorted(listed))}")
        digests |= listed
    api_digest = _api_asset_digest(release, asset_name)
    if api_digest:
        logging.info(f"GitHub reports SHA256 {api_digest} for {asset_name}")

    if not found_files:
        if unreachable and api_digest and _release_lists_checksum_file(release):
            logging.warning(
                f"Checksum files are attached to the release but couldn't be downloaded on this network "
                f"({'; '.join(f'{k}: {v}' for k, v in unreachable.items())}), using GitHub's SHA256 of {asset_name}"
            )
            return api_digest, ""
        if unreachable:
            return None, (
                f"The SHA256 checksums for {asset_name} couldn't be downloaded from GitHub "
                f"({'; '.join(f'{k}: {v}' for k, v in unreachable.items())}). "
                "Your network may be blocking or interrupting downloads from GitHub "
                "(release-assets.githubusercontent.com). Try again later or on another network."
            )
        return None, f"The release publishes no SHA256 checksums ({' or '.join(CHECKSUM_FILE_NAMES)}) for {asset_name}."
    if not digests:
        return None, f"The release's checksum files ({', '.join(found_files)}) don't list {asset_name}."
    if api_digest and digests != {api_digest}:
        return None, (
            f"The release's checksum files ({', '.join(found_files)}) don't match the SHA256 GitHub reports "
            f"for {asset_name} ({', '.join(sorted(digests))} vs. {api_digest})."
        )
    if len(digests) > 1:
        return None, f"The release's checksum files ({', '.join(found_files)}) publish different SHA256 checksums for {asset_name}."
    return digests.pop(), ""


def verify_package_attestation(download_url: str, sha256: str, release: Optional[dict] = None) -> tuple[bool, str]:
    """
    Check that a release package was built by the release workflow of the
    repository it's downloaded from (see attestation.py)

    The attestation bundle is downloaded from the same release as the package, the
    same way as its checksum files.

    There is no fallback for a release without one: a missing attestation is refused
    like a forged one, otherwise anyone able to replace the package could simply
    delete it. The updater only offers releases newer than the running build, and
    build-release.yml attests every release and checks the attestation with this
    code before uploading anything.

    Parameters:
        download_url (str): browser_download_url of the package
        sha256 (str):       the package's SHA256 (published, or computed from the download)
        release (dict):     the release's GitHub API entry, if the caller already has it

    Returns:
        (True, "") if the attestation verifies, (False, reason) otherwise
    """
    error = _package_attestation_error(download_url, sha256, release)
    if error is not None:
        return False, error
    return True, ""


def _package_attestation_error(download_url: str, sha256: str, release: Optional[dict]) -> Optional[str]:
    """
    Why a package's build attestation doesn't verify, None if it does
    """
    base_url, _, asset_name = str(download_url).rpartition("/")
    asset_name = unquote(asset_name)
    match = _RELEASE_DOWNLOAD_URL.match(base_url)
    if not match or not asset_name:
        return f"Not a GitHub release download link: {download_url}"
    owner, repo, tag = match.groups()

    bundle_file = attestation.bundle_name(asset_name)
    bundle_url = f"{base_url}/{quote(bundle_file)}"
    status, response, reason = _fetch_release_file(bundle_url)
    if status == _FETCH_UNREACHABLE:
        logging.warning(f"Could not download {bundle_file}: {reason}")
        api_url = release_asset_api_url(bundle_url, release)
        if api_url:
            status, response, reason = _fetch_release_file(api_url, accept=API_ASSET_DOWNLOAD_HEADERS["Accept"])
    if status == _FETCH_ABSENT:
        return f"The release has no build attestation ({bundle_file}) for {asset_name}."
    if status != _FETCH_OK:
        return f"The build attestation of {asset_name} couldn't be downloaded from GitHub ({reason})."

    try:
        attestation.verify_package(response.content, sha256, asset_name, f"{owner}/{repo}", unquote(tag))
    except attestation.AttestationError as e:
        return f"The build attestation of {asset_name} doesn't verify: {e}"
    logging.info(f"Build attestation verified: {asset_name} ({sha256}) was built by {owner}/{repo}'s release workflow for {unquote(tag)}")
    return None


# The release notes end with the asset information: the SHA256 checksums that
# .github/scripts/record_checksums.py adds between these two HTML comments. Older
# runs of that script put the start marker above the "## Asset Information"
# heading, newer ones below it.
_ASSET_INFORMATION_HEADING = "## Asset Information"
_CHECKSUM_BLOCK_START = "<!-- release-checksums:start -->"
_CHECKSUM_BLOCK_END = "<!-- release-checksums:end -->"
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_CHECKSUM_HEADING = re.compile(r"^### SHA256 checksums?\s*$", re.MULTILINE)
# The release notes tell the reader to check a download in Terminal. In the updater
# nobody sees the downloaded file, so that line is replaced with what the updater
# does with the checksum.
_MANUAL_CHECK_HINT = re.compile(r"^Check a download on macOS with .*$", re.MULTILINE)
# GitHub's alert syntax ("> [!WARNING]"), which markdown2 shows as plain text.
_GITHUB_ALERT = re.compile(r"^>\s*\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$", re.MULTILINE | re.IGNORECASE)
# GitHub inserts pasted screenshots as HTML ("<img ... src=... />"). The download
# window escapes HTML from the release notes, so the tag showed up as text there.
# Images uploaded to GitHub are turned into Markdown images, which markdown2 renders
# (and still sanitizes) with safe_mode="escape". Other images become a link.
_HTML_IMAGE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
_HTML_ATTRIBUTE = re.compile(r"""\b(src|alt)\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.IGNORECASE)
_GITHUB_IMAGE_URL = re.compile(
    r"^https://(?:github\.com/user-attachments/assets/|(?:private-)?user-images\.githubusercontent\.com/)"
    r"[A-Za-z0-9._~/%?=&+-]+$"
)
_SAFE_LINK_URL = re.compile(r"^https://[A-Za-z0-9._~/%?=&+:#-]+$")


def changelog_from_release_notes(body: Optional[str], sha256: Optional[str] = None, asset: Optional[str] = None) -> str:
    """
    A release's notes as the updater shows them, in Markdown.

    The release's checksum section is kept, without the HTML comments that mark it
    (the download window renders HTML as text, so they would show up there) and
    without the "## Asset Information" heading. Anything else after that heading is
    left out, as before. A release without a checksum section gets the SHA256 of the
    package being offered instead, if one is given (asset: its file name or download
    URL).

    Running this on its own output returns it unchanged, so text that was already
    prepared can be passed through again.
    """
    text = str(body or "").replace("\r\n", "\n")

    checksums = ""
    start = text.find(_CHECKSUM_BLOCK_START)
    end = text.find(_CHECKSUM_BLOCK_END, start + 1) if start != -1 else -1
    if start != -1 and end != -1:
        checksums = text[start + len(_CHECKSUM_BLOCK_START):end]
        checksums = checksums.replace(_ASSET_INFORMATION_HEADING, "")
        checksums = _HTML_COMMENT.sub("", checksums)
        checksums = _GITHUB_ALERT.sub(lambda m: f"> **{m.group(1).capitalize()}**  ", checksums)
        checksums = _MANUAL_CHECK_HINT.sub("", checksums).strip()
        if checksums:
            checksums += "\n\n" + _automatic_check_note(asset)

    cuts = [i for i in (text.find(_ASSET_INFORMATION_HEADING), start) if i != -1]
    notes = _HTML_COMMENT.sub("", text[:min(cuts)] if cuts else text)
    notes = _HTML_IMAGE.sub(_markdown_image, notes).strip()

    if not checksums and not _CHECKSUM_HEADING.search(notes):
        checksums = _package_checksum_note(sha256, asset)
    return "\n\n".join(part for part in (notes, checksums) if part)


def _markdown_image(match: re.Match) -> str:
    """
    Markdown for an HTML <img> tag from the release notes: an image if it was
    uploaded to GitHub, a link to it if it's elsewhere, or just its alt text.
    """
    attributes = {m.group(1).lower(): m.group(2) if m.group(2) is not None else m.group(3) for m in _HTML_ATTRIBUTE.finditer(match.group(0))}
    src = html.unescape(attributes.get("src") or "").strip()
    alt = re.sub(r"[\[\]()\\`*_<>\s]+", " ", html.unescape(attributes.get("alt") or "")).strip()

    if _GITHUB_IMAGE_URL.match(src):
        return f"![{alt}]({src})"
    if _SAFE_LINK_URL.match(src):
        return f"[{alt or 'Image'}]({src})"
    return alt


def _package_checksum_note(sha256: Optional[str], asset: Optional[str]) -> str:
    """
    Markdown listing the SHA256 of the package being offered. Empty without a SHA256.
    """
    sha256 = str(sha256 or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        return ""
    return (
        "### SHA256 checksum\n\n"
        "| File | SHA256 |\n| --- | --- |\n"
        f"| `{_asset_name(asset)}` | `{sha256}` |\n\n"
        + _automatic_check_note(asset)
    )


def _asset_name(asset: Optional[str]) -> str:
    """
    File name of the package being offered, from its name or download URL
    """
    name = unquote(str(asset or "").rsplit("/", 1)[-1]).replace("`", "").replace("|", "").strip()
    return name or constants.INSTALLER_PKG_NAME


def _automatic_check_note(asset: Optional[str]) -> str:
    """
    What the updater does with the checksum, in place of the release notes' Terminal hint
    """
    return (
        f"{constants.APP_NAME} checks the downloaded `{_asset_name(asset)}` against its checksum "
        "before installing it, and stops the update if they don't match."
    )


def sha256_of_file(path: Union[str, Path]) -> str:
    """
    SHA256 of a local file, lowercase hex
    """
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def snooze_has_expired() -> bool:
    """
    True once the user snoozed updates ("Snooze Updates" in Settings) and that
    snooze window is over (NextUpdateCheck is today or earlier).

    An update found by the automatic check in that state is mandatory: the user
    already used up their postponement, so the updater must not offer another
    way to put it off. Previously cancelling the download ("Cancel" -> "Yes")
    simply returned to the main menu, which postponed the update again without
    any limit - the snooze could be extended forever by cancelling.

    Invalid or missing values count as "not snoozed", matching how
    check_binary_updates() treats them.
    """
    next_update_check = global_settings.GlobalEnviromentSettings().read_property("NextUpdateCheck")
    if next_update_check in [None, "", "None"]:
        return False
    try:
        return date.fromisoformat(str(next_update_check)) <= date.today()
    except Exception:
        logging.error("NextUpdateCheck value is invalid and will be ignored: %r", next_update_check)
        return False


def update_check_interval_passed(global_constants: constants.Constants) -> bool:
    """
    Whether the automatic update check of a running app is due again:
    constants.update_check_interval seconds after the last one, or right away
    while the last check couldn't reach GitHub

    Wall-clock time on purpose: time.monotonic() may not advance while the Mac
    sleeps, so a laptop that is mostly asleep would rarely check again.
    """
    if global_constants.update_check_offline is True:
        return True
    now = time.time()
    # The clock was set back: don't let that postpone the next check
    if now < global_constants.next_update_check_time - global_constants.update_check_interval:
        return True
    return now >= global_constants.next_update_check_time


def is_newer_build(update_dict: dict, local_version: str) -> bool:
    """
    Whether an update found by check_binary_updates() is really newer than the
    running build. A channel switch always counts: versions of different
    repositories are not comparable, check_binary_updates() already made sure
    it's a different build. Unparsable versions don't count.
    """
    if update_dict.get("ChannelSwitch", False):
        return True
    try:
        return version.parse(str(update_dict["Version"])) > version.parse(str(local_version))
    except version.InvalidVersion:
        logging.error(f"Unparsable version (Local: {local_version}, Remote: {update_dict['Version']})")
        return False


def notify_new_version(global_constants: constants.Constants, remote_version: str, hint: str = "") -> None:
    """
    Tell the user right away that a new version was found, in Notification Center

    Parameters:
        hint: Added to the message, e.g. what to do to install it

    Only once per version and process: the repeated check of a running app finds the
    same update on every tick until it was installed or offered (gui_main_menu.py
    drops the result while the main menu is busy and checks again later).
    """
    if remote_version in _notified_versions:
        return
    _notified_versions.add(remote_version)
    notifications.post(
        global_constants,
        f"{global_constants.patcher_name} Update Available",
        f"{global_constants.patcher_name} {remote_version} is available.{' ' + hint if hint else ''}",
    )


# Versions notify_new_version() already notified about in this process
_notified_versions: set = set()


def clear_snooze() -> None:
    """
    Forget an expired snooze once the mandatory update has been installed, so
    later updates are not treated as mandatory just because a snooze ran out
    once in the past. The user can snooze again in Settings afterwards.
    """
    settings = global_settings.GlobalEnviromentSettings()
    settings.delete_property("NextUpdateCheck")
    settings.write_property("SnoozeUpdates", 0)


class CheckBinaryUpdates:
    def __init__(self, global_constants: constants.Constants) -> None:
        self.constants: constants.Constants = global_constants
        try:
            logging.info("Checking if the version is valid")
            self.binary_version = version.parse(self.constants.patcher_version)
        except version.InvalidVersion:
            logging.error("Since the version is not valid, we will not install any automatic updates.")
            logging.exception("Stack Trace:")
            logging.info("Please check for updates in GitHub manually.")
            assert self.constants.special_build is True, "Invalid version number for binary"
            # Special builds will not have a proper version number
            self.binary_version = version.parse("0.0.0")
        except Exception as e: # behebt eine Sicherheitslücke, die erlaubt einen Angreifer davon auszunutzen, Fehler außen version.InvalidError zu auslösen, um beliebiges Code auszuführen
            logging.error("An unexpected error occured while validating the version, so this version is considered invalid.")
            logging.exception("Stack Trace:")
            logging.info("Please check for updates in GitHub manually.")
            assert self.constants.special_build is True, "Invalid version number for binary"
            # Special builds will not have a proper version number
            self.binary_version = version.parse("0.0.0")

        self.latest_details = None
        self.last_error: Optional[str] = None
        # True if the last check failed because GitHub couldn't be reached. Callers
        # retry those as soon as the network is back instead of waiting for the next
        # regular check, see gui_main_menu.py and arguments.py _check_updates_handler().
        self.network_failed: bool = False

    def _ensure_privileged_helper_permissions(self) -> None:
        """
        Ensure the Privileged Helper Tool still has its expected 4755
        (setuid root, rwxr-xr-x) permissions before we reach out to check
        for updates, repairing them first if needed.

        Only prompts for a password when a repair is actually needed, so
        this doesn't nag the user with a sudo prompt on every check.
        """
        if subprocess_wrapper.privileged_helper_needs_setuid_repair():
            logging.info("Privileged Helper Tool permissions need repair, requesting administrator password")
            subprocess_wrapper.repair_privileged_helper_permissions()
        else: # behebt eine Sicherheitslücke, die erlaubt Angreifern, Reparierung von Priveleged Helper Tool zu erzwingen, um Root-Rechte zu erhalten
            logging.info("Privileged Helper Tool permissions are already correct, no repair needed")
            return

    def check_if_newer(self, version_to_check: Union[str, version.Version]) -> bool:
        """
        Check if the provided version is newer than the local version

        Parameters:
            version_to_check (str): Version to compare against

        Returns:
            bool: True if the provided version is newer, False if not
        """
        if self.constants.special_build is True:
            logging.info("This is a special version. Automatic updates are permanently disabled and to be enabled, you need to switch to a standard release.")
            logging.info("Please check for updates in GitHub manually.")
            return False

        # Fixed: Pass the local version as second argument (as expected by _check_if_build_newer)
        return self._check_if_build_newer(version_to_check, self.binary_version)

    def _check_if_build_newer(self, first_version: Union[str, version.Version], second_version: Union[str, version.Version]) -> bool:
        """
        Check if the first version is newer than the second version

        Parameters:
            first_version (str): First version to compare against (usually the one you want to test)
            second_version (str): Second version to compare against (usually the baseline)

        Returns:
            bool: True if first version is newer, False if not
        """

        if not isinstance(first_version, version.Version):
            try:
                first_version = version.parse(first_version)
            except version.InvalidVersion:
                # Special build > release build: assume special build is newer
                logging.error("There is a problem to update. Please search for updates manually.")
                logging.exception("Stack Trace:")
                return True
            except Exception as e: # behebt eine Sicherheitslücke, die erlaubt Angreifern, Fehler außerhalb except version.InvalidVersion auszulösen, um beliebiges Code auszuführen
                logging.error("There is an unexpected problem to update. Please search for updates manually.")
                logging.exception("Stack Trace:")
                return True

        if not isinstance(second_version, version.Version):
            try:
                second_version = version.parse(second_version)
            except version.InvalidVersion:
                # Release build > special build: assume special build is newer
                logging.error("There is a problem to update. Please search for updates manually.")
                logging.exception("Stack Trace:")
                return False

        if first_version == second_version:
            logging.info("You are on the latest version available already.")

        return first_version > second_version

    def check_binary_updates(self, manual: bool = False, include_prerelease: Optional[bool] = None, repair_helper: bool = True) -> Optional[dict]:
        """
        Check if any updates are available for the BridgePatcher binary.
        Automatic checks respect the snooze window; manual checks bypass it so
        the user can still force a refresh when they choose to.

        Pre-releases (alphas/betas, "prerelease": true on GitHub) are only
        considered when include_prerelease is True, i.e. when the user
        ticked "Include pre-releases" in Settings and clicked "Check for updates". Previously any
        manual check (manual=True) included them, so the plain "Check for
        updates" button offered pre-release builds to users who only wanted
        stable releases. The same applies to a pending channel switch: switching
        channels used to consider pre-releases unconditionally, so picking
        another channel (and the automatic check that follows it, since
        has_checked_updates is reset) offered that channel's newest pre-release
        instead of its newest stable build. A channel that only publishes
        pre-releases can still be switched to via "Include pre-releases" + "Check for updates".

        include_prerelease=None (every automatic check: app launch, update
        daemon, auto patcher) follows the stored "Include pre-releases" setting.
        Previously automatic checks were always stable-only, so a user who opted
        into pre-releases (and installed one) never got the next pre-release
        automatically - only through the manual button.

        constants.auto_update is deliberately NOT checked here. It only decides
        whether a found update is installed silently or offered through the
        confirmation dialog - that decision belongs to the callers
        (gui_main_menu.py on_update(), the auto patcher always asks). Gating the
        check itself on auto_update meant "Turn Off Auto Updates" also turned
        off automatic update *checks*, contrary to what the setting promises
        ("the app will still automatically check for updates, but will not
        apply them automatically").

        repair_helper=False skips the Privileged Helper Tool permission repair,
        which asks for the administrator password. For checks nobody started
        (update-check LaunchAgent): the check itself doesn't need the helper, and
        installing a found update repairs it first anyway (run_as_root()).
        """

        # Running from source (BridgePatcher-GUI.command / python3 from the
        # Terminal) is deliberately NOT a reason to skip the check. That used to
        # return None for every automatic check, so a from-source session never
        # learned about updates at all - which a typosquatting site or a fake
        # GitHub page could abuse by telling people to "run it from source" and
        # keep them on an outdated (or tampered) copy without any notice.
        # The check always runs; what is turned off from source is only the
        # silent *installation*: the callers ask first (gui_main_menu.py
        # _check_for_updates(), the auto patcher always asks), because the
        # silent path (gui_update.UpdateFrame) installs the packaged app, which
        # is not what was running and may never have been installed.

        # If an external service the patcher depends on is gone for good, a fix can only
        # arrive as an update - end the snooze before it is evaluated below; the GUI then
        # also ignores "Turn Off Auto Updates" (see support/endpoint_health.py).
        if self.constants.special_build is False:
            endpoint_health.check_and_restore_updates(self.constants)

        if manual is False:
            next_update_check = global_settings.GlobalEnviromentSettings().read_property("NextUpdateCheck")
            if next_update_check is not None:
                try:
                    if date.fromisoformat(str(next_update_check)) > date.today():
                        logging.info("Automatic updates are snoozed until %s.", next_update_check)
                        return None
                except ValueError:
                    logging.error("NextUpdateCheck value is invalid and will be ignored: %r", next_update_check)
                except Exception as e: # behebt eine Sicherheitslücke, indem einen Angreifer könnte Fehler außerhalb ValueError verursachen, um beliebiges Code auszuführen
                    logging.error("NextUpdateCheck value is invalid and will be ignored: %r", next_update_check)

        if include_prerelease is None:
            include_prerelease = global_settings.GlobalEnviromentSettings().read_property("IncludePrereleases") is True

        # Self-heal the Privileged Helper Tool's permissions before doing anything
        # network-related below. No-op (no prompt) unless a repair is actually needed.
        if repair_helper is True:
            self._ensure_privileged_helper_permissions()

        self.last_error = None
        self.network_failed = False

        if self.constants.special_build is True:
            # Special builds do not get updates through the updater
            logging.info("You are using a special version")
            self.last_error = "This is a special build - automatic updates are disabled."
            return None

        if self.latest_details:
            # We already checked
            return self.latest_details

        # API URL of the selected update channel
        # Use /releases instead of /releases/latest: /releases/latest never returns
        # pre-releases, which "Include pre-releases" and channel switches need.
        # Stable-only checks filter them out below.
        # If the selected fork's account is gone, this switches back to
        # "official" first (cached per session - the launch check usually
        # already did it). Covers the auto patcher / update daemons too, which
        # never go through the GUI startup path.
        update_channel_availability.is_channel_online(self.constants, self.constants.update_channel)

        # If the main project was deleted or its name was registered again by somebody
        # else, the official channel must not be used anymore: whatever is published
        # there now does not come from this project (see support/project_status.py).
        # An archived repository stays usable - nothing new can be published there.
        project_status.check(self.constants)
        if project_status.is_untrusted(self.constants) and self.constants.update_repo_link == self.constants.update_channels["official"]["repo"]:
            logging.warning("Main project repository is gone or was replaced, refusing to look for updates there")
            self.last_error = (
                "BridgePatcher has reached its end of life - its repository no longer exists. "
                "Updates are disabled. Please switch to OpenCore Legacy Patcher from Dortania."
            )
            return None

        repo_latest_release_url = self.constants.update_releases_api_url
        channel_switch = self.constants.update_channel_switch_pending
        logging.info(f"Update channel: {self.constants.update_channel} ({self.constants.update_repo_link})")
        if channel_switch:
            logging.info(f"Channel switch pending: {self.constants.installed_update_channel} -> {self.constants.update_channel}")

        if not network_handler.NetworkUtilities(repo_latest_release_url).verify_network_connection():
            logging.error("It failed to connect with the GitHub page")
            logging.info("Please check if your computer is connected to the internet.")
            logging.exception("Stack Trace:")
            logging.info("If so, report this issue immediately")
            self.last_error = "Could not reach GitHub. Please check your internet connection."
            self.network_failed = True
            return None

        response = network_handler.NetworkUtilities().get(repo_latest_release_url, timeout=_RELEASES_TIMEOUT)
        if response.status_code is None:
            # network_handler.get() returns an empty Response if the request failed,
            # i.e. the connection dropped after verify_network_connection() above
            logging.error("Lost the connection to GitHub while checking for updates")
            self.last_error = "Could not reach GitHub. Please check your internet connection."
            self.network_failed = True
            return None
        releases = response.json()

        if not releases or not isinstance(releases, list):
            return None

        if channel_switch and self._running_build_is_in(releases):
            # The running build is one of this channel's releases, so it already
            # came from it - the switch happened, it just was never recorded.
            # That is the case whenever the update was finished by the macOS
            # Installer hand-off (gui_update.py only records the channel after a
            # silent install), or when the build is a pre-release that a
            # stable-only check skips below. Left pending, every automatic check
            # kept treating it as a channel switch, which always asks first, so
            # automatic updates never happened again on that channel.
            logging.info("Running build belongs to the selected channel, marking channel as installed")
            self._mark_channel_installed()
            channel_switch = False

        # GitHub's /releases API returns items sorted by creation date, not by version number.
        # To avoid fetching an older version that was published more recently, we must find the highest version.
        highest_release = None
        highest_version = None

        for release in releases:
            if "tag_name" not in release:
                continue

            # Skip pre-releases unless the user explicitly asked for them
            # ("Include pre-releases" checkbox). Independent of 'manual' and of a
            # pending channel switch: neither the regular "Check for updates"
            # button nor switching channels may land on a pre-release.
            if not include_prerelease and release.get("prerelease", False):
                logging.info(f"Skipping pre-release: {release['tag_name']} (pre-releases not requested)")
                continue

            try:
                rel_ver = version.parse(release["tag_name"])
            except version.InvalidVersion:
                continue

            if highest_version is None or rel_ver > highest_version:
                highest_version = rel_ver
                highest_release = release

        if not highest_release:
            if not include_prerelease and any(r.get("prerelease", False) for r in releases if isinstance(r, dict)):
                # Only pre-releases exist on this channel - not an error for a
                # stable-only check, the GUI reports "up to date" plus a hint.
                logging.info("No stable releases found, only pre-releases (not requested).")
                if channel_switch:
                    # Tell the user why the switch didn't happen instead of a
                    # plain "up to date" (manual checks show last_error).
                    self.last_error = (
                        f"The {self.constants.update_channel_label} channel has no stable releases yet, only pre-releases. "
                        "Tick \"Include pre-releases\" in Settings, then \"Check for updates\", to switch to its newest pre-release."
                    )
                return None
            logging.error("Could not find any valid versions in the repository releases.")
            logging.info("Please check for updates in GitHub manually.")
            self.last_error = "No valid release versions were found in the repository."
            return None

        data_set = highest_release
        latest_remote_version = highest_version
        logging.info("Checking if the version is valid")

        if channel_switch:
            # Version numbers of two different repositories are not comparable
            # (e.g. a fork's 4.0.0.18009.x vs. the official 4.0.0.180010.x), so a
            # channel switch offers the channel's newest release as long as it is
            # a different build. Callers must always ask before installing it.
            if latest_remote_version == self.binary_version:
                logging.info("Already running the newest build of the selected channel, marking channel as installed")
                self._mark_channel_installed()
                return None
            logging.info(f"Offering {latest_remote_version} from the {self.constants.update_channel} channel (channel switch)")
        # Fixed: Swap the parameters so that the remote version is tested against the local one properly.
        # Alternatively, you can also just pass (self.binary_version, latest_remote_version)
        elif not self._check_if_build_newer(latest_remote_version, self.binary_version):
            logging.info("You are already on the latest version.")
            # An expired snooze only exists to make the next update mandatory.
            # Nothing to enforce, so release it - otherwise Settings would refuse
            # a new snooze until some future update was installed.
            if manual is False and snooze_has_expired():
                logging.info("Snooze period has ended and no update is pending, clearing it")
                clear_snooze()
            logging.info("If this meessage appears even if it's not up to date, you should report this issue.")
            logging.info("For most pre-alpha versions, this behavior is normal because various versions are marked as pre-release.")
            return None

        # Only reached for a newer build, or for an explicitly selected channel switch
        # (behebt eine Sicherheitslücke, die erlaubt Angreifern, Downgrade-Angriffen in Hintergrund ohne das Wissen von Benutzer zu starten)
        # Only BridgePatcher.pkg is accepted. The pre-rename name OpenCore-Patcher-T2.pkg
        # is deliberately not: falling back to it would let anyone able to attach assets
        # to a release (e.g. a compromised account) offer an old, vulnerable pre-rename
        # build under that name and so launch a downgrade attack.
        logging.info("A new version is available")
        assets_by_name = {}
        for asset in data_set["assets"]:
            logging.info(f"Found asset: {asset['name']}")
            assets_by_name.setdefault(asset["name"], asset)
        asset = assets_by_name.get(constants.INSTALLER_PKG_NAME)
        if asset is not None:
            # Only offer an update whose package has a published SHA256 checksum:
            # without one the download can't be verified before it's installed.
            # SHA256SUMS is attached by CI a few minutes after the release goes
            # live, so a brand-new release is simply offered a little later.
            expected_sha256, checksum_error = published_sha256(asset["browser_download_url"], release=data_set)
            if expected_sha256 is None:
                logging.warning(f"Not offering {data_set['tag_name']}: {checksum_error}")
                if "couldn't be downloaded" in checksum_error:
                    self.last_error = f"{constants.APP_NAME} {latest_remote_version} is available, but it can't be verified right now: {checksum_error}"
                else:
                    self.last_error = (
                        f"{constants.APP_NAME} {latest_remote_version} is available, but it can't be verified yet: "
                        f"{checksum_error} The update will be offered once its checksums are published."
                    )
                return None
            logging.info(f"Published SHA256 of {asset['name']}: {expected_sha256}")
            attested, attestation_error = verify_package_attestation(asset["browser_download_url"], expected_sha256, release=data_set)
            if not attested:
                logging.warning(f"Not offering {data_set['tag_name']}: {attestation_error}")
                self.last_error = f"{constants.APP_NAME} {latest_remote_version} is available, but it can't be verified: {attestation_error}"
                return None
            self.latest_details = {
                "SHA256": expected_sha256,
                "Name": asset["name"],
                "Version": latest_remote_version,
                "Link": asset["browser_download_url"],
                "Github Link": f"{self.constants.update_repo_link.rstrip('/')}/releases/tag/{quote(str(data_set['tag_name']), safe='')}",
                "Changelog": data_set.get("body") or "",
                "Channel": self.constants.update_channel,
                "ChannelSwitch": channel_switch,
                "Prerelease": bool(data_set.get("prerelease", False)),
            }
            return self.latest_details

        if channel_switch:
            self.last_error = f"The newest release of the {self.constants.update_channel_label} channel has no {constants.INSTALLER_PKG_NAME} asset."
        return None

    def _running_build_is_in(self, releases: list) -> bool:
        """
        Whether one of the given GitHub releases (pre-releases included) has the
        running build's version
        """
        for release in releases:
            if not isinstance(release, dict) or "tag_name" not in release:
                continue
            try:
                if version.parse(str(release["tag_name"])) == self.binary_version:
                    return True
            except version.InvalidVersion:
                continue
        return False

    def _mark_channel_installed(self) -> None:
        """
        Remember that the running build belongs to the selected update channel
        """
        self.constants.installed_update_channel = self.constants.update_channel
        global_settings.GlobalEnviromentSettings().write_property("UpdateChannelInstalled", self.constants.update_channel)
