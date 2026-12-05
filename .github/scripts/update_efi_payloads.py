#!/usr/bin/env python3
"""
Keep the SSDTs in payloads/ACPI and the UEFI drivers in payloads/Drivers up to date.

None of these files has a version of its own, so each one is compared byte for
byte with the copy in the project it comes from (SOURCES below):
  Dortania       dortania/OpenCore-Legacy-Patcher, payloads/ACPI and payloads/Drivers
                 on its default branch (SSDTs and their .dsl sources, GOPs, ...)
  OcBinaryData   acidanthera/OcBinaryData, Drivers on master (ExFatDxeLegacy,
                 apfs_aligned)
  OpenCorePkg    the RELEASE zip of the acidanthera/OpenCorePkg release that
                 constants.py ships (opencore_version_non_t2), so these drivers
                 always match the shipped OpenCore (NvmExpressDxe, XhciDxe).
                 If constants.py ships a version newer than acidanthera's latest
                 release (a nightly build), there is no release to compare with
                 yet: these files are skipped with a note until that version is
                 released. A version that is not newer but has no release is
                 still reported as an error.

Git sources are read with git (sparse, blobless clone), so every file is checked
against the commit it comes from. The OpenCorePkg zip is only used when its SHA-256
matches the digest GitHub publishes for the release asset; it is read in memory
and never extracted.

A file is only replaced when:
  - the upstream copy differs from ours,
  - it passes a format check (.efi: x64 PE image of an EFI application or driver,
    .aml: SSDT/DSDT table with a matching length, .dsl: UTF-8 text), and
  - upstream changed it after we last did. If our copy was changed later (e.g. we
    took a newer driver from somewhere else), it is kept and reported instead,
    so a sync never downgrades a file.

Only files listed in SOURCES are touched; nothing is added or removed. Files
upstream added to these folders and files of ours that aren't in SOURCES are
reported, so a maintainer can decide what to do with them.

Only the Python standard library and /usr/bin/git are used.

  update_efi_payloads.py               update the files in place
  update_efi_payloads.py --check       only report, exit 1 if something is out of date
  update_efi_payloads.py --summary F   also write a Markdown summary to F
  update_efi_payloads.py --force       also replace files we changed after upstream

Set ROOT_DIR to update a checkout other than the one this script is in. Set
GITHUB_TOKEN (read-only is enough) to raise GitHub's API rate limit, and
GITHUB_REPOSITORY / BRIDGEPATCHER_BRANCH to look up our own history somewhere
else than bridgepatcher/BridgePatcher on main.
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

# Run with python3 -I, which leaves this folder off sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from user_agent import user_agent

# The repository to update: ROOT_DIR, or the checkout this script lives in
ROOT = Path(os.environ.get("ROOT_DIR") or Path(__file__).resolve().parents[2]).resolve()
OUR_REPO = os.environ.get("GITHUB_REPOSITORY") or "bridgepatcher/BridgePatcher"
OUR_BRANCH = os.environ.get("BRIDGEPATCHER_BRANCH") or "main"

GIT = "/usr/bin/git"
REQUEST_TIMEOUT = 60
CONSTANTS_FILE = "bridgepatcher/constants.py"
OPENCORE_VERSION_RE = re.compile(r'opencore_version_non_t2\s*:\s*str\s*=\s*"(\d+\.\d+\.\d+)"')
RELEASE_TAG_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")

# Where every tracked file comes from.
#   type "git":     repo, branch (None = default branch), dir = folder in that repo
#   type "opencore": entry inside OpenCore-<version>-RELEASE.zip
# "watch" folders (same layout as ours) are compared as a whole to report files
# upstream added that we don't have.
SOURCES = {
    "Dortania": {
        "type":   "git",
        "repo":   "dortania/OpenCore-Legacy-Patcher",
        "branch": None,
        "files": {
            "payloads/ACPI/SSDT-CPBG.aml":        "payloads/ACPI/SSDT-CPBG.aml",
            "payloads/ACPI/SSDT-DGPU.aml":        "payloads/ACPI/SSDT-DGPU.aml",
            "payloads/ACPI/SSDT-PCI.aml":         "payloads/ACPI/SSDT-PCI.aml",
            "payloads/ACPI/Source/SSDT-CPBG.dsl": "payloads/ACPI/Source/SSDT-CPBG.dsl",
            "payloads/ACPI/Source/SSDT-DGPU.dsl": "payloads/ACPI/Source/SSDT-DGPU.dsl",
            "payloads/ACPI/Source/SSDT-PCI.dsl":  "payloads/ACPI/Source/SSDT-PCI.dsl",
            "payloads/Drivers/AMDGOP.efi":          "payloads/Drivers/AMDGOP.efi",
            "payloads/Drivers/NVGOP_GK.efi":        "payloads/Drivers/NVGOP_GK.efi",
            "payloads/Drivers/UsbBusDxe.efi":       "payloads/Drivers/UsbBusDxe.efi",
            "payloads/Drivers/FixPCIeLinkRate.efi": "payloads/Drivers/FixPCIeLinkRate.efi",
            "payloads/Drivers/diags.efi":           "payloads/Drivers/diags.efi",
        },
        "watch": ["payloads/ACPI", "payloads/Drivers"],
    },
    "OcBinaryData": {
        "type":   "git",
        "repo":   "acidanthera/OcBinaryData",
        "branch": "master",
        "files": {
            "payloads/Drivers/ExFatDxeLegacy.efi": "Drivers/ExFatDxeLegacy.efi",
            "payloads/Drivers/apfs_aligned.efi":   "Drivers/apfs_aligned.efi",
        },
        "watch": [],
    },
    "OpenCorePkg": {
        "type": "opencore",
        "repo": "acidanthera/OpenCorePkg",
        "files": {
            "payloads/Drivers/NvmExpressDxe.efi": "X64/EFI/OC/Drivers/NvmExpressDxe.efi",
            "payloads/Drivers/XhciDxe.efi":       "X64/EFI/OC/Drivers/XhciDxe.efi",
        },
        "watch": [],
    },
}

# Our folders that SOURCES has to cover completely
LOCAL_FOLDERS = ["payloads/ACPI", "payloads/Drivers"]
# Files in those folders that are fine to have no source (none yet)
LOCAL_IGNORED: set = set()

# PE machine type and EFI subsystems (application, boot service driver, runtime driver)
PE_MACHINE_X64 = 0x8664
EFI_SUBSYSTEMS = (0xA, 0xB, 0xC)


class UpdateError(Exception):
    pass


class NotReleasedError(UpdateError):
    # The shipped version is newer than upstream's latest release (a nightly build)
    pass


# What a source or file can fail with: our own checks, network/file errors (urllib's
# errors are OSErrors), unexpected API answers and broken zips
CHECK_ERRORS = (UpdateError, OSError, ValueError, KeyError, TypeError, struct.error, zipfile.BadZipFile)


def github_api(path: str):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": user_agent()}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"https://api.github.com/{path}", headers=headers)
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as r:
        return json.load(r)


def last_change_date(repo: str, path: str, ref: str | None) -> str | None:
    # ISO 8601 date of the last commit that touched path, or None if it never existed
    query = {"path": path, "per_page": "1"}
    if ref:
        query["sha"] = ref
    commits = github_api(f"repos/{repo}/commits?{urllib.parse.urlencode(query)}")
    if not commits:
        return None
    return commits[0]["commit"]["committer"]["date"]


def run_git(args: list, cwd: Path) -> str:
    result = subprocess.run([GIT, "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise UpdateError(f"git {' '.join(args[:2])} failed: {result.stderr.strip()}")
    return result.stdout


def check_payload(name: str, data: bytes) -> None:
    # Refuse anything that doesn't look like the kind of file it replaces
    suffix = PurePosixPath(name).suffix.lower()
    if suffix == ".efi":
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise UpdateError(f"{name}: not a PE image")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if pe + 0x60 > len(data) or data[pe:pe + 4] != b"PE\0\0":
            raise UpdateError(f"{name}: not a PE image")
        machine = struct.unpack_from("<H", data, pe + 4)[0]
        subsystem = struct.unpack_from("<H", data, pe + 0x5C)[0]
        if machine != PE_MACHINE_X64 or subsystem not in EFI_SUBSYSTEMS:
            raise UpdateError(f"{name}: not an x64 EFI image (machine {machine:#x}, subsystem {subsystem:#x})")
    elif suffix == ".aml":
        if len(data) < 36 or data[:4] not in (b"SSDT", b"DSDT"):
            raise UpdateError(f"{name}: not an ACPI SSDT/DSDT table")
        if struct.unpack_from("<I", data, 4)[0] != len(data):
            raise UpdateError(f"{name}: ACPI table length doesn't match the file size")
    elif suffix == ".dsl":
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise UpdateError(f"{name}: not UTF-8 text")
    else:
        raise UpdateError(f"{name}: unexpected file type")


class GitSource:
    def __init__(self, name: str, config: dict, work_dir: Path):
        self.name = name
        self.repo = config["repo"]
        self.dir = work_dir / name
        paths = sorted(set(config["files"].values()) | set(config["watch"]))
        url = f"https://github.com/{self.repo}.git"
        clone = ["clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout"]
        if config["branch"]:
            clone += ["--branch", config["branch"]]
        run_git([*clone, "--", url, str(self.dir)], work_dir)
        self.commit = run_git(["rev-parse", "HEAD"], self.dir).strip()
        # Modes and paths of everything we need, before any blob is downloaded
        listing = run_git(["ls-tree", "-r", "-z", "HEAD", "--", *paths], self.dir)
        self.modes = {}
        for entry in filter(None, listing.split("\0")):
            meta, path = entry.split("\t", 1)
            self.modes[path] = meta.split()[0]
        self.ref_label = f"[`{self.commit[:10]}`](https://github.com/{self.repo}/commit/{self.commit})"

    def read(self, path: str) -> bytes | None:
        mode = self.modes.get(path)
        if mode is None:
            return None
        # Regular files only: no symlinks or submodules
        if mode not in ("100644", "100755"):
            raise UpdateError(f"{self.repo}: {path} isn't a regular file (mode {mode})")
        result = subprocess.run([GIT, "-c", "core.hooksPath=/dev/null", "cat-file", "blob", f"HEAD:{path}"],
                                cwd=self.dir, capture_output=True, check=False)
        if result.returncode != 0:
            raise UpdateError(f"{self.repo}: can't read {path}: {result.stderr.decode(errors='replace').strip()}")
        return result.stdout

    def changed(self, path: str) -> str | None:
        return last_change_date(self.repo, path, self.commit)

    def listed(self, folder: str) -> set:
        return {p for p in self.modes if p.startswith(folder.rstrip("/") + "/")}


class OpenCoreSource:
    def __init__(self, name: str, config: dict, version: str):
        self.name = name
        self.repo = config["repo"]
        try:
            release = github_api(f"repos/{self.repo}/releases/tags/{version}")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            latest = github_api(f"repos/{self.repo}/releases/latest").get("tag_name") or ""
            if version_tuple(version) > version_tuple(latest):
                raise NotReleasedError(
                    f"BridgePatcher ships OpenCore {version}, which {self.repo} hasn't released yet "
                    f"(latest release: {latest}), so there is no release zip to compare with. "
                    f"These files are checked again once {version} is released."
                ) from e
            raise UpdateError(f"{self.repo} has no release {version} (latest release: {latest})") from e
        asset_name = f"OpenCore-{version}-RELEASE.zip"
        asset = next((a for a in release.get("assets", []) if a.get("name") == asset_name), None)
        if asset is None:
            raise UpdateError(f"{self.repo} release {version} has no {asset_name}")
        digest = asset.get("digest") or ""
        if not digest.startswith("sha256:"):
            raise UpdateError(f"{asset_name} has no SHA-256 digest on GitHub, can't verify the download")
        req = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": user_agent()})
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as r:
            content = r.read()
        if hashlib.sha256(content).hexdigest() != digest.removeprefix("sha256:").lower():
            raise UpdateError(f"SHA-256 of {asset_name} doesn't match the digest published on GitHub")
        self.zip = zipfile.ZipFile(io.BytesIO(content))
        self.published = release.get("published_at")
        self.ref_label = f"[{version}]({release.get('html_url', '')})"

    def read(self, path: str) -> bytes | None:
        try:
            info = self.zip.getinfo(path)
        except KeyError:
            return None
        if info.is_dir() or (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise UpdateError(f"{self.repo}: {path} isn't a regular file in the release zip")
        return self.zip.read(info)

    def changed(self, path: str) -> str | None:
        return self.published

    def listed(self, folder: str) -> set:
        return set()


def version_tuple(version: str) -> tuple:
    match = RELEASE_TAG_RE.fullmatch(version)
    if not match:
        raise UpdateError(f"Unexpected OpenCore version: {version!r}")
    return tuple(int(part) for part in match.groups())


def opencore_version() -> str:
    match = OPENCORE_VERSION_RE.search((ROOT / CONSTANTS_FILE).read_text(encoding="utf-8"))
    if not match:
        raise UpdateError(f"Can't find opencore_version_non_t2 in {CONSTANTS_FILE}")
    return match.group(1)


def update(apply: bool, force: bool) -> tuple[list, list, list]:
    """Returns (rows, warnings, notes). rows: (file, source, status, upstream ref)."""
    rows, warnings, notes = [], [], []
    tracked = {local for config in SOURCES.values() for local in config["files"]}

    # Our files without a source
    for folder in LOCAL_FOLDERS:
        for path in sorted((ROOT / folder).rglob("*")):
            rel = path.relative_to(ROOT).as_posix()
            if path.is_file() and rel not in tracked and rel not in LOCAL_IGNORED and not path.name.startswith("."):
                warnings.append(f"`{rel}` has no source in update_efi_payloads.py, so it isn't checked.")

    work_dir = Path(tempfile.mkdtemp(prefix="efi-payloads-"))
    try:
        for name, config in SOURCES.items():
            try:
                if config["type"] == "git":
                    source = GitSource(name, config, work_dir)
                else:
                    source = OpenCoreSource(name, config, opencore_version())
            except NotReleasedError as e:
                notes.append(f"{name} ({config['repo']}): {e}")
                for local in config["files"]:
                    rows.append((local, name, "⏭️ not released yet", ""))
                continue
            except CHECK_ERRORS as e:
                warnings.append(f"{name} ({config['repo']}) couldn't be checked: {e}")
                for local in config["files"]:
                    rows.append((local, name, "❌ not checked", ""))
                continue

            # Watched folders have the same layout as ours (payloads/...)
            for folder in config["watch"]:
                for path in sorted(source.listed(folder) - tracked - LOCAL_IGNORED):
                    warnings.append(f"{name} has `{path}`, which BridgePatcher doesn't track. Add it to SOURCES or LOCAL_IGNORED if it's needed.")

            for local, remote in config["files"].items():
                try:
                    status = check_file(source, local, remote, apply, force, warnings)
                except CHECK_ERRORS as e:
                    warnings.append(f"`{local}` couldn't be checked: {e}")
                    status = "❌ not checked"
                rows.append((local, name, status, source.ref_label))
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    return rows, warnings, notes


def check_file(source, local: str, remote: str, apply: bool, force: bool, warnings: list) -> str:
    local_path = ROOT / local
    if not local_path.is_file() or local_path.is_symlink():
        raise UpdateError("our copy is missing or not a regular file")
    data = source.read(remote)
    if data is None:
        warnings.append(f"{source.name} no longer has `{remote}` (source of `{local}`). Check whether it was moved or dropped.")
        return "⚠️ gone upstream"
    if data == local_path.read_bytes():
        return "✅ up to date"

    check_payload(remote, data)

    upstream_date = source.changed(remote)
    our_date = last_change_date(OUR_REPO, local, OUR_BRANCH)
    if not force and upstream_date and our_date and our_date > upstream_date:
        warnings.append(
            f"`{local}` differs from {source.name}, but BridgePatcher changed it ({our_date[:10]}) after "
            f"{source.name} did ({upstream_date[:10]}), so it was kept. Check which one is newer; "
            f"run update_efi_payloads.py --force to take {source.name}'s copy."
        )
        return "⏸️ kept (ours is newer)"

    if apply:
        local_path.write_bytes(data)
    return "⬆️ updated" if apply else "⬆️ out of date"


def write_summary(path: str, rows: list, warnings: list, notes: list, apply: bool) -> None:
    updated = [r for r in rows if r[2].startswith("⬆️")]
    lines = ["## EFI payload update (ACPI and Drivers)", ""]
    if updated:
        lines.append(f"{len(updated)} file(s) {'updated' if apply else 'out of date'}.")
    else:
        lines.append("Nothing to update.")
    lines += ["", "| File | Source | Status | Upstream |", "|---|---|---|---|"]
    lines += [f"| {f} | {s} | {st} | {ref} |" for f, s, st, ref in rows]
    # Plain lines, not a quote block: the workflow reports every "> " line as a warning
    if notes:
        lines.append("")
        lines += [f"ℹ️ {n}" for n in notes]
    if warnings:
        lines += ["", "> [!WARNING]", "> Needs a maintainer:", ">"]
        lines += [f"> {w}" for w in warnings]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Update payloads/ACPI and payloads/Drivers from their upstream sources.")
    parser.add_argument("--check", action="store_true", help="only report, exit 1 if something is out of date")
    parser.add_argument("--summary", help="write a Markdown summary to this file")
    parser.add_argument("--force", action="store_true", help="also replace files BridgePatcher changed after upstream")
    args = parser.parse_args()

    rows, warnings, notes = update(apply=not args.check, force=args.force)

    for file, source, status, _ in rows:
        print(f"{status:<26} {file} ({source})")
    for note in notes:
        print(f"NOTE: {note}")
    for warning in warnings:
        print(f"WARNING: {warning}")
    if args.summary:
        write_summary(args.summary, rows, warnings, notes, apply=not args.check)

    # A source that couldn't be checked is a warning, so the other sources still update.
    # Only fail when nothing at all could be checked.
    if rows and all(r[2] == "❌ not checked" for r in rows):
        return 2
    if args.check and any(r[2].startswith("⬆️") for r in rows):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
