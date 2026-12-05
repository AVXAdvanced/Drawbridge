#!/usr/bin/env python3
"""
Keep the packages in .bridgepatcher-venv up to date without dropping macOS 10.13.

The app is built with PyInstaller from the committed .bridgepatcher-venv, so every
binary in it ends up in BridgePatcher.app. The app has to keep running on macOS
10.13 High Sierra on Intel and on macOS 11 Big Sur on Apple Silicon (the first
macOS for arm64), and has to stay universal2 (x86_64 + arm64), so this script:
  1. resolves requirements.txt plus every package already in the venv against PyPI
     twice, for CPython 3.13 (or pure Python): once with only wheels that run on
     macOS 10.13 x86_64, once with only wheels that run on macOS 11.0 arm64
     (universal2 wheels count for both, as pip treats them). Where the two disagree,
     the newer version is capped and both are resolved again, until every package
     has the same version on both architectures. Installed packages are named
     directly because some only come in through markers that depend on the Mac pip
     runs on (pyobjc picks its framework packages by platform_release). Dependencies
     that only apply on macOS 10.13 x86_64 or 11.0 arm64 (markers evaluated as there,
     not as on the Mac pip runs on) are added by name the same way,
  2. upgrades every installed package that resolved to a newer version, never
     downgrades. A package with a universal2 wheel for macOS 10.13 or older (or a
     pure Python one) is installed from it; otherwise its x86_64 and arm64 wheels
     (separate wheels, like wxPython since 4.2.3) are merged into a universal2
     wheel with delocate-merge,
  3. builds the packages requirements.txt marks with --no-binary (PyInstaller)
     from their source release, with MACOSX_DEPLOYMENT_TARGET=10.13,
  4. checks every Mach-O file in the venv: it needs an x86_64 slice whose minimum
     macOS is 10.13 or older and an arm64 slice whose minimum macOS is 11.0 or
     older, and runs `pip check`.
     If anything fails, the script exits with an error and nothing is proposed.

It also reports newer releases it can't use, and why: for a release held back by a
limit in requirements.txt (e.g. wxpython<4.2.5), it resolves again without that limit
and checks the Mach-O files of the wheels that would be used, so a limit that is no
longer needed is reported (as a warning on GitHub Actions) instead of holding the
package back for good. For a release without usable wheels, it names the oldest
macOS its wheels need.

Downloads are hash-checked: wheels against the SHA-256 PyPI lists in the resolve
report (both wheels of a merged pair), source releases against the SHA-256 from
PyPI's JSON API. The build dependencies pip installs for a source build
(setuptools, wheel) come from PyPI over HTTPS but aren't hash-checked by pip.

Entry-point scripts pip writes to .bridgepatcher-venv/bin get the interpreter path
of the machine they're written on. They're rewritten to the path the rest of the
venv uses, so an update doesn't change every script in bin/.

Has to run on macOS with the Python the venv was made from
(/Library/Frameworks/Python.framework/Versions/3.13, which actions/setup-python
installs), since pip uses the venv's interpreter. The Python running this script
needs pip 22.3 or newer (for `pip --python`), the `packaging` module and, to merge
x86_64 and arm64 wheels, `delocate` (delocate-merge, which needs lipo).

  update_venv_packages.py               update the venv in place
  update_venv_packages.py --check       only report, exit 1 if something can be updated
  update_venv_packages.py --summary F   also write a Markdown summary to F

Set ROOT_DIR to update a checkout other than the one this script is in.
"""
import argparse
import base64
import email.parser
import functools
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import sysconfig
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import (
    InvalidWheelFilename,
    canonicalize_name,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version
from user_agent import user_agent

# The repository to update: ROOT_DIR, or the checkout this script lives in
ROOT = Path(os.environ.get("ROOT_DIR") or Path(__file__).resolve().parents[2]).resolve()
VENV = ROOT / ".bridgepatcher-venv"
REQUIREMENTS = ROOT / "requirements.txt"
PYTHON_VERSION = "3.13"
SITE_PACKAGES = VENV / "lib" / f"python{PYTHON_VERSION}" / "site-packages"
VENV_PYTHON = VENV / "bin" / f"python{PYTHON_VERSION}"

# Oldest macOS BridgePatcher.app has to run on, per architecture (arm64 Macs start at
# macOS 11), and the wheel platform that matches it. pip expands each platform to every
# wheel that runs there: older macOS versions and universal2 (macosx_10_9_universal2,
# ...; for arm64 also universal2 wheels for 10.x, whose arm64 part needs 11.0 anyway).
MIN_MACOS = {"x86_64": (10, 13), "arm64": (11, 0)}
MIN_MACOS_STR = ".".join(str(p) for p in MIN_MACOS["x86_64"])
WHEEL_PLATFORMS = {arch: "macosx_{}_{}_{}".format(*version, arch) for arch, version in MIN_MACOS.items()}
REQUIRED_ARCHS = tuple(MIN_MACOS)
TARGET_DESCRIPTION = ", ".join(f"macOS {v[0]}.{v[1]} {arch}" for arch, v in MIN_MACOS.items())
# Architectures each macOS wheel platform suffix contains
WHEEL_ARCHS = {"x86_64": ("x86_64",), "intel": ("x86_64",), "arm64": ("arm64",), "universal2": ("x86_64", "arm64")}



def darwin_release(macos: tuple) -> str:
    """Darwin kernel release (platform_release) of a macOS version: 10.13 -> 17.0.0, 11.0 -> 20.0.0."""
    major, minor = macos
    return f"{minor + 4 if major == 10 else major + 9}.0.0"


# Environment markers as Python on the oldest macOS of each arch sees them. pip evaluates
# markers on the machine it runs on (a current macOS on arm64), even with --platform, so
# dependencies that only apply there (pyobjc-framework-PubSub: platform_release < "18.0",
# i.e. macOS 10.13 and older) would otherwise never be resolved.
TARGET_MARKERS = {
    arch: {"sys_platform": "darwin", "platform_system": "Darwin", "os_name": "posix",
           "platform_machine": arch, "platform_release": darwin_release(version),
           "platform_version": f"Darwin Kernel Version {darwin_release(version)}"}
    for arch, version in MIN_MACOS.items()
}

# Rounds of resolving both architectures again before giving up on them agreeing
MAX_RESOLVE_ROUNDS = 10

PYPI_JSON = "https://pypi.org/pypi/{}/json"

# Mach-O constants (mach-o/loader.h, mach-o/fat.h)
FAT_MAGICS = (0xCAFEBABE, 0xCAFEBABF)
THIN_MAGICS = (0xFEEDFACE, 0xFEEDFACF)
LC_VERSION_MIN_MACOSX = 0x24
LC_BUILD_VERSION = 0x32
CPU_TYPES = {7: "i386", 0x01000007: "x86_64", 0x0100000C: "arm64"}


def fetch_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": user_agent(), "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def pip(*args: str, env: dict | None = None) -> None:
    # The pip of the Python running this script, pointed at the venv's interpreter, so
    # an incomplete or outdated pip in the venv can't get in the way
    subprocess.run(
        [sys.executable, "-m", "pip", "--disable-pip-version-check", "--python", str(VENV_PYTHON), *args],
        check=True, env=env,
    )


def pip_resolve_args(arch: str) -> list:
    """pip options that only allow wheels which run on the oldest macOS supported on arch."""
    return [
        "--only-binary=:all:",
        "--platform", WHEEL_PLATFORMS[arch],
        "--python-version", PYTHON_VERSION,
        "--implementation", "cp",
        "--abi", "cp" + PYTHON_VERSION.replace(".", ""),
    ]


def installed_packages() -> dict:
    """canonical name -> (name, version) of every package in the venv."""
    found = {}
    parser = email.parser.HeaderParser()
    for meta in SITE_PACKAGES.glob("*.dist-info/METADATA"):
        headers = parser.parsestr(meta.read_text(encoding="utf-8", errors="replace"))
        found[canonicalize_name(headers["Name"])] = (headers["Name"], Version(headers["Version"]))
    return found


def read_requirements() -> tuple:
    """
    Returns the requirements of requirements.txt without per-line options, and the
    canonical names of the packages marked with --no-binary (built from source).
    """
    requirements, source_builds = [], set()
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        spec, _, options = line.partition(" --")
        requirement = Requirement(spec.strip())
        requirements.append(requirement)
        options = ("--" + options).replace("=", " ").split() if options else []
        if "--no-binary" in options:
            for name in options[options.index("--no-binary") + 1].split(","):
                source_builds.add(canonicalize_name(name))
    return requirements, source_builds


def target_dependencies(item: dict, arch: str) -> set:
    """Canonical names of what a package in pip's resolve report needs on the oldest macOS of arch."""
    environment = {**default_environment(), **TARGET_MARKERS[arch]}
    extras = [""] + list(item.get("requested_extras") or [])
    needed = set()
    for line in item["metadata"].get("requires_dist") or []:
        requirement = Requirement(line)
        if requirement.marker is None or any(
                requirement.marker.evaluate({**environment, "extra": extra}) for extra in extras):
            needed.add(canonicalize_name(requirement.name))
    return needed


def resolve(requirements: list, installed: dict, caps: dict, arch: str, workdir: Path, extra_names=()) -> tuple:
    """
    Returns (resolved, missing): resolved is canonical name -> (name, version, sha256,
    wheel file name) of the newest wheels that run on the oldest macOS supported on arch,
    with no package newer than its cap. missing is the canonical names of dependencies the
    resolved packages need on that macOS (see TARGET_MARKERS) but pip left out.
    """
    names = [str(r) for r in requirements] + [name for name, _ in installed.values()] + list(extra_names)
    req_file = workdir / "resolve.txt"
    req_file.write_text("\n".join(names) + "\n", encoding="utf-8")
    constraints = workdir / "caps.txt"
    constraints.write_text("".join(f"{name}<={version}\n" for name, version in sorted(caps.items())), encoding="utf-8")
    report = workdir / f"resolve-{arch}.json"
    pip(
        "install", "--dry-run", "--ignore-installed", "--quiet",
        "--report", str(report), "--target", str(workdir / "target"),
        *pip_resolve_args(arch), "-r", str(req_file), "-c", str(constraints),
    )
    resolved, needed = {}, set()
    for item in json.loads(report.read_text(encoding="utf-8"))["install"]:
        needed |= target_dependencies(item, arch)
        name, version = item["metadata"]["name"], Version(item["metadata"]["version"])
        sha256 = item["download_info"].get("archive_info", {}).get("hashes", {}).get("sha256")
        if not sha256:
            raise ValueError(f"pip's resolve report has no SHA-256 for {name} {version}")
        filename = urllib.parse.unquote(urllib.parse.urlsplit(item["download_info"]["url"]).path.rsplit("/", 1)[-1])
        resolved[canonicalize_name(name)] = (name, version, sha256, filename)
    return resolved, needed - resolved.keys()


def resolve_all_archs(requirements: list, installed: dict, workdir: Path) -> dict:
    """
    arch -> resolve() result, with every package on the same version for all archs.

    pip resolves one platform at a time, so a package can resolve to a newer version on
    arm64 (macOS 11) than on x86_64 (macOS 10.13). Each such package is capped at the
    older of the two and both are resolved again, until they agree. Caps only ever go
    down, so this ends; MAX_RESOLVE_ROUNDS is a safety net.

    Dependencies that only apply on the oldest macOS of an arch (see TARGET_MARKERS) are
    added by name for every arch and resolved again, like the installed packages.
    """
    caps, extra_names = {}, set()
    for _ in range(MAX_RESOLVE_ROUNDS):
        results, missing = {}, set()
        for arch in REQUIRED_ARCHS:
            results[arch], arch_missing = resolve(requirements, installed, caps, arch, workdir, sorted(extra_names))
            missing |= arch_missing
        if missing - extra_names:
            print("Needed on " + TARGET_DESCRIPTION + " only, adding: " + ", ".join(sorted(missing - extra_names)))
            extra_names |= missing
            continue
        versions = {arch: {canon: entry[1] for canon, entry in result.items()} for arch, result in results.items()}
        packages = set().union(*(v.keys() for v in versions.values()))
        differing = {}
        for canon in packages:
            found = [v[canon] for v in versions.values() if canon in v]
            if len(found) != len(versions) or len(set(found)) > 1:
                differing[canon] = min(found)
        if not differing:
            return results
        new_caps = {**caps, **differing}
        if new_caps == caps:
            # Nothing left to cap: a package is only needed on one arch
            break
        caps = new_caps
        print("Architectures disagree, capping: " + ", ".join(f"{c}<={v}" for c, v in sorted(differing.items())))
    details = [
        canon + " (" + ", ".join(f"{arch} {fmt(v.get(canon))}" for arch, v in versions.items()) + ")"
        for canon in sorted(differing)
    ]
    raise ValueError("x86_64 and arm64 don't resolve to the same packages and versions: " + ", ".join(details))


def runs_on_all_archs(filename: str) -> bool:
    """True for a pure Python wheel or a universal2 wheel whose x86_64 part runs on MIN_MACOS["x86_64"]."""
    for tag in parse_wheel_filename(filename)[3]:
        if tag.platform == "any":
            return True
        parts = tag.platform.split("_")
        if (len(parts) == 4 and parts[0] == "macosx" and parts[3] == "universal2"
                and (int(parts[1]), int(parts[2])) <= MIN_MACOS["x86_64"]):
            return True
    return False


def wheel_sources(canon: str, results: dict) -> dict:
    """
    arch -> (name, version, sha256, file name) of the wheels to install canon from: one
    wheel if it runs on every arch, otherwise one per arch, to merge with delocate-merge.
    """
    for arch in REQUIRED_ARCHS:
        if runs_on_all_archs(results[arch][canon][3]):
            return {arch: results[arch][canon]}
    for arch in REQUIRED_ARCHS:
        platforms = {tag.platform for tag in parse_wheel_filename(results[arch][canon][3])[3]}
        if not all(p.endswith("_" + arch) for p in platforms):
            # e.g. a universal2 wheel for macOS 11 picked for arm64: its x86_64 part
            # can't be merged with the separate x86_64 wheel, and doesn't run on 10.13
            raise ValueError(f"can't make a universal2 wheel of {canon} from {results[arch][canon][3]}")
    return {arch: results[arch][canon] for arch in REQUIRED_ARCHS}


@functools.cache
def latest_release(name: str) -> tuple:
    """Newest final, not yanked release on PyPI, and its files."""
    data = fetch_json(PYPI_JSON.format(name))
    latest, latest_files = None, []
    for raw, files in data["releases"].items():
        try:
            version = Version(raw)
        except InvalidVersion:
            continue
        if version.is_prerelease or not files or all(f.get("yanked") for f in files):
            continue
        if latest is None or version > latest:
            latest, latest_files = version, files
    return latest, latest_files


def python_fits(tag) -> bool:
    """True if a wheel tag's interpreter and ABI run on CPython PYTHON_VERSION."""
    ours = PYTHON_VERSION.replace(".", "")
    if tag.interpreter in (f"cp{ours}", f"py{ours}", "py3"):
        return tag.abi in (f"cp{ours}", "abi3", "none")
    # Stable ABI wheels built for an older CPython 3
    if tag.abi == "abi3" and tag.interpreter.startswith("cp3") and tag.interpreter[3:].isdigit():
        return int(tag.interpreter[3:]) <= int(ours[1:])
    return False


def wheel_gaps(files: list) -> str:
    """
    Why none of a release's wheels runs on MIN_MACOS with Python PYTHON_VERSION, going by
    the wheel tags (e.g. "its oldest x86_64 wheel needs macOS 14.0"). Empty if, by its
    tags, a wheel runs on every arch: then a dependency holds the release back.
    """
    oldest = {}
    for f in files:
        if f.get("yanked") or not f["filename"].endswith(".whl"):
            continue
        try:
            tags = parse_wheel_filename(f["filename"])[3]
        except InvalidWheelFilename:
            continue
        for tag in tags:
            if not python_fits(tag):
                continue
            if tag.platform == "any":
                return ""
            parts = tag.platform.split("_", 3)
            if len(parts) != 4 or parts[0] != "macosx" or not (parts[1].isdigit() and parts[2].isdigit()):
                continue
            version = (int(parts[1]), int(parts[2]))
            for arch in WHEEL_ARCHS.get(parts[3], ()):
                if arch not in oldest or version < oldest[arch]:
                    oldest[arch] = version
    gaps = []
    for arch, minimum in MIN_MACOS.items():
        if arch not in oldest:
            gaps.append(f"no {arch} wheel for Python {PYTHON_VERSION}")
        elif oldest[arch] > minimum:
            gaps.append(f"its oldest {arch} wheel needs macOS {oldest[arch][0]}.{oldest[arch][1]}")
    return "; ".join(gaps)


def sdist_sha256(name: str, version: Version) -> str:
    data = fetch_json(PYPI_JSON.format(name).replace("/json", f"/{version}/json"))
    for f in data["urls"]:
        if f["packagetype"] == "sdist" and not f.get("yanked"):
            return f["digests"]["sha256"]
    raise ValueError(f"{name} {version} has no source release on PyPI")


def capped_packages(requirements: list) -> set:
    """Canonical names of the packages a limit in requirements.txt holds below their newest release."""
    capped = set()
    for requirement in requirements:
        if not requirement.specifier:
            continue
        latest, _ = latest_release(requirement.name)
        if latest is not None and latest not in requirement.specifier:
            capped.add(canonicalize_name(requirement.name))
    return capped


def check_caps(requirements: list, installed: dict, capped: set, workdir: Path) -> dict:
    """
    canonical name -> (version, problems) for the packages in capped: the version used
    without the package's limit in requirements.txt, and what its wheels' Mach-O files
    would break on MIN_MACOS. No problems means the limit may no longer be needed.
    Packages that resolve to a version the limit allows anyway are left out.
    """
    uncapped = []
    for requirement in requirements:
        if canonicalize_name(requirement.name) in capped:
            requirement = Requirement(str(requirement))
            requirement.specifier = SpecifierSet()
        uncapped.append(requirement)
    specifiers = {canonicalize_name(r.name): r.specifier for r in requirements}
    workdir.mkdir()
    try:
        results = resolve_all_archs(uncapped, installed, workdir)
    except (ValueError, subprocess.CalledProcessError) as e:
        print(f"Couldn't resolve without the limits in requirements.txt: {e}")
        return {}

    found, plans = {}, {}
    for canon in sorted(capped):
        if canon not in results["x86_64"]:
            continue
        version = results["x86_64"][canon][1]
        if version in specifiers[canon]:
            continue
        try:
            plans[canon] = wheel_sources(canon, results)
            found[canon] = (version, [])
        except ValueError as e:
            found[canon] = (version, [str(e)])
    if plans:
        download_wheels(plans, workdir)
        for canon, plan in plans.items():
            found[canon][1].extend(wheel_problems(plan, workdir))
    return found


def plan_updates(installed: dict, requirements: list, resolved: dict, cap_results: dict) -> tuple:
    """
    Returns (updates, held, stale): updates is [(canonical, name, old, new)], held is
    [(name, installed, latest, reason)], stale is [(name, limit, version)] for limits in
    requirements.txt that hold back a version whose wheels passed the check (cap_results,
    from check_caps()).
    """
    specifiers = {canonicalize_name(r.name): r.specifier for r in requirements}
    updates, held, stale = [], [], []
    for canon, (name, version, _, _) in sorted(resolved.items()):
        old = installed.get(canon, (name, None))[1]
        if old is None or version > old:
            updates.append((canon, name, old, version))
        current = max(v for v in (old, version) if v is not None)
        latest, files = latest_release(name)
        if latest is None or latest <= current:
            continue
        if old is not None and version < old:
            reason = (f"only {version} has wheels for {TARGET_DESCRIPTION}; the installed {old} is kept. "
                      f"Newer releases need a build made by hand.")
        elif canon in specifiers and latest not in specifiers[canon]:
            reason = f"held by `{name}{specifiers[canon]}` in requirements.txt"
            if canon in cap_results:
                newest, problems = cap_results[canon]
                if problems:
                    shown = "; ".join(problems[:3]) + ("; ..." if len(problems) > 3 else "")
                    reason += f". Without it {newest} would be used, but: {shown}"
                else:
                    reason += (f". **{newest} has wheels for {TARGET_DESCRIPTION} and their Mach-O files "
                               f"passed the check, so the limit may no longer be needed.**")
                    stale.append((name, str(specifiers[canon]), newest))
        else:
            gaps = wheel_gaps(files)
            reason = f"{latest}: {gaps}" if gaps else f"{latest} has wheels, but a dependency doesn't allow it"
        held.append((name, old, latest, reason))
    return updates, held, stale


def delocate_merge(x86_64: Path, arm64: Path, destination: Path) -> None:
    """Merge a x86_64 and an arm64 wheel into a universal2 wheel in destination."""
    merge = Path(sysconfig.get_path("scripts")) / "delocate-merge"
    if not merge.exists():
        merge = shutil.which("delocate-merge")
    if not merge:
        raise FileNotFoundError("delocate-merge not found, install delocate (`pip install delocate`)")
    subprocess.run([str(merge), str(x86_64), str(arm64), "-w", str(destination)], check=True)


def download_wheels(plans: dict, workdir: Path) -> None:
    """Download the wheels of plans (canonical name -> wheel_sources()), hash-checked, to workdir/<arch>."""
    for arch in REQUIRED_ARCHS:
        entries = [plan[arch] for plan in plans.values() if arch in plan]
        if not entries:
            continue
        hashed = workdir / f"wheels-{arch}.txt"
        hashed.write_text("".join(
            f"{name}=={version} --hash=sha256:{sha256}\n" for name, version, sha256, _ in entries
        ), encoding="utf-8")
        pip("download", "--no-deps", "--quiet", "--require-hashes", "-d", str(workdir / arch),
            *pip_resolve_args(arch), "-r", str(hashed))


def wheel_problems(plan: dict, workdir: Path) -> list:
    """
    What the Mach-O files in the downloaded wheels of plan (from wheel_sources()) would
    break on MIN_MACOS. A wheel that covers every arch on its own needs all slices; one
    of a pair to merge only needs the slice for its arch.
    """
    problems = []
    for arch, (_, _, _, filename) in plan.items():
        archs = REQUIRED_ARCHS if len(plan) == 1 else (arch,)
        with zipfile.ZipFile(workdir / arch / filename) as wheel:
            for member in wheel.namelist():
                slices = macho_archs(wheel.read(member))
                if slices is not None:
                    problems += macho_problems(f"{filename}: {member}", slices, archs)
    return problems


def install_updates(updates: list, results: dict, source_builds: set, workdir: Path) -> None:
    wheels = [(canon, name, new) for canon, name, _, new in updates if canon not in source_builds]
    sources = [(canon, name, new) for canon, name, _, new in updates if canon in source_builds]

    if wheels:
        # Download the exact wheels pip resolved (hash-checked) for each arch, merge the
        # packages that have separate x86_64 and arm64 wheels, then install everything
        # from one folder by name. Installing by name (not by file path) keeps pip from
        # writing a direct_url.json with the runner's path into the dist-info.
        plans = {canon: wheel_sources(canon, results) for canon, _, _ in wheels}
        downloads = workdir / "wheels"
        downloads.mkdir()
        download_wheels(plans, workdir)
        for canon, plan in sorted(plans.items()):
            if len(plan) == 1:
                (arch, (_, _, _, filename)), = plan.items()
                shutil.copy2(workdir / arch / filename, downloads / filename)
                continue
            print(f"{canon}: merging {plan['x86_64'][3]} + {plan['arm64'][3]}")
            delocate_merge(workdir / "x86_64" / plan["x86_64"][3], workdir / "arm64" / plan["arm64"][3], downloads)
        pip(
            "install", "--no-deps", "--no-index", "--no-compile", "--upgrade",
            "--find-links", str(downloads), *[f"{name}=={new}" for _, name, new in wheels],
        )

    for canon, name, new in sources:
        hashed = workdir / f"source-{canon}.txt"
        hashed.write_text(f"{name}=={new} --hash=sha256:{sdist_sha256(name, new)}\n", encoding="utf-8")
        env = dict(os.environ, MACOSX_DEPLOYMENT_TARGET=MIN_MACOS_STR)
        pip(
            "install", "--no-deps", "--no-compile", "--upgrade", "--require-hashes",
            f"--no-binary={name}", "-r", str(hashed), env=env,
        )


def record_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def restore_script_paths(original_prefix: str) -> None:
    """Point the entry-point scripts pip just wrote back at the venv path used in the repository."""
    current_prefix = str(VENV.resolve())
    if current_prefix == original_prefix:
        return
    fixed = {}
    for script in (VENV / "bin").iterdir():
        if script.is_symlink() or not script.is_file():
            continue
        data = script.read_bytes()
        first, sep, rest = data.partition(b"\n")
        if not first.startswith(b"#!" + current_prefix.encode() + b"/"):
            continue
        data = first.replace(current_prefix.encode(), original_prefix.encode(), 1) + sep + rest
        script.write_bytes(data)
        fixed[f"../../../bin/{script.name}"] = (len(data), record_hash(data))

    # Keep the RECORD of the package that owns each script in step
    for record in SITE_PACKAGES.glob("*.dist-info/RECORD"):
        lines, changed = record.read_text(encoding="utf-8").splitlines(), False
        for i, line in enumerate(lines):
            path = line.rsplit(",", 2)[0]
            if path in fixed:
                size, digest = fixed[path]
                lines[i], changed = f"{path},{digest},{size}", True
        if changed:
            record.write_text("\n".join(lines) + "\n", encoding="utf-8")


def macho_slices(data: bytes) -> list:
    magic = struct.unpack(">I", data[:4])[0]
    if magic not in FAT_MAGICS:
        return [data]
    count = struct.unpack(">I", data[4:8])[0]
    slices = []
    for i in range(count):
        if magic == 0xCAFEBABE:
            _, _, offset, size, _ = struct.unpack(">iiIII", data[8 + i * 20:28 + i * 20])
        else:
            _, _, offset, size, _, _ = struct.unpack(">iiQQII", data[8 + i * 32:40 + i * 32])
        slices.append(data[offset:offset + size])
    return slices


def macho_slice_info(data: bytes) -> tuple | None:
    """(architecture, minimum macOS or None) of a thin Mach-O, None if it isn't one."""
    if len(data) < 28 or struct.unpack("<I", data[:4])[0] not in THIN_MAGICS:
        return None
    cpu_type, _, _, ncmds, _, _ = struct.unpack("<iiIIII", data[4:28])
    offset = 32 if struct.unpack("<I", data[:4])[0] == 0xFEEDFACF else 28
    minos = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[offset:offset + 8])
        if cmd == LC_BUILD_VERSION:
            minos = struct.unpack("<I", data[offset + 12:offset + 16])[0]
        elif cmd == LC_VERSION_MIN_MACOSX:
            minos = struct.unpack("<I", data[offset + 8:offset + 12])[0]
        if cmdsize == 0:
            break
        offset += cmdsize
    return CPU_TYPES.get(cpu_type, hex(cpu_type)), (None if minos is None else (minos >> 16, (minos >> 8) & 0xFF))


def macho_archs(data: bytes) -> dict | None:
    """arch -> minimum macOS (or None) of each slice of a Mach-O file, None if data isn't one."""
    if len(data) < 8:
        return None
    magic_be, magic_le = struct.unpack(">I", data[:4])[0], struct.unpack("<I", data[:4])[0]
    if magic_be not in FAT_MAGICS and magic_le not in THIN_MAGICS:
        return None
    if magic_be == 0xCAFEBABE and struct.unpack(">I", data[4:8])[0] > 30:
        return None  # Java class file, same magic
    return dict(filter(None, (macho_slice_info(s) for s in macho_slices(data))))


def macho_problems(label: str, slices: dict, archs: tuple) -> list:
    """What a Mach-O file's slices (from macho_archs()) are missing or would break on MIN_MACOS for archs."""
    problems = []
    missing = [a for a in archs if a not in slices]
    if missing:
        problems.append(f"`{label}` has no {', '.join(missing)} slice")
    for arch in archs:
        minos = slices.get(arch)
        if minos is not None and minos > MIN_MACOS[arch]:
            problems.append(f"`{label}` needs macOS {minos[0]}.{minos[1]} on {arch}")
    return problems


def check_venv() -> list:
    """Problems that would stop the built app from running on MIN_MACOS, or that leak the runner's path."""
    problems = []
    runner_path = str(VENV.resolve()).encode()
    for path in sorted(VENV.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        rel = path.relative_to(ROOT)
        if runner_path in data and path.suffix != ".pyc":
            problems.append(f"`{rel}` contains this machine's venv path")
        slices = macho_archs(data)
        if slices is not None:
            problems += macho_problems(str(rel), slices, REQUIRED_ARCHS)
    return problems


def fmt(version) -> str:
    return "—" if version is None else str(version)


def stale_message(name: str, limit: str, version: Version) -> str:
    return (f"`{name}{limit}` in requirements.txt holds back {name} {version}, whose wheels for "
            f"{TARGET_DESCRIPTION} passed the Mach-O check. Check why the limit was set; if the reason is gone, "
            f"relax it and this workflow proposes the update (to be tested on High Sierra before merging).")


def write_summary(summary_file: str, updates: list, held: list, stale: list, problems: list) -> None:
    lines = ["## Python packages in .bridgepatcher-venv", ""]
    if updates:
        lines += ["| Package | Installed | New |", "|---|---|---|"]
        lines += [f"| {name} | {fmt(old)} | {new} |" for _, name, old, new in updates]
    else:
        lines.append(f"All packages are on the newest version that runs on {TARGET_DESCRIPTION} (universal2).")
    if stale:
        lines += ["", "> [!NOTE]", "> Limits in requirements.txt that may no longer be needed:"]
        lines += [f"> - {stale_message(*entry)}" for entry in stale]
    if held:
        lines += ["", "### Newer release not used", "", "| Package | Installed | Latest | Why |", "|---|---|---|---|"]
        lines += [f"| {name} | {fmt(old)} | {latest} | {reason} |" for name, old, latest, reason in held]
    if problems:
        lines += ["", "> [!WARNING]", f"> The updated venv failed the {TARGET_DESCRIPTION} / universal2 check:"]
        lines += [f"> - {p}" for p in problems]
    Path(summary_file).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="only report, exit 1 if something can be updated")
    parser.add_argument("--summary", help="write a Markdown summary to this file")
    args = parser.parse_args()

    if sys.platform != "darwin":
        print("This script has to run on macOS (pip uses the venv's own interpreter).", file=sys.stderr)
        return 2
    if not VENV_PYTHON.exists():
        print(f"{VENV_PYTHON} doesn't resolve. Install Python {PYTHON_VERSION} from python.org (or actions/setup-python).", file=sys.stderr)
        return 2

    installed = installed_packages()
    requirements, source_builds = read_requirements()
    original_prefix = (VENV / "bin" / "pip").read_text(encoding="utf-8").splitlines()[0][2:].rsplit("/bin/", 1)[0]

    with tempfile.TemporaryDirectory(prefix="venv-update-") as tmp:
        workdir = Path(tmp)
        results = resolve_all_archs(requirements, installed, workdir)
        capped = capped_packages(requirements)
        cap_results = check_caps(requirements, installed, capped, workdir / "caps") if capped else {}
        updates, held, stale = plan_updates(installed, requirements, results["x86_64"], cap_results)

        for _, name, old, new in updates:
            print(f"{name}: {fmt(old)} -> {new}")
        for name, old, latest, reason in held:
            print(f"{name}: {latest} not used ({reason})")
        for entry in stale:
            # A warning annotation, so it shows on the run even when nothing is updated
            prefix = "::warning title=Limit in requirements.txt may be outdated::" if os.environ.get("GITHUB_ACTIONS") == "true" else "NOTE: "
            print(prefix + stale_message(*entry))

        problems = []
        if updates and not args.check:
            install_updates(updates, results, source_builds, workdir)
            restore_script_paths(original_prefix)
            problems = check_venv()
            try:
                pip("check")
            except subprocess.CalledProcessError:
                problems.append("`pip check` found broken dependencies (see the log)")

    if args.summary:
        write_summary(args.summary, updates, held, stale, problems)
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
    if problems:
        return 1
    return 1 if args.check and updates else 0


if __name__ == "__main__":
    sys.exit(main())
