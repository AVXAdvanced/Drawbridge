#!/usr/bin/env python3
"""
Keep the packages in .bridgepatcher-venv up to date without dropping macOS 10.13.

The app is built with PyInstaller from the committed .bridgepatcher-venv, so every
binary in it ends up in BridgePatcher.app. The app has to keep running on macOS
10.13 High Sierra and has to stay universal2 (x86_64 + arm64), so this script:
  1. resolves requirements.txt plus every package already in the venv against PyPI,
     using only wheels that are tagged for macOS 10.13 or older, universal2,
     CPython 3.13 (or pure Python). Installed packages are named directly because
     some only come in through markers that depend on the Mac pip runs on (pyobjc
     picks its framework packages by platform_release),
  2. upgrades every installed package that resolved to a newer version
     (never downgrades: a package whose new releases only ship thin x86_64/arm64
     wheels, like wxPython since 4.2.3, is kept and reported),
  3. builds the packages requirements.txt marks with --no-binary (PyInstaller)
     from their source release, with MACOSX_DEPLOYMENT_TARGET=10.13,
  4. checks every Mach-O file in the venv: it needs an x86_64 slice whose minimum
     macOS is 10.13 or older and an arm64 slice, and runs `pip check`.
     If anything fails, the script exits with an error and nothing is proposed.

Downloads are hash-checked: wheels against the SHA-256 PyPI lists in the resolve
report, source releases against the SHA-256 from PyPI's JSON API. The build
dependencies pip installs for a source build (setuptools, wheel) come from PyPI
over HTTPS but aren't hash-checked by pip.

Entry-point scripts pip writes to .bridgepatcher-venv/bin get the interpreter path
of the machine they're written on. They're rewritten to the path the rest of the
venv uses, so an update doesn't change every script in bin/.

Has to run on macOS with the Python the venv was made from
(/Library/Frameworks/Python.framework/Versions/3.13, which actions/setup-python
installs), since pip uses the venv's interpreter. The Python running this script
needs pip 22.3 or newer (for `pip --python`) and the `packaging` module.

  update_venv_packages.py               update the venv in place
  update_venv_packages.py --check       only report, exit 1 if something can be updated
  update_venv_packages.py --summary F   also write a Markdown summary to F

Set ROOT_DIR to update a checkout other than the one this script is in.
"""
import argparse
import base64
import email.parser
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

# The repository to update: ROOT_DIR, or the checkout this script lives in
ROOT = Path(os.environ.get("ROOT_DIR") or Path(__file__).resolve().parents[2]).resolve()
VENV = ROOT / ".bridgepatcher-venv"
REQUIREMENTS = ROOT / "requirements.txt"
PYTHON_VERSION = "3.13"
SITE_PACKAGES = VENV / "lib" / f"python{PYTHON_VERSION}" / "site-packages"
VENV_PYTHON = VENV / "bin" / f"python{PYTHON_VERSION}"

# Oldest macOS BridgePatcher.app has to run on, and the wheel platform that matches it.
# pip also accepts wheels for older macOS versions (macosx_10_9_universal2, ...).
MIN_MACOS = (10, 13)
MIN_MACOS_STR = ".".join(str(p) for p in MIN_MACOS)
WHEEL_PLATFORM = "macosx_{}_{}_universal2".format(*MIN_MACOS)
REQUIRED_ARCHS = ("x86_64", "arm64")

PYPI_JSON = "https://pypi.org/pypi/{}/json"

# Mach-O constants (mach-o/loader.h, mach-o/fat.h)
FAT_MAGICS = (0xCAFEBABE, 0xCAFEBABF)
THIN_MAGICS = (0xFEEDFACE, 0xFEEDFACF)
LC_VERSION_MIN_MACOSX = 0x24
LC_BUILD_VERSION = 0x32
CPU_TYPES = {7: "i386", 0x01000007: "x86_64", 0x0100000C: "arm64"}


def fetch_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "bridgepatcher-venv-update", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def pip(*args: str, env: dict | None = None) -> None:
    # The pip of the Python running this script, pointed at the venv's interpreter, so
    # an incomplete or outdated pip in the venv can't get in the way
    subprocess.run(
        [sys.executable, "-m", "pip", "--disable-pip-version-check", "--python", str(VENV_PYTHON), *args],
        check=True, env=env,
    )


def pip_resolve_args() -> list:
    """pip options that only allow wheels which run on MIN_MACOS as universal2."""
    return [
        "--only-binary=:all:",
        "--platform", WHEEL_PLATFORM,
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


def resolve(requirements: list, installed: dict, workdir: Path) -> dict:
    """canonical name -> (name, version, sha256) of the newest wheels that run on MIN_MACOS."""
    names = [str(r) for r in requirements] + [name for name, _ in installed.values()]
    req_file = workdir / "resolve.txt"
    req_file.write_text("\n".join(names) + "\n", encoding="utf-8")
    report = workdir / "resolve.json"
    pip(
        "install", "--dry-run", "--ignore-installed", "--quiet",
        "--report", str(report), "--target", str(workdir / "target"),
        *pip_resolve_args(), "-r", str(req_file),
    )
    resolved = {}
    for item in json.loads(report.read_text(encoding="utf-8"))["install"]:
        name, version = item["metadata"]["name"], Version(item["metadata"]["version"])
        sha256 = item["download_info"].get("archive_info", {}).get("hashes", {}).get("sha256")
        if not sha256:
            raise ValueError(f"pip's resolve report has no SHA-256 for {name} {version}")
        resolved[canonicalize_name(name)] = (name, version, sha256)
    return resolved


def latest_release(name: str) -> tuple:
    """Newest final, not yanked release on PyPI, and the JSON for it."""
    data = fetch_json(PYPI_JSON.format(name))
    latest = None
    for raw, files in data["releases"].items():
        try:
            version = Version(raw)
        except InvalidVersion:
            continue
        if version.is_prerelease or not files or all(f.get("yanked") for f in files):
            continue
        if latest is None or version > latest:
            latest = version
    return latest, data


def sdist_sha256(name: str, version: Version) -> str:
    data = fetch_json(PYPI_JSON.format(name).replace("/json", f"/{version}/json"))
    for f in data["urls"]:
        if f["packagetype"] == "sdist" and not f.get("yanked"):
            return f["digests"]["sha256"]
    raise ValueError(f"{name} {version} has no source release on PyPI")


def plan_updates(installed: dict, requirements: list, resolved: dict) -> tuple:
    """Returns (updates, held): updates is [(canonical, name, old, new)], held is [(name, installed, latest, reason)]."""
    specifiers = {canonicalize_name(r.name): r.specifier for r in requirements}
    updates, held = [], []
    for canon, (name, version, _) in sorted(resolved.items()):
        old = installed.get(canon, (name, None))[1]
        if old is None or version > old:
            updates.append((canon, name, old, version))
        current = max(v for v in (old, version) if v is not None)
        latest, _ = latest_release(name)
        if latest is None or latest <= current:
            continue
        if old is not None and version < old:
            reason = (f"only {version} has a {WHEEL_PLATFORM} wheel; the installed {old} is kept. "
                      f"Newer releases need a universal2 build made by hand.")
        elif canon in specifiers and latest not in specifiers[canon]:
            reason = f"held by `{name}{specifiers[canon]}` in requirements.txt"
        else:
            reason = (f"no wheel for macOS {MIN_MACOS_STR} universal2 / Python {PYTHON_VERSION}, "
                      f"or a dependency doesn't allow it")
        held.append((name, old, latest, reason))
    return updates, held


def install_updates(updates: list, resolved: dict, source_builds: set, workdir: Path) -> None:
    wheels = [(name, new) for canon, name, _, new in updates if canon not in source_builds]
    sources = [(canon, name, new) for canon, name, _, new in updates if canon in source_builds]

    if wheels:
        # Download the exact wheels pip resolved (hash-checked), then install them from
        # that folder by name. Installing by name (not by file path) keeps pip from
        # writing a direct_url.json with the runner's path into the dist-info.
        hashed = workdir / "wheels.txt"
        hashed.write_text("".join(
            f"{name}=={new} --hash=sha256:{resolved[canonicalize_name(name)][2]}\n" for name, new in wheels
        ), encoding="utf-8")
        downloads = workdir / "wheels"
        pip("download", "--no-deps", "--quiet", "--require-hashes", "-d", str(downloads), *pip_resolve_args(), "-r", str(hashed))
        pip(
            "install", "--no-deps", "--no-index", "--no-compile", "--upgrade",
            "--find-links", str(downloads), *[f"{name}=={new}" for name, new in wheels],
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
        if len(data) < 4:
            continue
        magic_be, magic_le = struct.unpack(">I", data[:4])[0], struct.unpack("<I", data[:4])[0]
        if magic_be not in FAT_MAGICS and magic_le not in THIN_MAGICS:
            continue
        if magic_be == 0xCAFEBABE and struct.unpack(">I", data[4:8])[0] > 30:
            continue  # Java class file, same magic
        slices = dict(filter(None, (macho_slice_info(s) for s in macho_slices(data))))
        missing = [a for a in REQUIRED_ARCHS if a not in slices]
        if missing:
            problems.append(f"`{rel}` has no {', '.join(missing)} slice")
        minos = slices.get("x86_64")
        if minos is not None and minos > MIN_MACOS:
            problems.append(f"`{rel}` needs macOS {minos[0]}.{minos[1]} on x86_64")
    return problems


def fmt(version) -> str:
    return "—" if version is None else str(version)


def write_summary(summary_file: str, updates: list, held: list, problems: list) -> None:
    lines = ["## Python packages in .bridgepatcher-venv", ""]
    if updates:
        lines += ["| Package | Installed | New |", "|---|---|---|"]
        lines += [f"| {name} | {fmt(old)} | {new} |" for _, name, old, new in updates]
    else:
        lines.append(f"All packages are on the newest version that runs on macOS {MIN_MACOS_STR} (universal2).")
    if held:
        lines += ["", "### Newer release not used", "", "| Package | Installed | Latest | Why |", "|---|---|---|---|"]
        lines += [f"| {name} | {fmt(old)} | {latest} | {reason} |" for name, old, latest, reason in held]
    if problems:
        lines += ["", "> [!WARNING]", f"> The updated venv failed the macOS {MIN_MACOS_STR} / universal2 check:"]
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
        resolved = resolve(requirements, installed, workdir)
        updates, held = plan_updates(installed, requirements, resolved)

        for _, name, old, new in updates:
            print(f"{name}: {fmt(old)} -> {new}")
        for name, old, latest, reason in held:
            print(f"{name}: {latest} not used ({reason})")

        problems = []
        if updates and not args.check:
            install_updates(updates, resolved, source_builds, workdir)
            restore_script_paths(original_prefix)
            problems = check_venv()
            try:
                pip("check")
            except subprocess.CalledProcessError:
                problems.append("`pip check` found broken dependencies (see the log)")

    if args.summary:
        write_summary(args.summary, updates, held, problems)
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
    if problems:
        return 1
    return 1 if args.check and updates else 0


if __name__ == "__main__":
    sys.exit(main())
