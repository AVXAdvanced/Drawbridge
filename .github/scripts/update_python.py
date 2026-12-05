#!/usr/bin/env python3
"""
Move the Python BridgePatcher.app is built with to the newest 3.13 release, but only when
that release causes no regression compared with the one in use.

The build Python is pinned in .python-version (read by actions/setup-python in
build-release.yml and update-venv-packages.yml). .bridgepatcher-venv/bin/python3.13 is a
symlink to the python.org framework build in /Library/Frameworks, so changing the pin
changes the interpreter, its standard library and the OpenSSL that PyInstaller bundles into
the app. Used by .github/workflows/update-python.yml:

  update_python.py latest
        Compare .python-version with the newest stable 3.13 release that actions/setup-python
        can install on macOS (arm64 and x64, from actions/python-versions). Writes current,
        latest and update=true/false to $GITHUB_OUTPUT when it is set.

  update_python.py check --role baseline|candidate --expected X.Y.Z --report FILE [--app APP]
        Run with .bridgepatcher-venv/bin/python on macOS, after actions/setup-python installed
        X.Y.Z. Records the result of every check in FILE (JSON):
          interpreter:*         the venv runs X.Y.Z, from the python.org framework, with OpenSSL 3
                                (Build-Project.command --use-python-openssl needs it)
          macho:<file>          every Mach-O file of the framework has an x86_64 slice for macOS
                                10.13 and an arm64 slice for macOS 11.0 (update_venv_packages.py)
          stdlib:<module>       every extension module in lib-dynload imports
          package:<module>      every top-level module of the venv's packages imports
          pip:check             `pip check` passes
          project:<module>      every module of bridgepatcher and ci_tooling/build_modules imports
          compile:<file>        every project source compiles, warnings counted as errors
        With --app (BridgePatcher.app built by Build-Project.command with this Python):
          build:app             the app was built
          app:python-version    the app bundles X.Y.Z
          app-macho:<file>      Mach-O check as above, for every file in the app
          app-file:<file>       the file is in the app
          pyinstaller-missing:<module>  PyInstaller couldn't find the module (warn-*.txt)

  update_python.py compare --reports DIR --summary FILE
        Compare the baseline and candidate reports of each architecture in DIR. Something that
        passes with the baseline but fails (or is gone) with the candidate, a failure that is new
        with the candidate, or a failing interpreter/build check is a regression: exit 1. Failures
        both versions share are listed, but don't block the update.

  update_python.py apply --version X.Y.Z
        Write X.Y.Z to .python-version and to the version line of .bridgepatcher-venv/pyvenv.cfg.

Imports and compiling run the repository's own code and packages only; nothing here comes
from outside the checkout except the version list in `latest`.
"""
import argparse
import concurrent.futures
import json
import os
import platform
import re
import struct
import subprocess
import sys
import sysconfig
import tempfile
import urllib.request
import warnings
from pathlib import Path

from user_agent import user_agent

ROOT = Path(os.environ.get("ROOT_DIR") or Path(__file__).resolve().parents[2]).resolve()
PIN_FILE = ROOT / ".python-version"
VENV = ROOT / ".bridgepatcher-venv"
PYVENV_CFG = VENV / "pyvenv.cfg"

PYTHON_MINOR = "3.13"
VERSION_PATTERN = re.compile(rf"{re.escape(PYTHON_MINOR)}\.(\d+)")
SITE_PACKAGES = VENV / "lib" / f"python{PYTHON_MINOR}" / "site-packages"
FRAMEWORK = Path(f"/Library/Frameworks/Python.framework/Versions/{PYTHON_MINOR}")

# Versions actions/setup-python can install, with the platforms each has a build for
SETUP_PYTHON_MANIFEST = "https://raw.githubusercontent.com/actions/python-versions/main/versions-manifest.json"
# The release build runs on macos-15 (arm64) with a macos-15-intel (x64) fallback
REQUIRED_MACOS_ARCHS = {"arm64", "x64"}

# Project code that is imported and compiled
PROJECT_PACKAGES = ("bridgepatcher", "ci_tooling/build_modules")
PROJECT_SCRIPTS = ("Build-Project.command", "BridgePatcher-GUI.command", "BridgePatcher-GUI.spec")

# PyInstaller writes the modules it couldn't find to build/<spec>/warn-<spec>.txt
PYINSTALLER_WARNINGS = ROOT / "build" / "BridgePatcher-GUI" / "warn-BridgePatcher-GUI.txt"

# A failure of these is never accepted, even if the baseline shares it
REQUIRED_PREFIXES = ("interpreter:", "build:", "app:")

IMPORT_TIMEOUT = 120
MODULE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")

# Items listed per section of the summary
SUMMARY_LIMIT = 50


def parse_version(version: str) -> int:
    """Patch number of a 3.13.x version, ValueError for anything else."""
    match = VERSION_PATTERN.fullmatch(version)
    if match is None:
        raise ValueError(f"'{version}' is not a Python {PYTHON_MINOR}.x version")
    return int(match.group(1))


def read_pin() -> str:
    version = PIN_FILE.read_text(encoding="utf-8").strip()
    parse_version(version)
    return version


def write_github_output(values: dict) -> None:
    output = os.environ.get("GITHUB_OUTPUT")
    if not output:
        return
    with open(output, "a", encoding="utf-8") as f:
        f.writelines(f"{key}={value}\n" for key, value in values.items())


# ---------- latest ----------

def installable_versions(manifest: list) -> list:
    """Stable 3.13.x versions with a macOS build for every arch in REQUIRED_MACOS_ARCHS."""
    versions = []
    for entry in manifest:
        version = entry.get("version", "")
        if entry.get("stable") is not True or VERSION_PATTERN.fullmatch(version) is None:
            continue
        archs = {f.get("arch") for f in entry.get("files", []) if f.get("platform") == "darwin"}
        if REQUIRED_MACOS_ARCHS <= archs:
            versions.append(version)
    return sorted(versions, key=parse_version)


def command_latest(_args) -> int:
    current = read_pin()
    request = urllib.request.Request(SETUP_PYTHON_MANIFEST, headers={"User-Agent": user_agent()})
    with urllib.request.urlopen(request, timeout=30) as response:
        manifest = json.load(response)

    versions = installable_versions(manifest)
    if not versions:
        print(f"No Python {PYTHON_MINOR} release with macOS builds found in {SETUP_PYTHON_MANIFEST}.", file=sys.stderr)
        return 1
    latest = versions[-1]
    update = parse_version(latest) > parse_version(current)

    print(f"Pinned in .python-version: {current}")
    print(f"Newest {PYTHON_MINOR} release with macOS builds: {latest}")
    write_github_output({"current": current, "latest": latest, "update": str(update).lower()})
    return 0


# ---------- check ----------

def run_import(module: str, cwd: Path) -> tuple:
    """(ok, detail) of importing module in a fresh interpreter."""
    if MODULE_NAME.match(module) is None:
        return False, f"not a module name: {module!r}"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    try:
        result = subprocess.run(
            [sys.executable, "-c", "import importlib, sys; importlib.import_module(sys.argv[1])", module],
            cwd=cwd, env=env, capture_output=True, text=True, timeout=IMPORT_TIMEOUT, check=False,
        )
    except subprocess.TimeoutExpired:
        return False, f"import didn't finish within {IMPORT_TIMEOUT}s"
    if result.returncode == 0:
        return True, ""
    lines = (result.stderr or result.stdout).strip().splitlines()
    return False, lines[-1] if lines else f"exit code {result.returncode}"


def check_imports(results: dict, prefix: str, modules: set, cwd: Path) -> None:
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        futures = {pool.submit(run_import, module, cwd): module for module in sorted(modules)}
        for future in concurrent.futures.as_completed(futures):
            ok, detail = future.result()
            results[f"{prefix}:{futures[future]}"] = {"ok": ok, "detail": detail}


def check_interpreter(results: dict, expected: str) -> None:
    actual = platform.python_version()
    results["interpreter:version"] = {"ok": actual == expected, "detail": f"{sys.executable} runs Python {actual}"}

    executable = Path(sys.executable).resolve()
    in_framework = executable.is_relative_to(FRAMEWORK.resolve()) and Path(sys.prefix).resolve() == VENV.resolve()
    results["interpreter:framework"] = {"ok": in_framework, "detail": f"venv {sys.prefix}, interpreter {executable}"}

    # Same test as python_bundles_openssl3() in Build-Project.command (--use-python-openssl)
    try:
        import ssl
        openssl = ssl.OPENSSL_VERSION
    except ImportError as e:
        openssl = f"ssl doesn't load: {e}"
    results["interpreter:openssl3"] = {"ok": openssl.startswith("OpenSSL 3"), "detail": openssl}


def check_macho(results: dict, prefix: str, base: Path) -> None:
    """Mach-O check of update_venv_packages.py for every file below base."""
    from update_venv_packages import (
        FAT_MAGICS,
        REQUIRED_ARCHS,
        THIN_MAGICS,
        macho_archs,
        macho_problems,
    )

    for path in sorted(base.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        with open(path, "rb") as f:
            header = f.read(4)
        if len(header) < 4 or (struct.unpack(">I", header)[0] not in FAT_MAGICS and struct.unpack("<I", header)[0] not in THIN_MAGICS):
            continue
        rel = str(path.relative_to(base))
        slices = macho_archs(path.read_bytes())
        if slices is None:
            continue
        problems = macho_problems(rel, slices, REQUIRED_ARCHS)
        results[f"{prefix}:{rel}"] = {"ok": not problems, "detail": "; ".join(problems)}


def stdlib_extension_modules() -> set:
    lib_dynload = Path(sysconfig.get_path("platstdlib")) / "lib-dynload"
    return {path.name.split(".")[0] for path in lib_dynload.glob("*.so")}


def venv_top_level_modules() -> set:
    from importlib import metadata

    modules = set()
    for dist in metadata.distributions(path=[str(SITE_PACKAGES)]):
        top_level = dist.read_text("top_level.txt")
        if top_level:
            modules.update(line.strip().replace("/", ".") for line in top_level.splitlines() if line.strip())
            continue
        for file in dist.files or []:
            parts = Path(file).parts
            if not parts or parts[0] in ("..", "__pycache__") or parts[0].endswith((".dist-info", ".data", ".pth")):
                continue
            if len(parts) > 1:
                modules.add(parts[0])
            elif parts[0].endswith((".py", ".so")):
                modules.add(parts[0].split(".")[0])
    return {module for module in modules if MODULE_NAME.match(module)}


def project_modules() -> set:
    modules = set()
    for package in PROJECT_PACKAGES:
        for path in (ROOT / package).rglob("*.py"):
            parts = list(path.relative_to(ROOT).with_suffix("").parts)
            if parts[-1] == "__init__":
                parts.pop()
            modules.add(".".join(parts))
    return modules


def check_compile(results: dict) -> None:
    files = [path for package in PROJECT_PACKAGES for path in (ROOT / package).rglob("*.py")]
    files += [ROOT / script for script in PROJECT_SCRIPTS]
    for path in sorted(files):
        rel = str(path.relative_to(ROOT))
        try:
            source = path.read_bytes()
            with warnings.catch_warnings():
                warnings.simplefilter("error")
                compile(source, rel, "exec", dont_inherit=True)
            results[f"compile:{rel}"] = {"ok": True, "detail": ""}
        except (SyntaxError, ValueError, Warning) as e:
            results[f"compile:{rel}"] = {"ok": False, "detail": f"{type(e).__name__}: {e}"}


def check_pip(results: dict) -> None:
    result = subprocess.run([sys.executable, "-m", "pip", "check"], capture_output=True, text=True, timeout=300, check=False)
    results["pip:check"] = {"ok": result.returncode == 0, "detail": (result.stdout + result.stderr).strip()}


def check_app(results: dict, app: Path, expected: str) -> None:
    executables = list((app / "Contents" / "MacOS").glob("*")) if app.is_dir() else []
    results["build:app"] = {"ok": bool(executables), "detail": f"{app} {'built' if executables else 'missing or empty'}"}
    if not executables:
        return

    # PY_VERSION is stored as a C string in the Python library the app bundles
    version_bytes = re.compile(rb"(?<![0-9.])" + re.escape(expected.encode()) + rb"\x00")
    libraries = [path for path in (app / "Contents" / "Frameworks").rglob("*")
                 if path.is_file() and not path.is_symlink() and (path.name == "Python" or path.name.startswith(f"libpython{PYTHON_MINOR}"))]
    found = [str(path.relative_to(app)) for path in libraries if version_bytes.search(path.read_bytes())]
    results["app:python-version"] = {
        "ok": bool(found),
        "detail": f"Python {expected} found in {', '.join(found)}" if found
                  else f"Python {expected} not found in {', '.join(str(p.relative_to(app)) for p in libraries) or 'any bundled Python library'}",
    }

    check_macho(results, "app-macho", app)
    for path in app.rglob("*"):
        if path.is_file() or path.is_symlink():
            results[f"app-file:{path.relative_to(app)}"] = {"ok": True, "detail": ""}

    if PYINSTALLER_WARNINGS.exists():
        for line in PYINSTALLER_WARNINGS.read_text(encoding="utf-8", errors="replace").splitlines():
            match = re.match(r"missing module named '?([^' ]+)'?", line)
            if match:
                results[f"pyinstaller-missing:{match.group(1)}"] = {"ok": False, "detail": line.split(" - ", 1)[-1][:300]}


def command_check(args) -> int:
    if sys.platform != "darwin":
        print("The check has to run on macOS, with .bridgepatcher-venv/bin/python.", file=sys.stderr)
        return 2
    parse_version(args.expected)

    results = {}
    check_interpreter(results, args.expected)
    check_macho(results, "macho", FRAMEWORK)
    with tempfile.TemporaryDirectory(prefix="python-update-") as tmp:
        check_imports(results, "stdlib", stdlib_extension_modules(), Path(tmp))
        check_imports(results, "package", venv_top_level_modules(), Path(tmp))
    check_pip(results)
    check_imports(results, "project", project_modules(), ROOT)
    check_compile(results)
    if args.app:
        check_app(results, Path(args.app), args.expected)

    report = {"role": args.role, "expected": args.expected, "python": platform.python_version(),
              "arch": platform.machine(), "results": results}
    Path(args.report).write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    failed = sorted(key for key, value in results.items() if not value["ok"])
    print(f"{args.role} {report['python']} on {report['arch']}: {len(results)} checks, {len(failed)} failed")
    for key in failed:
        print(f"  FAIL {key}: {results[key]['detail']}")
    return 0


# ---------- compare ----------

def compare_reports(baseline: dict, candidate: dict) -> dict:
    """regressions / fixed / unchanged failures / errors of one architecture."""
    base, cand = baseline["results"], candidate["results"]
    outcome = {"regressions": [], "fixed": [], "unchanged": [], "errors": []}

    # Without a working baseline there's nothing to compare against
    for key in ("interpreter:version", "build:app"):
        if key in base and not base[key]["ok"]:
            outcome["errors"].append(f"Baseline `{key}` failed: {base[key]['detail']}")
    if "build:app" in base and "build:app" not in cand:
        outcome["errors"].append("The candidate report has no app build, the baseline has one")

    for key in sorted(set(base) | set(cand)):
        b, c = base.get(key), cand.get(key)
        if c is None:
            if b["ok"]:
                outcome["regressions"].append((key, "gone with the candidate"))
            else:
                outcome["fixed"].append((key, "gone with the candidate"))
        elif not c["ok"]:
            if b is None or b["ok"] or key.startswith(REQUIRED_PREFIXES):
                outcome["regressions"].append((key, c["detail"]))
            else:
                outcome["unchanged"].append((key, c["detail"]))
        elif b is not None and not b["ok"]:
            outcome["fixed"].append((key, b["detail"]))
    return outcome


def markdown_list(items: list) -> list:
    lines = [f"- `{key}`" + (f": {detail.splitlines()[0][:300]}" if detail else "") for key, detail in items[:SUMMARY_LIMIT]]
    if len(items) > SUMMARY_LIMIT:
        lines.append(f"- … and {len(items) - SUMMARY_LIMIT} more (see the reports in the run's artifacts)")
    return lines


def command_compare(args) -> int:
    reports = {}
    for path in sorted(Path(args.reports).rglob("*.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        reports.setdefault(report["arch"], {})[report["role"]] = report

    lines = []
    blocked = not reports
    if not reports:
        lines.append(f"> [!CAUTION]\n> No reports found in {args.reports}.")
    for arch, pair in sorted(reports.items()):
        if set(pair) != {"baseline", "candidate"}:
            lines += [f"## {arch}", "", f"> [!CAUTION]\n> Only a {', '.join(pair)} report, can't compare.", ""]
            blocked = True
            continue
        baseline, candidate = pair["baseline"], pair["candidate"]
        outcome = compare_reports(baseline, candidate)
        blocked |= bool(outcome["regressions"] or outcome["errors"])
        state = "❌ regressions" if outcome["regressions"] or outcome["errors"] else "✅ no regressions"
        lines += [f"## Python {baseline['expected']} → {candidate['expected']} on {arch}: {state}", "",
                  f"{len(candidate['results'])} checks with the candidate, {len(baseline['results'])} with the baseline.", ""]
        if outcome["errors"]:
            lines += ["> [!CAUTION]"] + [f"> {error}" for error in outcome["errors"]] + [""]
        if outcome["regressions"]:
            lines += [f"### Regressions ({len(outcome['regressions'])})", ""] + markdown_list(outcome["regressions"]) + [""]
        for title, key in (("Fixed by the candidate", "fixed"), ("Failing with both versions (not blocking)", "unchanged")):
            if outcome[key]:
                lines += [f"<details><summary>{title} ({len(outcome[key])})</summary>", ""] + markdown_list(outcome[key]) + ["", "</details>", ""]

    Path(args.summary).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    write_github_output({"regressions": str(blocked).lower()})
    return 1 if blocked else 0


# ---------- apply ----------

def command_apply(args) -> int:
    parse_version(args.version)
    config = PYVENV_CFG.read_text(encoding="utf-8")
    config, count = re.subn(r"(?m)^version = .*$", f"version = {args.version}", config)
    if count != 1:
        print(f"Expected one 'version = ' line in {PYVENV_CFG}, found {count}.", file=sys.stderr)
        return 1
    PYVENV_CFG.write_text(config, encoding="utf-8")
    PIN_FILE.write_text(args.version + "\n", encoding="utf-8")
    print(f"Pinned Python {args.version}.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("latest").set_defaults(func=command_latest)

    check = commands.add_parser("check")
    check.add_argument("--role", choices=["baseline", "candidate"], required=True)
    check.add_argument("--expected", required=True, help="Python version actions/setup-python installed")
    check.add_argument("--report", required=True)
    check.add_argument("--app", help="BridgePatcher.app built with this Python")
    check.set_defaults(func=command_check)

    compare = commands.add_parser("compare")
    compare.add_argument("--reports", required=True)
    compare.add_argument("--summary", required=True)
    compare.set_defaults(func=command_compare)

    apply = commands.add_parser("apply")
    apply.add_argument("--version", required=True)
    apply.set_defaults(func=command_apply)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
