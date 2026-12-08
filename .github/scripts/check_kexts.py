"""
check_kexts.py: find bugs and vulnerabilities in the kexts BridgePatcher ships.

Every kext under payloads/Kexts (inside the .zip archives, and loose .kext folders)
is read statically: its Info.plist and its Mach-O executable. Nothing is extracted to
disk, loaded or executed, so a pull request's files can be checked safely by the base
branch's copy of this script.

What other checks already cover is left to them: malware and archive tricks
(kext_scan.js), licences (check_kext_licenses.py), injection order and kernel patches
in the built EFI (check_boot_panics.py), AppleALC and T2TahoeFixup specifics.

Rules (error = can stop the kext from loading on a real Mac or opens a security hole;
warning = likely bug or risky code, listed but doesn't fail):

  bundle        error    Info.plist missing or unreadable, no CFBundleIdentifier,
                         CFBundlePackageType isn't KEXT, CFBundleExecutable names a
                         file that isn't in Contents/MacOS
  version       warning  CFBundleVersion missing or not even shaped like a kext
                         version (numbers with up to two dots, optional d/a/b/fc stage)
  macho         error    executable is truncated or its load commands/segments point
                         outside the file (the kernel linker rejects it)
  x86_64        error    executable has no x86_64 code - every Mac BridgePatcher
                         supports is an Intel Mac
  no-libraries  error    kext has code but no OSBundleLibraries(_x86_64) (can't be linked)
  dependency    error    a non-kernel dependency (Lilu, IO80211FamilyLegacy, ...) that
                         no shipped kext provides at a compatible version: the shipped
                         one is older than required, or its OSBundleCompatibleVersion
                         is newer than required, or it isn't a library at all
  ioclass       warning  a personality's IOClass isn't in the kext's own binary, so
                         the driver can never start
  pair          warning  the DEBUG and RELEASE zips of one kext ship different kexts
                         or versions
  user-load     warning  OSBundleAllowUserLoad is true (non-root loading on older macOS)
  wx-memory     error    a segment is writable and executable at the same time
                         (W^X broken: kernel memory an exploit can write code into)
  unsafe-string warning  imports strcpy/strcat/sprintf/vsprintf - unbounded copies
                         into kernel memory, the classic kernel buffer overflow
  user-client   warning  publishes an IOUserClient (IOUserClientClass): a kernel
                         interface any process can call - review its input checks

Pull requests: run on the PR's files with --baseline <base checkout>; only findings the
PR adds fail it, ones already on the base branch are listed separately.

Exit codes: 0 no new errors, 1 new errors, 2 the check could not run.

Usage:
  check_kexts.py --root DIR [--baseline DIR] [--json FILE] [--summary FILE]
                 [--issue FILE] [--comment FILE]
"""

import argparse
import json
import plistlib
import re
import struct
import sys
import zipfile
from pathlib import Path, PurePosixPath

KEXTS_DIR = "payloads/Kexts"
MAX_ENTRY_BYTES = 256 << 20      # one unpacked file
MAX_PLIST_BYTES = 8 << 20
MAX_ENTRIES = 50_000

CPU_TYPE_X86_64 = 0x01000007
FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF
MH_MAGIC_64, MH_MAGIC = 0xFEEDFACF, 0xFEEDFACE
LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB = 0x1, 0x19, 0x2
VM_PROT_WRITE, VM_PROT_EXECUTE = 0x2, 0x4
N_TYPE, N_UNDF, N_EXT = 0x0E, 0x0, 0x01

UNSAFE_STRING = ("_strcpy", "_strcat", "_sprintf", "_vsprintf")
KERNEL_PROVIDED = re.compile(r"^com\.apple\.(kpi\.|kernel(\.|$))")
# Deliberately loose: Apple's own kexts ship versions like 351.100.4, so only strings no
# kernel can read as "number[.number[.number]][stage number]" are reported.
KEXT_VERSION_RE = re.compile(r"^(\d{1,5})(?:\.(\d{1,5}))?(?:\.(\d{1,5}))?(?:(d|a|b|fc|f)(\d{1,3}))?$")
STAGES = {"d": 0, "a": 1, "b": 2, "f": 3, "fc": 3, None: 4}

# What each rule means on a real Mac, for the PR comment and the issue (English, German)
RULES = {
    "bundle": ("error", "bug",
               "macOS can't load a kext whose bundle is incomplete - whatever needs it (Wi-Fi, keyboard, booting) stops working.",
               "macOS kann eine Kext mit unvollständigem Bundle nicht laden - was sie braucht (WLAN, Tastatur, Start), funktioniert nicht."),
    "macho": ("error", "bug",
              "The kernel linker rejects a damaged executable; injected by OpenCore this can stop the Mac from booting.",
              "Der Kernel-Linker lehnt eine beschädigte ausführbare Datei ab; von OpenCore injiziert kann das den Start verhindern."),
    "x86_64": ("error", "bug",
               "Every Mac BridgePatcher supports is an Intel Mac. Without x86_64 code the kext can't load on any of them.",
               "Alle von BridgePatcher unterstützten Macs sind Intel-Macs. Ohne x86_64-Code lädt die Kext auf keinem davon."),
    "no-libraries": ("error", "bug",
                     "A kext with code but without OSBundleLibraries can't be linked against the kernel and is never loaded.",
                     "Eine Kext mit Code, aber ohne OSBundleLibraries kann nicht gegen den Kernel gelinkt werden und wird nie geladen."),
    "dependency": ("error", "bug",
                   "macOS refuses to load a kext whose dependency isn't there at a compatible version (\"dependency not compatible\").",
                   "macOS lädt keine Kext, deren Abhängigkeit nicht in kompatibler Version vorhanden ist."),
    "ioclass": ("warning", "bug",
                "IOKit can't find the driver class in the kext, so the driver never starts for its device.",
                "IOKit findet die Treiberklasse nicht in der Kext, der Treiber startet für sein Gerät nie."),
    "version": ("warning", "bug",
                "The kernel parses CFBundleVersion to resolve dependencies; a version it can't parse can keep the kext or its dependents from loading.",
                "Der Kernel liest CFBundleVersion zur Auflösung von Abhängigkeiten; eine unlesbare Version kann das Laden verhindern."),
    "pair": ("warning", "bug",
             "Switching to DEBUG kexts in BridgePatcher would load different code than the RELEASE build was tested with.",
             "Mit DEBUG-Kexts würde anderer Code geladen als der mit dem RELEASE-Build getestete."),
    "user-load": ("warning", "vulnerability",
                  "OSBundleAllowUserLoad asks macOS to let non-root users load this kext. Recent macOS versions require root for kext loading anyway, older ones honoured it - review whether the kext needs it.",
                  "OSBundleAllowUserLoad bittet macOS, auch Nicht-root-Benutzer die Kext laden zu lassen. Neuere macOS-Versionen verlangen trotzdem root, ältere beachteten den Schlüssel - prüfen, ob die Kext ihn braucht."),
    "wx-memory": ("error", "vulnerability",
                  "Kernel memory that is both writable and executable lets any memory-corruption bug turn into running attacker code in the kernel.",
                  "Gleichzeitig beschreib- und ausführbarer Kernel-Speicher macht aus jedem Speicherfehler eingeschleusten Code im Kernel."),
    "unsafe-string": ("warning", "vulnerability",
                      "These copy without a length limit; with input from user space or a device they overflow kernel buffers (panic, or code execution). Use strlcpy/strlcat/snprintf.",
                      "Diese kopieren ohne Längenbegrenzung; mit Eingaben aus dem User-Space oder von Geräten laufen Kernel-Puffer über (Panic oder Codeausführung). strlcpy/strlcat/snprintf verwenden."),
    "user-client": ("warning", "vulnerability",
                    "An IOUserClient is a kernel interface user processes can call. Every method has to check its input sizes and the caller - a missing check is a local privilege escalation.",
                    "Ein IOUserClient ist eine Kernel-Schnittstelle, die Prozesse aufrufen können. Jede Methode muss Eingabegrößen und Aufrufer prüfen - sonst lokale Rechteausweitung."),
}


# ----------------------------------------------------------------------------
# Reading kexts
# ----------------------------------------------------------------------------

class Kext:
    """One kext bundle: where it is, its Info.plist and its executable."""

    def __init__(self, archive: str, path: str, info, executable, exe_name, problems: list) -> None:
        self.archive = archive          # repo-relative zip or folder
        self.path = path                # X.kext (or Outer.kext/Contents/PlugIns/X.kext)
        self.info = info if isinstance(info, dict) else {}
        self.executable = executable    # bytes or None
        self.exe_name = exe_name
        self.problems = problems        # bundle problems found while reading

    @property
    def bundle_id(self) -> str:
        value = self.info.get("CFBundleIdentifier")
        return value if isinstance(value, str) else ""

    @property
    def name(self) -> str:
        return PurePosixPath(self.path).name


def _bundles(names) -> list:
    """Kext bundle prefixes in a list of paths ("a/X.kext/Contents/Info.plist" -> "a/X.kext")."""
    found = set()
    for name in names:
        if name.startswith("__MACOSX/") or "/._" in name:
            continue
        match = re.match(r"^(.*?\.kext(?:/Contents/PlugIns/[^/]+\.kext)*)/Contents/Info\.plist$", name)
        if match:
            found.add(match.group(1))
    return sorted(found)


def _read_bundle(archive: str, prefix: str, read, names: set) -> Kext:
    problems = []
    info = None
    try:
        data = read(f"{prefix}/Contents/Info.plist", MAX_PLIST_BYTES)
        info = plistlib.loads(data)
        if not isinstance(info, dict):
            problems.append("Info.plist isn't a dictionary")
    except (ValueError, plistlib.InvalidFileException, KeyError, OSError) as error:
        problems.append(f"Info.plist can't be read: {error}")
    info = info if isinstance(info, dict) else {}
    executable = exe_name = None
    exe = info.get("CFBundleExecutable")
    if exe is not None:
        if not isinstance(exe, str) or "/" in exe or not exe:
            problems.append(f"CFBundleExecutable {exe!r} isn't a file name")
        elif f"{prefix}/Contents/MacOS/{exe}" not in names:
            problems.append(f"CFBundleExecutable is {exe!r}, but Contents/MacOS/{exe} isn't in the bundle")
        else:
            exe_name = exe
            try:
                executable = read(f"{prefix}/Contents/MacOS/{exe}", MAX_ENTRY_BYTES)
            except (ValueError, KeyError, OSError) as error:
                problems.append(f"Contents/MacOS/{exe} can't be read: {error}")
    inner = prefix.split("/")
    path = "/".join(inner[next(i for i, p in enumerate(inner) if p.endswith(".kext")):])
    return Kext(archive, path, info, executable, exe_name, problems)


def read_kexts(root: Path, fatal: list) -> list:
    base = root / KEXTS_DIR
    if not base.is_dir():
        fatal.append(f"{KEXTS_DIR} is missing")
        return []
    kexts = []
    for item in sorted(base.rglob("*")):
        if item.is_symlink():
            continue
        rel = item.relative_to(root).as_posix()
        if item.is_file() and item.suffix.lower() == ".zip":
            try:
                with zipfile.ZipFile(item) as archive:
                    infos = {i.filename: i for i in archive.infolist()}
                    if len(infos) > MAX_ENTRIES:
                        fatal.append(f"{rel}: more than {MAX_ENTRIES} entries")
                        continue

                    def read(name, limit, archive=archive, infos=infos):
                        entry = infos[name]
                        if entry.file_size > limit:
                            raise ValueError(f"{name} is larger than {limit >> 20} MiB")
                        return archive.read(entry)

                    for prefix in _bundles(infos):
                        kexts.append(_read_bundle(rel, prefix, read, set(infos)))
            except (zipfile.BadZipFile, OSError) as error:
                fatal.append(f"{rel}: can't be opened as a zip ({error})")
        elif item.is_dir() and item.suffix == ".kext" and not any(p.suffix == ".kext" for p in item.parents):
            files = {p.relative_to(item.parent).as_posix(): p for p in item.rglob("*") if p.is_file() and not p.is_symlink()}

            def read(name, limit, files=files):
                path = files[name]
                if path.stat().st_size > limit:
                    raise ValueError(f"{name} is larger than {limit >> 20} MiB")
                return path.read_bytes()

            for prefix in _bundles(files):
                kexts.append(_read_bundle(item.parent.relative_to(root).as_posix() + "/", prefix, read, set(files)))
    return kexts


# ----------------------------------------------------------------------------
# Mach-O
# ----------------------------------------------------------------------------

class Slice:
    def __init__(self, data: bytes) -> None:
        if len(data) < 28:
            raise ValueError("too short for a Mach-O header")
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic not in (MH_MAGIC_64, MH_MAGIC):
            raise ValueError(f"not a little-endian Mach-O (magic {magic:#x})")
        wide = magic == MH_MAGIC_64
        _, self.cputype, _, self.filetype, ncmds, sizeofcmds, _ = struct.unpack_from("<IiiIIII", data, 0)
        offset = 32 if wide else 28
        if offset + sizeofcmds > len(data):
            raise ValueError("load commands run past the end of the file")
        self.segments, self.undefined, self.strings = [], set(), data
        end = offset + sizeofcmds
        for _ in range(ncmds):
            if offset + 8 > end:
                raise ValueError("load command runs past the load command area")
            cmd, size = struct.unpack_from("<II", data, offset)
            if size < 8 or offset + size > end:
                raise ValueError(f"load command {cmd:#x} has an invalid size {size}")
            if cmd in (LC_SEGMENT_64, LC_SEGMENT):
                name = data[offset + 8:offset + 24].split(b"\0")[0].decode("latin1")
                if cmd == LC_SEGMENT_64:
                    _, _, fileoff, filesize, maxprot, initprot = struct.unpack_from("<QQQQii", data, offset + 24)
                else:
                    _, _, fileoff, filesize, maxprot, initprot = struct.unpack_from("<IIIIii", data, offset + 24)
                if filesize and fileoff + filesize > len(data):
                    raise ValueError(f"segment {name} runs past the end of the file")
                self.segments.append((name, maxprot, initprot))
            elif cmd == LC_SYMTAB:
                symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, offset + 8)
                entry = 16 if wide else 12
                if symoff + nsyms * entry > len(data) or stroff + strsize > len(data):
                    raise ValueError("symbol table runs past the end of the file")
                for i in range(nsyms):
                    strx, n_type = struct.unpack_from("<IB", data, symoff + i * entry)
                    if n_type & N_EXT and n_type & N_TYPE == N_UNDF and strx < strsize:
                        raw = data[stroff + strx:data.find(b"\0", stroff + strx)]
                        self.undefined.add(raw.decode("latin1"))
            offset += size


def macho_slices(data: bytes) -> dict:
    """{cputype: Slice} - raises ValueError for damaged files."""
    if len(data) < 8:
        raise ValueError("too short for a Mach-O file")
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        count = struct.unpack_from(">I", data, 4)[0]
        if not 0 < count <= 32:
            raise ValueError(f"fat header lists {count} architectures")
        step = 32 if magic == FAT_MAGIC_64 else 20
        slices = {}
        for i in range(count):
            at = 8 + i * step
            if at + step > len(data):
                raise ValueError("fat header runs past the end of the file")
            if magic == FAT_MAGIC_64:
                cputype, _, off, size = struct.unpack_from(">iiQQ", data, at)
            else:
                cputype, _, off, size = struct.unpack_from(">iiII", data, at)
            if off + size > len(data):
                raise ValueError(f"architecture {cputype:#x} runs past the end of the file")
            slices[cputype] = Slice(data[off:off + size])
        return slices
    single = Slice(data)
    return {single.cputype: single}


# ----------------------------------------------------------------------------
# Versions
# ----------------------------------------------------------------------------

def parse_version(value):
    """Kext version as a comparable tuple, or None if the kernel couldn't parse it."""
    if not isinstance(value, str):
        return None
    match = KEXT_VERSION_RE.match(value.strip())
    if not match:
        return None
    major, minor, rev, stage, level = match.groups()
    return (int(major), int(minor or 0), int(rev or 0), STAGES[stage], int(level or 0))


# ----------------------------------------------------------------------------
# Checks
# ----------------------------------------------------------------------------

def _finding(kext: Kext, rule: str, key: str, detail: str) -> dict:
    severity, kind, _, _ = RULES[rule]
    return {"rule": rule, "severity": severity, "kind": kind, "archive": kext.archive, "kext": kext.path,
            "bundle_id": kext.bundle_id, "detail": detail,
            # Stable across version bumps of the archive, so the base branch's finding matches the PR's
            "key": f"{rule}|{kext.bundle_id or kext.path}|{PurePosixPath(kext.archive).parent}|{key}"}


def check_kext(kext: Kext, providers: dict) -> list:
    out = [_finding(kext, "bundle", problem.split(":")[0], problem) for problem in kext.problems]
    info = kext.info
    if not info:
        return out
    if not kext.bundle_id:
        out.append(_finding(kext, "bundle", "id", "no CFBundleIdentifier"))
    if info.get("CFBundlePackageType", "KEXT") != "KEXT":
        out.append(_finding(kext, "bundle", "type", f"CFBundlePackageType is {info.get('CFBundlePackageType')!r}, not 'KEXT'"))
    if parse_version(info.get("CFBundleVersion")) is None:
        out.append(_finding(kext, "version", "format", f"CFBundleVersion {info.get('CFBundleVersion')!r} isn't a valid kext version"))
    if info.get("OSBundleAllowUserLoad") is True:
        out.append(_finding(kext, "user-load", "", "OSBundleAllowUserLoad is true"))

    # The arch-specific key wins over the plain one for that architecture (IOS3XeFamily uses it)
    libraries = info.get("OSBundleLibraries_x86_64", info.get("OSBundleLibraries"))
    libraries = libraries if isinstance(libraries, dict) else {}
    if kext.executable is not None and not libraries:
        out.append(_finding(kext, "no-libraries", "", "has an executable but no OSBundleLibraries"))
    for dep, required in sorted(libraries.items()):
        if KERNEL_PROVIDED.match(dep) or dep not in providers and dep.startswith("com.apple."):
            continue   # provided by the kernel or by macOS itself - needs a KDK to check
        want = parse_version(required)
        candidates = providers.get(dep, [])
        if not candidates:
            out.append(_finding(kext, "dependency", dep, f"needs {dep} {required}, which no shipped kext provides"))
            continue
        if want is None:
            out.append(_finding(kext, "dependency", dep, f"requires {dep} at version {required!r}, which isn't a valid kext version"))
            continue
        ok, why = False, []
        for other in candidates:
            have = parse_version(other.info.get("CFBundleVersion"))
            compat = parse_version(other.info.get("OSBundleCompatibleVersion"))
            label = f"{other.archive} has {other.info.get('CFBundleVersion')}"
            if compat is None:
                why.append(f"{label} without OSBundleCompatibleVersion (not usable as a library)")
            elif have is None or have < want:
                why.append(f"{label} (older than required)")
            elif compat > want:
                why.append(f"{label}, compatible only from {other.info.get('OSBundleCompatibleVersion')}")
            else:
                ok = True
        if not ok:
            out.append(_finding(kext, "dependency", dep, f"needs {dep} {required}; " + "; ".join(sorted(set(why)))))

    x86 = None
    if kext.executable is not None:
        try:
            slices = macho_slices(kext.executable)
            x86 = slices.get(CPU_TYPE_X86_64)
            if x86 is None:
                out.append(_finding(kext, "x86_64", "", f"Contents/MacOS/{kext.exe_name} has no x86_64 code"))
        except (ValueError, struct.error) as error:
            out.append(_finding(kext, "macho", "", f"Contents/MacOS/{kext.exe_name}: {error}"))
    if x86 is not None:
        for name, maxprot, initprot in x86.segments:
            if initprot & VM_PROT_WRITE and initprot & VM_PROT_EXECUTE:
                out.append(_finding(kext, "wx-memory", name, f"segment {name or '(unnamed)'} is mapped writable and executable"))
        unsafe = sorted(s for s in x86.undefined if s in UNSAFE_STRING)
        if unsafe:
            out.append(_finding(kext, "unsafe-string", ",".join(unsafe), "imports " + ", ".join(s.lstrip("_") for s in unsafe)))

    personalities = info.get("IOKitPersonalities")
    personalities = personalities if isinstance(personalities, dict) else {}
    for pname, personality in sorted(personalities.items()):
        if not isinstance(personality, dict):
            continue
        target = personality.get("CFBundleIdentifier", kext.bundle_id)
        ioclass = personality.get("IOClass")
        # Only when the class can't come from anywhere else: the kext links against
        # nothing but the kernel, and the class isn't one of the kernel's own (IO*, OS*).
        # Not "\0name\0": the linker merges a string into the tail of a longer one.
        if (target == kext.bundle_id and kext.executable is not None and isinstance(ioclass, str) and ioclass
                and not ioclass.startswith(("IO", "OS")) and all(KERNEL_PROVIDED.match(d) for d in libraries)
                and ioclass.encode() + b"\0" not in kext.executable):
            out.append(_finding(kext, "ioclass", f"{pname}|{ioclass}", f"personality {pname!r}: IOClass {ioclass} isn't in the kext's binary"))
        user_client = personality.get("IOUserClientClass")
        if isinstance(user_client, str) and user_client:
            out.append(_finding(kext, "user-client", user_client, f"personality {pname!r} publishes user client {user_client}"))
    return out


def check_pairs(kexts: list) -> list:
    """DEBUG and RELEASE zips of one kext should hold the same kexts at the same versions."""
    out, variants = [], {}
    for kext in kexts:
        match = re.match(r"^(.*)-(DEBUG|RELEASE)\.zip$", kext.archive, re.IGNORECASE)
        if match:
            variants.setdefault(match.group(1), {}).setdefault(match.group(2).upper(), {})[kext.path] = kext
    for _, pair in sorted(variants.items()):
        if len(pair) != 2:
            continue
        debug, release = pair["DEBUG"], pair["RELEASE"]
        for path in sorted(set(debug) | set(release)):
            if path not in debug or path not in release:
                kext = release.get(path) or debug.get(path)
                missing = "DEBUG" if path not in debug else "RELEASE"
                out.append(_finding(kext, "pair", "missing", f"{path} isn't in the {missing} zip"))
                continue
            a, b = (debug[path].info.get(k) for k in ("CFBundleVersion", "CFBundleIdentifier")), \
                   (release[path].info.get(k) for k in ("CFBundleVersion", "CFBundleIdentifier"))
            a, b = tuple(a), tuple(b)
            if a != b:
                out.append(_finding(release[path], "pair", "differs",
                                    f"DEBUG has {a[1]} {a[0]}, RELEASE has {b[1]} {b[0]}"))
    return out


def run_tree(root: Path) -> dict:
    fatal = []
    kexts = read_kexts(root, fatal)
    providers = {}
    for kext in kexts:
        if kext.bundle_id:
            providers.setdefault(kext.bundle_id, []).append(kext)
    findings = []
    for kext in kexts:
        findings += check_kext(kext, providers)
    findings += check_pairs(kexts)
    # One finding per key (DEBUG and RELEASE zips often share it); keep every archive
    merged = {}
    for f in findings:
        if f["key"] in merged:
            if f["archive"] not in merged[f["key"]]["archives"]:
                merged[f["key"]]["archives"].append(f["archive"])
        else:
            merged[f["key"]] = dict(f, archives=[f["archive"]])
    return {"fatal": "; ".join(fatal) or None, "kexts": len(kexts),
            "findings": sorted(merged.values(), key=lambda f: (f["severity"] != "error", f["kind"], f["rule"], f["key"]))}


# ----------------------------------------------------------------------------
# Reports
# ----------------------------------------------------------------------------

def _code(value) -> str:
    """Inline code for untrusted text (from a PR's plists): no backticks, no mentions, one line."""
    text = re.sub(r"\s+", " ", str(value)).replace("`", "'").replace("@", "@\u200b")[:300].replace("|", "\\|")
    return f"`{text}`"


def _table(findings: list) -> str:
    rows = ["| | Kind | Kext | Archive | Finding |", "|---|---|---|---|---|"]
    for f in findings:
        icon = "❌" if f["severity"] == "error" else "⚠️"
        archives = "<br>".join(_code(a) for a in f["archives"][:4]) + (f" +{len(f['archives']) - 4}" if len(f["archives"]) > 4 else "")
        rows.append(f"| {icon} | {f['kind']}: {f['rule']} | {_code(f['bundle_id'] or f['kext'])} | {archives} | {_code(f['detail'])} |")
    return "\n".join(rows) + "\n"


def _explain(findings: list) -> str:
    rules = sorted({f["rule"] for f in findings}, key=list(RULES).index)
    if not rules:
        return ""
    lines = ["<details><summary>What these mean on a real Mac / Was das auf einem echten Mac bedeutet</summary>\n"]
    for rule in rules:
        severity, kind, en, de = RULES[rule]
        lines.append(f"- **{rule}** ({kind}, {severity}): {en}  \n  _{de}_")
    lines.append("\n</details>\n")
    return "\n".join(lines) + "\n"


def render(result: dict, mode: str) -> str:
    findings = result["findings"]
    errors = [f for f in findings if f["severity"] == "error"]
    warnings = [f for f in findings if f["severity"] != "error"]
    out = []
    if result.get("fatal"):
        out.append(f"## ❌ Some kexts could not be read\n\n{_code(result['fatal'])}\n")
    if mode == "pr":
        new = [f for f in findings if f.get("new")]
        new_errors = [f for f in new if f["severity"] == "error"]
        known = [f for f in findings if not f.get("new")]
        fixed = result.get("fixed", [])
        if not new and not result.get("fatal"):
            out.append("✅ This PR adds no kext bugs or vulnerabilities.\n\n"
                       "✅ Dieser PR fügt keine Kext-Fehler oder -Schwachstellen hinzu.\n")
        if new:
            out.append(f"### {'❌' if new_errors else '⚠️'} Added by this PR ({len(new_errors)} error(s), {len(new) - len(new_errors)} warning(s))\n")
            out.append(_table(new))
            out.append(_explain(new))
        if fixed:
            out.append(f"### ✅ Fixed by this PR ({len(fixed)})\n")
            out.append(_table(fixed))
        if known:
            out.append(f"<details><summary>Already on the base branch ({len(known)}) - not caused by this PR</summary>\n\n{_table(known)}\n</details>\n")
        return "\n".join(out)
    out.append(f"Checked {result['kexts']} kexts in `{KEXTS_DIR}`: {len(errors)} error(s), {len(warnings)} warning(s).\n")
    if errors:
        out.append(f"### ❌ Errors - can stop a kext from loading on a real Mac, or open a security hole ({len(errors)})\n")
        out.append(_table(errors))
    if warnings:
        out.append(f"### ⚠️ Warnings - likely bugs or risky code to review ({len(warnings)})\n")
        out.append(_table(warnings))
    out.append(_explain(findings))
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=".", help="tree to check")
    parser.add_argument("--baseline", help="base branch tree; only findings not in it count as new")
    parser.add_argument("--json")
    parser.add_argument("--summary", help="markdown for the job summary / PR comment")
    parser.add_argument("--issue", help="markdown for the tracking issue (main)")
    args = parser.parse_args()

    base = {}
    try:
        result = run_tree(Path(args.root))
        if args.baseline:
            base = run_tree(Path(args.baseline))
            base_keys = {f["key"] for f in base["findings"]}
            pr_keys = {f["key"] for f in result["findings"]}
            for f in result["findings"]:
                f["new"] = f["key"] not in base_keys
            result["fixed"] = [f for f in base["findings"] if f["key"] not in pr_keys]
    except Exception as error:  # noqa: BLE001 - report any crash as "could not run", exit 2
        print(f"::error::The kext check could not run: {error!r}", file=sys.stderr)
        if args.json:
            Path(args.json).write_text(json.dumps({"fatal": f"crashed: {error!r}", "findings": []}), encoding="utf-8")
        return 2

    mode = "pr" if args.baseline else "tree"
    report = render(result, mode)
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=1), encoding="utf-8")
    if args.summary:
        Path(args.summary).write_text("## Kext bugs and vulnerabilities\n\n" + report, encoding="utf-8")
    if args.issue:
        Path(args.issue).write_text(render(result, "tree"), encoding="utf-8")
    print(report)

    if result.get("fatal") and not result["kexts"]:
        return 2
    counted = [f for f in result["findings"] if f["severity"] == "error" and f.get("new", True)]
    # An archive that can't be opened ships broken; in a PR only if the base branch's opens
    unreadable = result.get("fatal") and (not args.baseline or result["fatal"] != base.get("fatal"))
    return 1 if counted or unreadable else 0


if __name__ == "__main__":
    sys.exit(main())
