"""
check_kexts.py: find bugs and vulnerabilities in the kexts BridgePatcher ships.

Every kext under payloads/Kexts (inside the .zip archives, and loose .kext folders)
is read statically: its Info.plist, its Mach-O executable (load commands, symbols and
relocations) and its kernel range in payloads/Config/config.plist. Nothing is extracted to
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
  x86_64h       error    the only Intel code is x86_64h (Haswell+): pre-Haswell Macs
                         can't load it
  unresolved    error    the code calls a symbol of a declared bundled dependency
                         (Lilu, IOSkywalkFamily, ...) that the bundled version doesn't
                         export: "symbol not found" when the kernel links it. Symbols
                         only reached through vtables are skipped - the kernel patches
                         those by vtable slot, not by name
  undeclared    error    uses symbols only a bundled kext exports without listing it
                         in OSBundleLibraries (only when no unbundled Apple dependency
                         could provide them)
  kernel-version error   payloads/Config/config.plist injects the kext from a
                         MinKernel older than the com.apple.kpi.* version it requires
                         (warning when there is no MinKernel at all; the EFI builder's
                         few overrides in code aren't seen)
  no-libraries  error    kext has code but no OSBundleLibraries(_x86_64) (can't be linked)
  dependency    error    a non-kernel dependency (Lilu, IO80211FamilyLegacy, ...) that
                         no shipped kext provides at a compatible version: the shipped
                         one is older than required, or its OSBundleCompatibleVersion
                         is newer than required, or it isn't a library at all
  ioclass       warning  a personality's IOClass isn't in the kext's own binary, so
                         the driver can never start
  pair          warning  the DEBUG and RELEASE zips of one kext ship different kexts
                         or versions
  user-load     warning  OSBundleAllowUserLoad is true (non-root loading on older macOS),
                         except for kexts in USER_LOAD_NEEDED that need it on purpose
  wx-memory     error    a segment is writable and executable at the same time
                         (W^X broken: kernel memory an exploit can write code into)
  no-stack-protector warning  no __stack_chk_fail: stack overflows aren't caught
  unsafe-string warning  imports strcpy/strcat/sprintf/vsprintf - unbounded copies
                         into kernel memory, the classic kernel buffer overflow
  user-client   warning  publishes an IOUserClient (IOUserClientClass): a kernel
                         interface any process can call - review its input checks

no-stack-protector, unsafe-string and user-client can only be fixed by changing the
source and rebuilding. They're only reported for kexts that licenses/kexts.json lists
under open_source (licence and source URL known) and for the project's own kexts (the
not_checked group marked "own": true), even where their source isn't public. For
Apple's and other closed-source kexts nothing could be done about them, so they're left
out of every report. If the manifest can't be read, they're reported for every kext.

Pull requests: run on the PR's files with --baseline <base checkout>; only findings the
PR adds fail it, ones already on the base branch are listed separately.

Exit codes: 0 no new errors, 1 new errors, 2 the check could not run.

Usage:
  check_kexts.py --root DIR [--baseline DIR] [--json FILE] [--summary FILE]
                 [--issue FILE] [--comment FILE]
"""

import argparse
import fnmatch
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
LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB = 0x1, 0x19, 0x2, 0xB
VM_PROT_WRITE, VM_PROT_EXECUTE = 0x2, 0x4
N_TYPE, N_UNDF, N_SECT, N_EXT, N_STAB = 0x0E, 0x0, 0x0E, 0x01, 0xE0
S_ATTR_CODE = 0x80000400                      # S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
SECTION_TYPE, SYMBOL_POINTERS = 0xFF, (0x6, 0x7)   # S_NON_LAZY_ / S_LAZY_SYMBOL_POINTERS
CPU_SUBTYPE_X86_64_H = 8                      # Haswell and newer only
CPU_SUBTYPE_MASK = 0x00FFFFFF

UNSAFE_STRING = ("_strcpy", "_strcat", "_sprintf", "_vsprintf")
STACK_CHK = "___stack_chk_fail"
CONFIG_PLIST = "payloads/Config/config.plist"
LICENSE_MANIFEST = "licenses/kexts.json"
# Kexts that need OSBundleAllowUserLoad on purpose: not flagged by the user-load rule
USER_LOAD_NEEDED = {
    "com.apple.kec.slavcrypto",   # corecrypto_T1: non-root users have to be able to load it on older macOS
}
# Only fixable by changing the source and rebuilding the kext
REBUILD_ONLY = {"no-stack-protector", "unsafe-string", "user-client"}
OLDEST_64BIT_DARWIN = 11
CXX_CLASS_RE = re.compile(r"^__ZN(?:K)?(\d+)")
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
    "x86_64h": ("error", "bug",
                "The only Intel code is built for Haswell and newer (x86_64h). Macs with older CPUs (Ivy Bridge, Sandy Bridge, Nehalem, Penryn) can't load the kext.",
                "Der einzige Intel-Code ist nur für Haswell und neuer (x86_64h). Macs mit älteren CPUs (Ivy Bridge, Sandy Bridge, Nehalem, Penryn) können die Kext nicht laden."),
    "unresolved": ("error", "bug",
                   "The kext calls code that the bundled version of its dependency doesn't contain. The kernel linker stops with \"symbol not found\", the kext isn't loaded, and if OpenCore injects it the Mac can panic at boot.",
                   "Die Kext ruft Code auf, den die mitgelieferte Version ihrer Abhängigkeit nicht enthält. Der Kernel-Linker bricht mit \"symbol not found\" ab; von OpenCore injiziert kann der Mac beim Start abstürzen."),
    "undeclared": ("error", "bug",
                   "The kext uses code from another bundled kext without listing it in OSBundleLibraries. The kernel doesn't load that kext first, so linking fails whenever the other kext isn't already loaded.",
                   "Die Kext nutzt Code einer anderen mitgelieferten Kext, ohne sie in OSBundleLibraries anzugeben. Der Kernel lädt diese dann nicht zuerst, das Linken scheitert, wenn sie nicht schon geladen ist."),
    "kernel-version": ("error", "bug",
                       "OpenCore injects the kext into a macOS whose kernel is older than the KPI version the kext requires, so it fails to load there.",
                       "OpenCore injiziert die Kext in ein macOS, dessen Kernel älter ist als die verlangte KPI-Version - dort lädt sie nicht."),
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
    "no-stack-protector": ("warning", "vulnerability",
                           "Built without stack protection (no __stack_chk_fail): a stack buffer overflow in this kext overwrites the return address silently instead of stopping with a panic - the easiest kind of kernel exploit.",
                           "Ohne Stack-Schutz gebaut (kein __stack_chk_fail): ein Stack-Pufferüberlauf überschreibt die Rücksprungadresse unbemerkt statt mit einer Panic abzubrechen - die einfachste Art Kernel-Exploit."),
    "user-client": ("warning", "vulnerability",
                    "An IOUserClient is a kernel interface user processes can call. Every method has to check its input sizes and the caller - a missing check is a local privilege escalation.",
                    "Ein IOUserClient ist eine Kernel-Schnittstelle, die Prozesse aufrufen können. Jede Methode muss Eingabegrößen und Aufrufer prüfen - sonst lokale Rechteausweitung."),
}


# Per rule: a title, what the problem or vulnerability is on a real Mac (who can trigger it
# and what happens), how to fix it, and the same in German. Shown with every finding in the
# PR comment and the tracking issue.
RULE_TEXT = {
    "bundle": {
        "title": "Incomplete kext bundle",
        "what": "macOS reads Info.plist to know what the kext is and where its code is. If Info.plist is missing or broken, or CFBundleExecutable names a file that isn't in Contents/MacOS, the kext is rejected and never loads - whatever it was for (Wi-Fi, keyboard, booting a patched macOS) doesn't work.",
        "fix": "Repackage the kext from its release build: Info.plist with CFBundleIdentifier and CFBundlePackageType KEXT, and the executable at Contents/MacOS/<CFBundleExecutable>.",
        "de": "Info.plist fehlt/ist kaputt oder die ausführbare Datei fehlt - macOS lehnt die Kext ab, ihre Funktion fehlt. Lösung: Kext aus dem Release-Build neu verpacken.",
    },
    "macho": {
        "title": "Damaged executable",
        "what": "The Mach-O file is cut off or its headers point outside the file. The kernel linker refuses it; when OpenCore injects such a kext into the kernel at boot, the Mac can fail to boot.",
        "fix": "Replace the file with an intact copy of the release (re-download, check the zip isn't corrupted) or rebuild it.",
        "de": "Die ausführbare Datei ist abgeschnitten oder fehlerhaft - der Kernel lehnt sie ab, injiziert kann der Mac nicht starten. Lösung: intakte Kopie verwenden oder neu bauen.",
    },
    "x86_64": {
        "title": "No Intel code",
        "what": "Every Mac BridgePatcher supports has an Intel CPU, so the kext needs x86_64 code. Without it the kext can't load on any of them.",
        "fix": "Rebuild with the x86_64 architecture (ARCHS = x86_64).",
        "de": "Kein x86_64-Code - auf keinem unterstützten (Intel-)Mac ladbar. Lösung: mit x86_64 neu bauen.",
    },
    "x86_64h": {
        "title": "Only Haswell code (x86_64h)",
        "what": "x86_64h code may use instructions only Haswell and newer CPUs have. macOS only loads it on those CPUs, so Macs with Ivy Bridge, Sandy Bridge, Nehalem or Penryn CPUs can't load the kext.",
        "fix": "Rebuild with plain x86_64 (an extra x86_64h slice next to it is fine).",
        "de": "Nur x86_64h-Code (Haswell+) - Macs mit älteren CPUs können die Kext nicht laden. Lösung: mit normalem x86_64 bauen.",
    },
    "no-libraries": {
        "title": "Code without dependencies",
        "what": "A kext with code has to say which kernel interfaces it links against (OSBundleLibraries). Without that list the kernel can't link it, so it never loads.",
        "fix": "Add OSBundleLibraries with the com.apple.kpi.* (and other) bundles the kext uses.",
        "de": "Kext mit Code, aber ohne OSBundleLibraries - kann nicht gelinkt werden. Lösung: OSBundleLibraries ergänzen.",
    },
    "dependency": {
        "title": "Dependency not shipped at a compatible version",
        "what": "The kext needs another kext (Lilu, IO80211FamilyLegacy, ...) at a certain version. The bundled copy is older than that, or declares it isn't compatible that far back (OSBundleCompatibleVersion), or isn't usable as a library at all. macOS then refuses to load the kext.",
        "fix": "Ship a version of the dependency that satisfies the requirement, or use a build of this kext made against the bundled one.",
        "de": "Benötigte Kext fehlt in kompatibler Version - macOS lädt die Kext nicht. Lösung: passende Version der Abhängigkeit mitliefern.",
    },
    "unresolved": {
        "title": "Calls code the bundled dependency doesn't have",
        "what": "The kext's code calls a function of a bundled dependency (for example a Lilu API) that the bundled version doesn't export - typically the kext was built against a newer version. When the kernel links it, it stops with \"symbol not found\" and the kext isn't loaded; injected by OpenCore this can also panic at boot.",
        "fix": "Update the dependency to the version the kext was built for, or use a build of the kext made against the bundled version.",
        "de": "Die Kext ruft Funktionen auf, die die mitgelieferte Abhängigkeit nicht hat - \"symbol not found\", Kext lädt nicht, ggf. Panic. Lösung: Abhängigkeit aktualisieren oder passenden Build verwenden.",
    },
    "undeclared": {
        "title": "Uses another kext without declaring it",
        "what": "The kext calls code that only another bundled kext provides but doesn't list it in OSBundleLibraries. The kernel then doesn't load that kext first, so linking fails (or depends on load order luck).",
        "fix": "Add the other kext's bundle identifier and the required version to OSBundleLibraries.",
        "de": "Nutzt Code einer anderen Kext, ohne sie als Abhängigkeit anzugeben - Linken scheitert je nach Ladereihenfolge. Lösung: in OSBundleLibraries eintragen.",
    },
    "kernel-version": {
        "title": "Injected into macOS versions it can't load on",
        "what": "The kext requires kernel interfaces (com.apple.kpi.*) of a certain Darwin version, but config.plist lets OpenCore inject it into older macOS versions too. There it fails to load; OpenCore logs an error and the feature it provides is missing.",
        "fix": "Set MinKernel for this kext in payloads/Config/config.plist (or in the EFI builder) to the Darwin version it requires.",
        "de": "Wird in ältere macOS-Versionen injiziert, als die Kext unterstützt - lädt dort nicht. Lösung: MinKernel in config.plist passend setzen.",
    },
    "ioclass": {
        "title": "Driver class not in the kext",
        "what": "A personality in Info.plist names a driver class (IOClass) the kext's code doesn't contain, so IOKit can't start the driver for its device.",
        "fix": "Make IOClass match the class the kext defines (OSDefineMetaClassAndStructors), or remove the personality.",
        "de": "Die in IOClass genannte Treiberklasse fehlt in der Kext - der Treiber startet nie. Lösung: IOClass korrigieren.",
    },
    "version": {
        "title": "Unreadable version",
        "what": "The kernel compares CFBundleVersion to resolve dependencies. A version it can't read can keep this kext, or kexts that depend on it, from loading.",
        "fix": "Use a version like 1.2.3 (optionally with a d/a/b/fc stage such as 1.2.3b4).",
        "de": "CFBundleVersion nicht lesbar - Abhängigkeiten können scheitern. Lösung: Version wie 1.2.3 verwenden.",
    },
    "pair": {
        "title": "DEBUG and RELEASE builds differ",
        "what": "The DEBUG zip should be the same kext as the RELEASE zip, just with logging. If they differ, switching to DEBUG kexts to investigate a problem loads different code than users run.",
        "fix": "Take both zips from the same release.",
        "de": "DEBUG- und RELEASE-Zip enthalten unterschiedliche Kexts/Versionen. Lösung: beide aus demselben Release nehmen.",
    },
    "user-load": {
        "title": "Non-root users may load it (OSBundleAllowUserLoad)",
        "what": "This key asks macOS to let users without admin rights load the kext. On macOS versions that honour it, any local user or malware running as that user can put this kernel code into memory on demand and then attack any bug in it - a way into the kernel without an admin password. Recent macOS versions require root for loading kexts anyway, so the risk is mainly on older ones.",
        "fix": "Remove OSBundleAllowUserLoad from Info.plist. Kexts that OpenCore injects or that root patching installs never need it.",
        "de": "Schwachstelle: Benutzer ohne Admin-Rechte dürfen die Kext laden (auf macOS-Versionen, die den Schlüssel beachten) und dann deren Fehler angreifen. Lösung: Schlüssel entfernen - von OpenCore injizierte Kexts brauchen ihn nie.",
    },
    "wx-memory": {
        "title": "Writable and executable kernel memory",
        "what": "A segment is mapped writable and executable at once, which breaks W^X. Normally an attacker who finds a memory-corruption bug in the kernel can only change data; with W+X memory they can write their own machine code there and run it with full kernel rights - bypassing SIP and every other protection on the Mac.",
        "fix": "Rebuild without RWX segments: check the linker flags (-segprot, custom sections) and keep code read-only.",
        "de": "Schwachstelle: Kernel-Speicher ist gleichzeitig beschreib- und ausführbar - jeder Speicherfehler wird zu eingeschleustem Code mit vollen Kernel-Rechten (SIP umgangen). Lösung: ohne RWX-Segmente neu bauen.",
    },
    "no-stack-protector": {
        "title": "No stack protector",
        "what": "The stack protector puts a random value (canary) between a function's local buffers and its return address and panics if it was overwritten. These kexts have no such check, so if any of their functions copies too much data - from a device, NVRAM, a boot-arg or a user-space request - into a local buffer, the return address is silently overwritten. Whoever controls that data can redirect the kernel to their own code: full control of the Mac, past SIP. It is a missing safety net, not proof of a bug - and clang only adds canaries to functions with local arrays, so a kext without any has nothing to protect.",
        "fix": "Rebuild with -fstack-protector-strong (in Xcode under Other C Flags), or ask upstream for such a build.",
        "de": "Schwachstelle: kein Stack-Schutz - ein zu langer Wert in einem lokalen Puffer überschreibt unbemerkt die Rücksprungadresse; wer die Daten kontrolliert, kann eigenen Code im Kernel ausführen. Lösung: mit -fstack-protector-strong neu bauen.",
    },
    "unsafe-string": {
        "title": "Unbounded string copies (strcpy, strcat, sprintf)",
        "what": "These functions copy until the end of the source string, however small the destination is. If the source can be longer than the buffer - a device name, an IOKit property set from user space, NVRAM, a file name - the copy overflows kernel memory: a panic at best, kernel code execution at worst, depending on who controls that string.",
        "fix": "Replace them with strlcpy, strlcat and snprintf with the destination size (sizeof(buffer)) and handle truncation.",
        "de": "Schwachstelle: Kopieren ohne Längengrenze - ein zu langer String (Gerätename, IOKit-Eigenschaft, NVRAM) überschreibt Kernel-Speicher: Panic oder Codeausführung. Lösung: strlcpy/strlcat/snprintf mit Puffergröße.",
    },
    "user-client": {
        "title": "Kernel interface reachable from apps (IOUserClient)",
        "what": "An IOUserClient lets processes open a connection to the driver and call its methods with their own numbers and buffers. Every method runs in the kernel, so one missing check - a method index not bounds-checked, an input size trusted, no check of who is calling - lets an ordinary app or malware get kernel rights (local privilege escalation). The finding means the interface exists and needs that review - it isn't a confirmed bug.",
        "fix": "Review the user client: restrict who may open it (root or an entitlement in newUserClient/initWithTask), bounds-check the method selector against the dispatch table, check every input size.",
        "de": "Zu prüfen: Über einen IOUserClient können Apps Methoden im Kernel aufrufen - fehlt eine Prüfung (Index, Eingabegröße, Aufrufer), wird daraus Rechteausweitung. Kein bestätigter Fehler, sondern Prüfauftrag.",
    },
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
        self.slices, self.macho_error = {}, None
        if executable is not None:
            try:
                self.slices = macho_slices(executable)
            except (ValueError, struct.error) as error:
                self.macho_error = str(error)

    @property
    def x86(self):
        return self.slices.get(CPU_TYPE_X86_64)

    @property
    def libraries(self) -> dict:
        # The arch-specific key wins over the plain one for that architecture (IOS3XeFamily uses it)
        value = self.info.get("OSBundleLibraries_x86_64", self.info.get("OSBundleLibraries"))
        return value if isinstance(value, dict) else {}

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
        _, self.cputype, self.cpusubtype, self.filetype, ncmds, sizeofcmds, _ = struct.unpack_from("<IiiIIII", data, 0)
        offset = 32 if wide else 28
        if offset + sizeofcmds > len(data):
            raise ValueError("load commands run past the end of the file")
        self.segments, self.undefined, self.exported = [], set(), set()
        # Undefined symbols the code refers to directly (relocations in instruction sections).
        # Ones referenced only from vtables are patched by vtable slot when the kernel links
        # the kext, so a different name there isn't a link error. None: no classic relocations.
        self.code_refs = None
        code_relocs, names, sections, extrel, first_segment = [], {}, [], None, None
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
                    vmaddr, _, fileoff, filesize, maxprot, initprot = struct.unpack_from("<QQQQii", data, offset + 24)
                else:
                    vmaddr, _, fileoff, filesize, maxprot, initprot = struct.unpack_from("<IIIIii", data, offset + 24)
                if first_segment is None:
                    first_segment = vmaddr
                if filesize and fileoff + filesize > len(data):
                    raise ValueError(f"segment {name} runs past the end of the file")
                self.segments.append((name, maxprot, initprot))
                header, sect_size = (72, 80) if cmd == LC_SEGMENT_64 else (56, 68)
                nsects = struct.unpack_from("<I", data, offset + header - 8)[0]
                for i in range(nsects):
                    at = offset + header + i * sect_size
                    if at + sect_size > offset + size:
                        raise ValueError(f"section table of {name} runs past its load command")
                    # section(_64): sectname, segname, addr, size, offset, align, reloff, nreloc, flags
                    if cmd == LC_SEGMENT_64:
                        addr, sect_len = struct.unpack_from("<QQ", data, at + 32)
                    else:
                        addr, sect_len = struct.unpack_from("<II", data, at + 32)
                    reloff, nreloc, flags = struct.unpack_from("<III", data, at + (56 if cmd == LC_SEGMENT_64 else 48))
                    # Code, and the GOT/symbol pointers code calls through - not vtables or other data
                    sect_name = data[at:at + 16].split(b"\0")[0]
                    sections.append((addr, sect_len, bool(flags & S_ATTR_CODE) or flags & SECTION_TYPE in SYMBOL_POINTERS
                                     or sect_name in (b"__got", b"__auth_got")))
                    if flags & S_ATTR_CODE and nreloc:
                        if reloff + nreloc * 8 > len(data):
                            raise ValueError(f"relocations of {name} run past the end of the file")
                        code_relocs.append((reloff, nreloc))
            elif cmd == LC_DYSYMTAB:
                extrel = struct.unpack_from("<II", data, offset + 64)   # extreloff, nextrel
            elif cmd == LC_SYMTAB:
                symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, offset + 8)
                entry = 16 if wide else 12
                if symoff + nsyms * entry > len(data) or stroff + strsize > len(data):
                    raise ValueError("symbol table runs past the end of the file")
                for i in range(nsyms):
                    strx, n_type = struct.unpack_from("<IB", data, symoff + i * entry)
                    if not n_type & N_EXT or n_type & N_STAB or strx >= strsize:
                        continue
                    raw = data[stroff + strx:data.find(b"\0", stroff + strx)].decode("latin1")
                    if n_type & N_TYPE == N_UNDF:
                        self.undefined.add(raw)
                        names[i] = raw
                    elif n_type & N_TYPE == N_SECT:
                        self.exported.add(raw)
            offset += size
        # relocation_info: r_address, then r_symbolnum:24 r_pcrel:1 r_length:2 r_extern:1 r_type:4
        def relocs(at, count, base=None):
            if at + count * 8 > len(data):
                raise ValueError("relocations run past the end of the file")
            for j in range(count):
                address, info = struct.unpack_from("<iI", data, at + j * 8)
                if info >> 27 & 1 and info & 0xFFFFFF in names:
                    yield (None if base is None else base + address), names[info & 0xFFFFFF]

        if code_relocs or extrel and extrel[1]:
            self.code_refs = set()
            for reloff, nreloc in code_relocs:
                self.code_refs.update(name for _, name in relocs(reloff, nreloc))
            if extrel and extrel[1]:
                # Final-linked kexts: r_address is relative to the first segment
                base = first_segment or 0
                for address, name in relocs(extrel[0], extrel[1], base):
                    if any(a <= address < a + n and code for a, n, code in sections):
                        self.code_refs.add(name)


def macho_slices(data: bytes) -> dict:
    """{cputype: Slice} - raises ValueError for damaged files. With both an x86_64 and an
    x86_64h slice, the generic one is kept: it's what pre-Haswell Macs load."""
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
            piece = Slice(data[off:off + size])
            kept = slices.get(cputype)
            if kept is None or kept.cpusubtype & CPU_SUBTYPE_MASK == CPU_SUBTYPE_X86_64_H:
                slices[cputype] = piece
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

def _finding(kext: Kext, rule: str, key: str, detail: str, severity: str | None = None) -> dict:
    default, kind, _, _ = RULES[rule]
    severity = severity or default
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
    if info.get("OSBundleAllowUserLoad") is True and kext.bundle_id not in USER_LOAD_NEEDED:
        out.append(_finding(kext, "user-load", "", "OSBundleAllowUserLoad is true"))

    libraries = kext.libraries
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

    x86 = kext.x86
    if kext.macho_error:
        out.append(_finding(kext, "macho", "", f"Contents/MacOS/{kext.exe_name}: {kext.macho_error}"))
    elif kext.executable is not None and x86 is None:
        out.append(_finding(kext, "x86_64", "", f"Contents/MacOS/{kext.exe_name} has no x86_64 code"))
    elif x86 is not None and x86.cpusubtype & CPU_SUBTYPE_MASK == CPU_SUBTYPE_X86_64_H:
        out.append(_finding(kext, "x86_64h", "", f"Contents/MacOS/{kext.exe_name} only has x86_64h (Haswell+) code"))
    if x86 is not None:
        for name, maxprot, initprot in x86.segments:
            if initprot & VM_PROT_WRITE and initprot & VM_PROT_EXECUTE:
                out.append(_finding(kext, "wx-memory", name, f"segment {name or '(unnamed)'} is mapped writable and executable"))
        unsafe = sorted(s for s in x86.undefined if s in UNSAFE_STRING)
        if unsafe:
            out.append(_finding(kext, "unsafe-string", ",".join(unsafe), "imports " + ", ".join(s.lstrip("_") for s in unsafe)))
        if x86.undefined and STACK_CHK not in x86.undefined | x86.exported:
            out.append(_finding(kext, "no-stack-protector", "", f"Contents/MacOS/{kext.exe_name} has no stack protector"))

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


def _cxx_class(symbol: str):
    """Outermost class/namespace of a mangled C++ symbol (__ZN12KernelPatcher4initEv -> KernelPatcher)."""
    match = CXX_CLASS_RE.match(symbol)
    if not match:
        return None
    start = match.end()
    return symbol[start:start + int(match.group(1))] or None


def check_linking(kexts: list, providers: dict) -> list:
    """Imports that only another bundled kext can satisfy: is it declared, and does the bundled
    version actually export the symbol? Apple's and the kernel's own symbols need a KDK and
    aren't checked."""
    exporters, classes = {}, {}
    for kext in kexts:
        if kext.x86 is None or not kext.bundle_id:
            continue
        for symbol in kext.x86.exported:
            exporters.setdefault(symbol, set()).add(kext.bundle_id)
            cls = _cxx_class(symbol)
            if cls:
                classes.setdefault(cls, set()).add(kext.bundle_id)
    out = []
    for kext in kexts:
        if kext.x86 is None:
            continue
        declared = set(kext.libraries)
        # A declared library that isn't bundled (Apple's corecrypto, corecapture, ...) may export
        # the same symbols as a bundled kext, so "undeclared" is only certain without one
        unknown = [d for d in declared if not KERNEL_PROVIDED.match(d) and d not in providers]
        direct = kext.x86.code_refs if kext.x86.code_refs is not None else kext.x86.undefined
        missing_by_dep, undeclared_by_dep = {}, {}
        for symbol in sorted(kext.x86.undefined):
            owners = exporters.get(symbol, set()) - {kext.bundle_id}
            if owners:
                if not owners & declared and not unknown:
                    for owner in sorted(owners):
                        undeclared_by_dep.setdefault(owner, []).append(symbol)
                continue
            # Not exported by any bundled kext: only an error if the code calls it directly and its
            # class belongs to a declared bundled dependency (e.g. a Lilu API the bundled Lilu
            # doesn't have). Virtual methods reached through vtables are patched by slot.
            if symbol not in direct:
                continue
            cls = _cxx_class(symbol)
            owners = (classes.get(cls, set()) & declared) - {kext.bundle_id} if cls else set()
            for owner in sorted(owners):
                missing_by_dep.setdefault(owner, []).append(symbol)
        for dep, symbols in sorted(undeclared_by_dep.items()):
            out.append(_finding(kext, "undeclared", dep, f"uses {len(symbols)} symbol(s) of {dep} without declaring it, e.g. {', '.join(symbols[:3])}"))
        for dep, symbols in sorted(missing_by_dep.items()):
            versions = ", ".join(sorted({str(p.info.get("CFBundleVersion")) for p in providers.get(dep, [])}))
            out.append(_finding(kext, "unresolved", dep, f"needs {len(symbols)} symbol(s) the bundled {dep} {versions} doesn't export, e.g. {', '.join(symbols[:3])}"))
    return out


def _darwin_major(value) -> int | None:
    match = re.match(r"^\s*(\d+)", str(value or ""))
    return int(match.group(1)) if match else None


def check_kernel_range(root: Path, kexts: list) -> list:
    """Kernel.Add in the config template: is each kext injected into macOS versions whose kernel
    is older than the KPI version it requires? (The EFI builder overrides a few ranges in code;
    those aren't seen here.)"""
    path = root / CONFIG_PLIST
    try:
        config = plistlib.loads(path.read_bytes()) if path.is_file() else {}
    except (ValueError, plistlib.InvalidFileException, OSError):
        return []
    entries = config.get("Kernel", {}).get("Add", []) if isinstance(config, dict) else []
    by_path = {}
    for kext in kexts:
        by_path.setdefault(kext.path, []).append(kext)
    out = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or entry.get("BundlePath") not in by_path:
            continue
        minimum = _darwin_major(entry.get("MinKernel"))
        for kext in by_path[entry["BundlePath"]]:
            needs = [(major, dep) for dep, version in kext.libraries.items()
                     if dep.startswith("com.apple.kpi.") and (major := _darwin_major(version)) is not None]
            if not needs:
                continue
            major, dep = max(needs)
            # 64-bit kernels start at Darwin 11; older ones load the kext's i386 code and libraries
            if major <= OLDEST_64BIT_DARWIN or minimum is not None and minimum >= major:
                continue
            if minimum is None:
                # No range in the template: the EFI builder decides per Mac, so a warning
                out.append(_finding(kext, "kernel-version", dep,
                                    f"{CONFIG_PLIST} injects it into every macOS (no MinKernel), but it requires {dep} {kext.libraries[dep]} (Darwin {major}+)",
                                    severity="warning"))
            else:
                out.append(_finding(kext, "kernel-version", dep,
                                    f"{CONFIG_PLIST} injects it from MinKernel {entry.get('MinKernel')}, but it requires {dep} {kext.libraries[dep]} (Darwin {major}+)"))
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


def rebuildable_archives(root: Path):
    """Archive patterns of the kexts licenses/kexts.json lists as open source or as the
    project's own ("own": true), or None if the manifest can't be read (then nothing is
    left out)."""
    try:
        manifest = json.loads((root / LICENSE_MANIFEST).read_text(encoding="utf-8"))
        groups = manifest["open_source"] + [item for item in manifest["not_checked"] if item.get("own") is True]
        return [pattern for item in groups for pattern in item["archives"] if isinstance(pattern, str)]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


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
    findings += check_linking(kexts, providers)
    findings += check_kernel_range(root, kexts)
    rebuildable = rebuildable_archives(root)
    if rebuildable is not None:
        findings = [f for f in findings if f["rule"] not in REBUILD_ONLY
                    or any(fnmatch.fnmatchcase(f["archive"], pattern) for pattern in rebuildable)]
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
    rows = ["| Kext | Archive | Finding |", "|---|---|---|"]
    for f in findings:
        archives = "<br>".join(_code(a) for a in f["archives"][:4]) + (f" +{len(f['archives']) - 4}" if len(f["archives"]) > 4 else "")
        rows.append(f"| {_code(f['bundle_id'] or f['kext'])} | {archives} | {_code(f['detail'])} |")
    return "\n".join(rows) + "\n"


def _grouped(findings: list) -> str:
    """Findings grouped by rule, each group with what the problem is and how to fix it."""
    out = []
    order = list(RULES)
    rules = sorted({(f["rule"], f["severity"]) for f in findings},
                   key=lambda r: (r[1] != "error", RULES[r[0]][1] != "vulnerability", order.index(r[0])))
    for rule, severity in rules:
        group = [f for f in findings if f["rule"] == rule and f["severity"] == severity]
        text = RULE_TEXT[rule]
        kind = RULES[rule][1]
        icon = "❌" if severity == "error" else "⚠️"
        label = "Vulnerability" if kind == "vulnerability" else "Bug"
        out.append(f"#### {icon} {label}: {text['title']} - {len(group)} kext(s)\n")
        out.append(f"**{'What the vulnerability is' if kind == 'vulnerability' else 'What goes wrong'}:** {text['what']}\n")
        out.append(f"**How to fix it:** {text['fix']}\n")
        out.append(f"<details><summary>Deutsch</summary>\n\n{text['de']}\n</details>\n")
        out.append(_table(group))
    return "\n".join(out)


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
        known_errors = [f for f in known if f["severity"] == "error"]
        fixed = result.get("fixed", [])
        if not new and not result.get("fatal"):
            out.append("✅ This PR adds no kext bugs or vulnerabilities.\n\n"
                       "✅ Dieser PR fügt keine Kext-Fehler oder -Schwachstellen hinzu.\n")
        if new:
            out.append(f"### {'❌' if new_errors else '⚠️'} Added by this PR - {len(new_errors)} error(s), {len(new) - len(new_errors)} warning(s)\n")
            out.append(_grouped(new))
        if fixed:
            out.append(f"### ✅ Fixed by this PR ({len(fixed)})\n")
            out.append(_table(fixed))
        if known:
            out.append(f"### {'❌' if known_errors else '⚠️'} Already on `main` - {len(known_errors)} error(s), {len(known) - len(known_errors)} warning(s)\n")
            out.append("Not caused by this PR, but these problems are still in the kexts BridgePatcher ships with it. "
                       "Fixing them here is welcome, not required.\n\n"
                       "_Nicht durch diesen PR verursacht, aber weiterhin in den ausgelieferten Kexts._\n")
            out.append(_grouped(known))
        return "\n".join(out)
    out.append(f"Checked {result['kexts']} kexts in `{KEXTS_DIR}`: {len(errors)} error(s), {len(warnings)} warning(s). "
               "❌ errors can stop a kext from loading on a real Mac or are a security hole; ⚠️ warnings are likely bugs or risky code.\n")
    out.append(_grouped(findings))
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
