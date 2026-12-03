#!/usr/bin/env python3
"""
check_opencore.py: test the OpenCore that BridgePatcher ships against the EFI
it builds for every T2 and non-T2 Mac, and explain each way the result can
panic the kernel or stop the Mac from booting.

The OpenCore tested is the one in payloads/OpenCore: OpenCore-{RELEASE,DEBUG}.zip
and the ocvalidate shipped with it. ocvalidate is OpenCorePkg's own config
checker from the same release: it reads config.plist with OpenCore's
OcConfigurationLib and runs the checks OpenCorePkg defines for each setting.
BridgePatcher's --validate mode (support/validation.py) runs it too, but stops at
the first failing Mac and says nothing about why it matters.

Two steps, because ocvalidate is a macOS binary while the EFI builder runs
anywhere (off macOS with the pyobjc/wx stubs shared with check_secure_boot_model.py):

  build     any OS. Runs PatcherValidation._validate_configs() from
            support/validation.py, i.e. the scenarios of --validate: every
            supported model (T2 and non-T2), the hardware dumps, each with
            default settings and with every option on. Instead of running
            ocvalidate, each config.plist is kept for the next step. The host
            is simulated like check_boot_panics.py does (iMac20,1, Tahoe).
            While each built EFI is there it is also checked:
              efi:drivers   every enabled UEFI > Drivers entry is in the built
                            EFI and is a PE image for the same CPU as
                            OpenCore.efi - OpenCore can't load it otherwise.
              opencore:code known bugs in OpenCore's own code (OPENCORE_CODE_BUGS):
                            if the shipped OpenCore still has the code (its
                            DEBUG build carries that code's log line), every
                            enabled kext in the built EFI that runs into it.
                            ocvalidate can't see these, the config is valid.
  validate  macOS. Runs the shipped payloads/OpenCore/ocvalidate on each kept
            config.plist:
              ocvalidate    every finding, resolved to the entry it is about
                            (Kernel->Add[3] -> Kernel > Add > Lilu.kext) and
                            mapped to what it does at boot (FINDINGS below).
            The ocvalidate must be for the OpenCore version constants.py says
            BridgePatcher ships, otherwise nothing was tested and the check
            fails as "could not run".

Each finding gets a risk:
  kernel-panic  OpenCore injects or patches something into the kernel
                differently than BridgePatcher meant to
  no-boot       the boot stops before or right as the kernel starts, or the
                Mac can end up booting without OpenCore
  config        OpenCore reads a setting differently, but macOS still boots
Only kernel-panic and no-boot fail the check (and open the tracking issue).
Findings are grouped across Macs, so one bug is listed once with every T2 and
non-T2 Mac and scenario it affects.

What this can't see: OpenCore patching a real kernel. That needs a macOS
kernel, which can't be fetched here - kernel-panic findings are about what
OpenCore is told to do, not a boot on hardware. Kexts and kernel patches are
also checked by check_boot_panics.py; Apple Secure Boot by
check_secure_boot_model.py.

Usage:
  check_opencore.py build    --root DIR --out DIR
  check_opencore.py validate --root DIR --configs DIR [--baseline-root DIR --baseline-configs DIR]
                             --json OUT [--summary OUT.md] [--issue OUT.md]

--root              the tree whose payloads/OpenCore is tested (a PR checkout, or the repo itself)
--out               (build) where the config.plists and manifest.json are written
--configs           (validate) the --out directory of the build step for --root
--baseline-root     optional tree to compare against (a PR's base branch) and the
--baseline-configs  build step's output for it. Findings that are there too are
                    "already on the base branch" and don't fail; failing ones
                    only there are reported as fixed.

Exit code: 0 = OK, 1 = (new, with a baseline) kernel-panic / no-boot findings,
           2 = the check itself could not run against --root.
"""

import argparse
import copy
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_secure_boot_model import _install_stubs, _use_package

MANIFEST = "manifest.json"
OCVALIDATE_TIMEOUT = 2 * 60

# Names of PatcherValidation._validate_configs()'s passes, in the order it runs them
PASS_NAMES = {1: "default settings", 2: "every option on"}

KERNEL_PANIC, NO_BOOT, CONFIG = "kernel-panic", "no-boot", "config"
FAILING_RISKS = (KERNEL_PANIC, NO_BOOT)
RISK_LABELS = {
    KERNEL_PANIC: "kernel panic risk",
    NO_BOOT:      "can stop the Mac from booting",
    CONFIG:       "misread setting, macOS still boots",
}

# The config sections ocvalidate names in its messages ("Kernel->Add[3]->MinKernel ...")
SECTIONS = ("ACPI", "Booter", "DeviceProperties", "Kernel", "Misc", "NVRAM", "PlatformInfo", "UEFI")
SECTION_RE = re.compile(r"\b(" + "|".join(SECTIONS) + r")->(\w+)(?:\[(\d+)\])?")

# What an ocvalidate finding means at boot, first match wins. The messages are
# the ones OpenCorePkg's Utilities/ocvalidate prints (Validate*.c, OcValidateLib.c).
# {version} is the shipped OpenCore version.
FINDINGS = [
    (r"^(Invalid config|Failed to read )", NO_BOOT,
     ("OpenCore can't read this config.plist at all, so it stops before the boot picker and the Mac can't "
      "boot through it.")),
    (r"Kernel->Add\[\d+\] discovers .*Parent", KERNEL_PANIC,
     ("OpenCore links kexts in Kernel > Add order. This kext needs the parent named above loaded first; "
      "placed before it (or without it) it can't be linked, and OpenCore leaves it out. A Mac that needs "
      "the kext to boot - Lilu plugins, graphics, storage and T2 support kexts - then panics or hangs.")),
    (r"Kernel->\w+(\[\d+\])?->(Min|Max)Kernel", KERNEL_PANIC,
     ("OpenCore can't read this Darwin version, and an unreadable MinKernel/MaxKernel counts as no limit "
      "(OcParseDarwinVersion returns 0). The entry is then applied on every macOS, including the ones it "
      "wasn't made for: a kext or patch for another macOS version links against or overwrites kernel code "
      "that isn't there, which panics the kernel.")),
    (r"Kernel->Patch\[\d+\]( has |->(Find|Replace) requires)", KERNEL_PANIC,
     ("Find, Replace and their masks don't line up. OpenCore refuses such a patch, or applies it to bytes "
      "nobody meant to change. The kernel then either boots without the fix the patch carries or with "
      "corrupted code - on a Mac that needs the fix for this macOS, both end in a kernel panic.")),
    (r"Kernel->(Add|Force): .* is duplicated", KERNEL_PANIC,
     ("The same kext is in Kernel > Add (or Force) twice, so OpenCore injects it twice. The second copy "
      "conflicts with the first, which fails the link or panics the kernel.")),
    (r"Kernel->Block: .* is duplicated", CONFIG,
     ("The same kext is blocked twice - the second entry does nothing.")),
    (r"Lilu\.kext is loaded .*DisableLinkeditJettison", CONFIG,
     ("Without Kernel > Quirks > DisableLinkeditJettison, Lilu and its plugins only run at their best on "
      "macOS 11 and newer with the keepsyms=1 boot argument (OpenCore's Configuration.pdf).")),
    (r"BrcmFirmwareRepo\.kext", CONFIG,
     ("OpenCore can't inject BrcmFirmwareRepo.kext, so the firmware it carries is missing - the Broadcom "
      "Wi-Fi/Bluetooth it is for doesn't work, macOS still boots.")),
    (r"Kernel->Emulate", KERNEL_PANIC,
     ("OpenCore's CPUID emulation isn't what BridgePatcher meant, so macOS can see CPU features the CPU "
      "doesn't have and run instructions it can't execute - an invalid opcode kernel panic - or refuse "
      "to run on the CPU.")),
    (r"Kernel->Scheme", KERNEL_PANIC,
     ("OpenCore can't tell which kernel architecture or kernel cache to use, so kext injection and kernel "
      "patches are done against the wrong one or not at all.")),
    (r"Kernel->Quirks->CustomSMBIOSGuid", CONFIG,
     ("CustomSMBIOSGuid makes AppleSmbios read the SMBIOS OpenCore writes under its own GUID, which only "
      "happens with PlatformInfo > UpdateSMBIOSMode = Custom.")),
    (r"Kernel->", KERNEL_PANIC,
     ("OpenCore can't use this Kernel entry as BridgePatcher wrote it, so the kext, patch or quirk is "
      "applied differently than intended or not at all. The Kernel section is what OpenCore injects into "
      "and patches in the kernel, so a wrong entry here shows up as a kernel panic or a missing fix.")),
    (r"Booter->Quirks->\w+ is enabled, but OpenRuntime\.efi is not loaded", NO_BOOT,
     ("This Booter quirk is carried out by OpenRuntime.efi, which isn't loaded. Without it the quirk does "
      "nothing, so the memory fixes boot.efi and the kernel rely on on this Mac are missing, and the boot "
      "can stop before or right as the kernel starts.")),
    (r"enabled entries under Booter->MmioWhitelist, but DevirtualiseMmio", CONFIG,
     ("Booter > MmioWhitelist only does something with DevirtualiseMmio, so these entries are ignored.")),
    (r"Booter->", NO_BOOT,
     ("OpenCore can't use this Booter entry as BridgePatcher wrote it. Booter patches and quirks change "
      "boot.efi and the memory map it hands to the kernel, so a wrong one can stop the boot before or right "
      "as the kernel starts.")),
    (r"UEFI->Quirks->RequestBootVarRouting is enabled, but OpenRuntime\.efi", NO_BOOT,
     ("Without OpenRuntime.efi, macOS writes the startup disk to Apple's boot variables instead of "
      "OpenCore's. The Mac can then boot macOS directly, without OpenCore - and an unsupported Mac that "
      "boots macOS without OpenCore's kexts and patches panics or doesn't finish booting.")),
    (r"OpenCanopy\.efi is loaded|AudioDevice\.efi is loaded|OpenUsbKbDxe|KeySupport|Key\w*Delay", CONFIG,
     ("Boot picker, audio or keyboard setting that doesn't match the drivers loaded - the picker or input "
      "behaves differently, macOS still boots.")),
    (r"HFS\+ filesystem driver is loaded .*ConnectDrivers", NO_BOOT,
     ("Without UEFI > ConnectDrivers the HFS+ driver isn't connected, so HFS+ volumes (older macOS, some "
      "installers) aren't visible in OpenCore and can't be booted.")),
    (r"UEFI->Drivers", NO_BOOT,
     ("OpenCore can't load this driver as configured, so what it provides is missing at boot - for "
      "OpenRuntime.efi the Booter quirks and memory fixes, for a file system driver the macOS volume.")),
    (r"ACPI->", NO_BOOT,
     ("OpenCore can't load or apply this ACPI entry, so the table or patch BridgePatcher adds for this Mac "
      "is missing at boot - where it fixes an ACPI problem macOS panics or hangs on, that comes back.")),
    (r"Misc->Security->SecureBootModel", NO_BOOT,
     ("OpenCore doesn't accept this SecureBootModel, so Apple Secure Boot isn't set the way BridgePatcher "
      "intends. With root patches, any mode except Disabled makes boot.efi reject the rebuilt kernel "
      "collection and reset into Recovery (Issue #465).")),
    (r"Misc->Security->ScanPolicy", NO_BOOT,
     ("OpenCore uses ScanPolicy to decide which disks and file systems to look at. With bits it doesn't "
      "expect, the macOS volume can be missing from the boot picker.")),
    (r"^OCS: ", CONFIG,
     ("OpenCore {version} doesn't know this key and ignores it.")),
    (r".", CONFIG,
     ("OpenCore reads this setting differently than BridgePatcher wrote it. It doesn't stop macOS from "
      "booting, but it is still a bug in the generated EFI.")),
]
FINDINGS = [(re.compile(pattern), risk, cause) for pattern, risk, cause in FINDINGS]

# Unknown keys (OCS: No schema for ...) under these sections are as serious as
# a wrong entry there: BridgePatcher relies on a setting OpenCore drops
UNKNOWN_KEY_RISK = {"Kernel": KERNEL_PANIC, "Booter": NO_BOOT}

# ocvalidate lines that frame the findings rather than being one
NOISE_RE = re.compile(
    r"^(NOTE: This version of ocvalidate|Serialisation returns \d+|Check\w+ returns \d+|"
    r"Completed validating |Accepted BaudRate values|[\d, ]+$)"
)
VERSION_RE = re.compile(r"only compatible with OpenCore version ([0-9.]+)")
# "Kernel->Add: Lilu.kext is duplicated at Index 3 and 5!" (OcValidateLib's StringIsDuplicated)
DUPLICATE_RE = re.compile(r"^(" + "|".join(SECTIONS) + r")->(\w+): (.*) is duplicated")
UNKNOWN_KEY_RE = re.compile(r"^OCS: No (?:schema for (\S+)|serialized key) at \d+ index, context <([^>]*)>")
# A key OpenCore knows that config.plist doesn't set (OcSerializeLib, DEBUG builds and ocvalidate)
MISSING_KEY_RE = re.compile(r"^OCS: Missing key (\S+), context <([^>]*)>")
# With PlatformInfo > Automatic, OpenCore looks Generic > SystemProductName up in its
# model database and falls back to the first entry when it isn't there (GetMacInfo)
UNKNOWN_MODEL_RE = re.compile(r"PlatformInfo->Generic->SystemProductName has unknown model set")
PLATFORM_UPDATES = {"UpdateDataHub": "DataHub (board-id, SMC data)", "UpdateNVRAM": "NVRAM (BID, firmware features)",
                    "UpdateSMBIOS": "SMBIOS"}

CHECK_LABELS = {"ocvalidate": "ocvalidate", "efi:drivers": "Built EFI", "opencore:code": "Shipped OpenCore code"}
IMAGE_FILE_MACHINE = {0x014C: "IA32", 0x8664: "X64", 0xAA64: "AARCH64"}

# Bugs in OpenCore's own code that a valid config.plist still runs into.
#   code        a log line only the buggy code has. OpenCore-DEBUG.efi keeps it
#               (RELEASE drops the DEBUG_INFO strings, the code is the same), so
#               the bug is in the shipped OpenCore as long as the line is there.
#   dependency  an injected kext with this in OSBundleLibraries runs into it ...
#   min_darwin  ... when OpenCore injects it into this kernel or newer
OPENCORE_CODE_BUGS = [
    {
        # Added by acidanthera/OpenCorePkg@34c9db6aa80a, fixed by @dd5dc220acd0 and removed by
        # @8d8d690 (OpenCore 1.0.9). dd5dc220 alone keeps the line in a fixed place - nothing ships that.
        "code": b"not in Boot KC, using kernel stub for symbol-only deps",
        "dependency": "com.apple.iokit.IOHIDSystem",
        "min_darwin": 20,  # kernel collections, macOS 11+
        "risk": KERNEL_PANIC,
        "cause": ("The shipped OpenCore {version} links kexts into macOS 11+ kernel collections with a regression "
                  "in OcAppleKernelLib (InternalCachedPrelinkedKext): for a library the kext lists in "
                  "OSBundleLibraries that isn't in the Boot KC, it returns a stub of the kernel instead of "
                  "nothing. com.apple.iokit.IOHIDSystem is such a plist-only library, and OpenCore normally "
                  "links it to com.apple.iokit.IOHIDFamily instead - but the stub comes first, so that fallback "
                  "never runs. The kext is linked without IOHIDFamily, whose classes its keyboard and button "
                  "drivers are built on: it fails to link or loads with those symbols resolved to zero. "
                  "Reported as a hang at the Apple logo on a MacBookPro11,1 with OpenCore 1.0.8 and gone with "
                  "1.0.7 (Issue #218). Fixed upstream in acidanthera/OpenCorePkg dd5dc220 and 8d8d690 "
                  "(OpenCore 1.0.9), which bridgepatcher/OpenCorePkg has on master: shipping an OpenCore "
                  "built from there fixes it."),
    },
]


# ----------------------------------------------------------------------------
# build - runs the EFI builder, any OS
# ----------------------------------------------------------------------------

def _darwin_major(version: str):
    """22 for a MinKernel/MaxKernel of "22.0.0", None for "" (no limit)."""
    major = str(version or "").split(".")[0]
    return int(major) if major.isdigit() else None


def _shipped_code_bugs(root: Path) -> list:
    """The OPENCORE_CODE_BUGS the shipped OpenCore still has, read from its DEBUG build."""
    package = root / "payloads" / "OpenCore" / "OpenCore-DEBUG.zip"
    with zipfile.ZipFile(package) as zf:
        names = [n for n in zf.namelist() if n.endswith("EFI/OC/OpenCore.efi") and "__MACOSX" not in n]
        if len(names) != 1:
            raise ValueError(f"{package.name} has {len(names)} EFI/OC/OpenCore.efi, expected 1")
        code = zf.read(names[0])
    return [bug for bug in OPENCORE_CODE_BUGS if bug["code"] in code]


def _check_code_bugs(oc_folder: Path, config: dict, bugs: list, version: str) -> list:
    """opencore:code findings for one built EFI: (subject, detail, risk, cause)."""
    import plistlib

    found = []
    for entry in config.get("Kernel", {}).get("Add", []):
        if not entry.get("Enabled") or not entry.get("BundlePath"):
            continue
        info = oc_folder / "Kexts" / entry["BundlePath"] / (entry.get("PlistPath") or "Contents/Info.plist")
        if not info.is_file():
            continue  # ocvalidate and the builder's own kext check cover missing kexts
        with info.open("rb") as f:
            libraries = plistlib.load(f).get("OSBundleLibraries", {})
        max_darwin = _darwin_major(entry.get("MaxKernel"))
        for bug in bugs:
            if bug["dependency"] not in libraries or (max_darwin is not None and max_darwin < bug["min_darwin"]):
                continue
            found.append((f"Kernel > Add > {entry['BundlePath']}",
                          (f"links against {bug['dependency']}, injected from Darwin "
                           f"{entry.get('MinKernel') or 'any'} to {entry.get('MaxKernel') or 'any'}"),
                          bug["risk"], bug["cause"].format(version=version)))
    return found

def _pe_machine(path: Path):
    """Machine type of a PE image, or None if the file isn't one."""
    data = path.read_bytes()
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    offset = int.from_bytes(data[0x3C:0x40], "little")
    if data[offset:offset + 4] != b"PE\0\0":
        return None
    return int.from_bytes(data[offset + 4:offset + 6], "little")


def _check_drivers(oc_folder: Path, config: dict) -> list:
    """efi:drivers findings for one built EFI: (subject, detail, risk, cause)."""
    found = []
    opencore = oc_folder / "OpenCore.efi"
    machine = _pe_machine(opencore) if opencore.is_file() else None
    if machine is None:
        found.append(("OpenCore.efi", "EFI/OC/OpenCore.efi is missing or isn't a PE image", NO_BOOT,
                      "The Mac's firmware can't start OpenCore, so the Mac boots without it."))
        return found

    for entry in config.get("UEFI", {}).get("Drivers", []):
        # Dicts since OpenCore 0.7.3, plain paths before
        entry = entry if isinstance(entry, dict) else {"Path": entry, "Enabled": True}
        if not entry.get("Enabled") or not entry.get("Path"):
            continue
        subject = f"UEFI > Drivers > {entry['Path']}"
        driver = oc_folder / "Drivers" / entry["Path"]
        if not driver.is_file():
            found.append((subject, f"enabled, but EFI/OC/Drivers/{entry['Path']} isn't in the built EFI", NO_BOOT,
                          ("OpenCore can't load a driver that isn't there, so what it provides is missing at boot - "
                           "for OpenRuntime.efi the Booter quirks and memory fixes, for a file system driver the "
                           "macOS volume.")))
            continue
        driver_machine = _pe_machine(driver)
        if driver_machine != machine:
            what = IMAGE_FILE_MACHINE.get(driver_machine, hex(driver_machine)) if driver_machine is not None else "not a PE image"
            found.append((subject, f"is {what}, OpenCore.efi is {IMAGE_FILE_MACHINE.get(machine, hex(machine))}", NO_BOOT,
                          "OpenCore can only load drivers built for its own CPU, so this driver is missing at boot."))
    return found


def run_build(root: Path, out: Path) -> dict:
    import logging
    import plistlib

    os.chdir(root)
    sys.path.insert(0, str(root))
    _use_package(str(root))
    if sys.platform != "darwin":
        _install_stubs()
    logging.disable(logging.CRITICAL)
    sys.argv = sys.argv[:1]  # Constants() parses the command line

    from bridgepatcher import constants
    from bridgepatcher.datasets import example_data, model_array, os_data
    from bridgepatcher.support import utilities, validation

    utilities.disable_cls()
    utilities.get_nvram = lambda *args, **kwargs: None
    utilities.get_rom = lambda *args, **kwargs: None

    (out / "configs").mkdir(parents=True, exist_ok=True)
    t2_models = set(model_array.T2Macs)
    manifest = {"opencore_version": None, "scenarios": [], "findings": [], "fatal": None}
    state = {"pass": 0, "source": "model", "model": None}

    # The host --validate runs on, simulated
    c = constants.Constants()
    c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
    c.detected_os = os_data.os_data.tahoe
    manifest["opencore_version"] = c.opencore_version
    code_bugs = _shipped_code_bugs(root)

    def keep_config(args, **kwargs):
        """Stands in for running ocvalidate: keeps the config.plist for the validate step."""
        config_path = Path(args[-1])
        model = state["model"]
        scenario = PASS_NAMES.get(state["pass"], f"pass {state['pass']}")
        if state["source"] == "dump":
            scenario += " (hardware dump)"
        name = f"configs/{len(manifest['scenarios']):04d}.plist"
        shutil.copyfile(config_path, out / name)
        with config_path.open("rb") as f:
            config = plistlib.load(f)
        record = {"file": name, "model": model, "t2": model in t2_models, "scenario": scenario,
                  "opencore_package": c.opencore_zip_name}
        manifest["scenarios"].append(record)
        for check, found in (("efi:drivers", _check_drivers(config_path.parent, config)),
                             ("opencore:code", _check_code_bugs(config_path.parent, config, code_bugs,
                                                                c.opencore_version))):
            for subject, detail, risk, cause in found:
                manifest["findings"].append({"check": check, "subject": subject, "detail": detail,
                                             "risk": risk, "cause": cause, "model": model, "t2": record["t2"],
                                             "scenario": scenario})
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    real_build = validation.build.BuildOpenCore

    def tracked_build(model, global_constants):
        state["model"] = model
        return real_build(model, global_constants)

    real_prebuilt = validation.PatcherValidation._build_prebuilt
    real_dumps = validation.PatcherValidation._build_dumps

    def tracked_prebuilt(self):
        state["pass"] += 1
        state["source"] = "model"
        return real_prebuilt(self)

    def tracked_dumps(self):
        state["source"] = "dump"
        return real_dumps(self)

    validation.subprocess = types.SimpleNamespace(run=keep_config, PIPE=subprocess.PIPE, STDOUT=subprocess.STDOUT)
    validation.build = types.SimpleNamespace(BuildOpenCore=tracked_build)
    validation.PatcherValidation._build_prebuilt = tracked_prebuilt
    validation.PatcherValidation._build_dumps = tracked_dumps
    # Root patch files are check_boot_panics.py's job (and need hdiutil)
    validation.PatcherValidation._validate_sys_patch = lambda self: None

    try:
        validation.PatcherValidation(c)
    except SystemExit as e:
        manifest["fatal"] = f"the EFI builder exited with code {e.code} while building {state['model']}"
    except Exception as e:  # noqa: BLE001 - any builder error is reported as "could not run", not swallowed
        manifest["fatal"] = f"the EFI builder failed while building {state['model']}: {e!r}"[:500]

    if not manifest["fatal"] and not manifest["scenarios"]:
        manifest["fatal"] = "the EFI builder produced no config.plist"
    (out / MANIFEST).write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return manifest


# ----------------------------------------------------------------------------
# validate - runs the shipped ocvalidate, macOS
# ----------------------------------------------------------------------------

def _entry_name(config: dict, section: str, key: str, index: int):
    """A readable name for config[section][key][index], e.g. the kext's BundlePath."""
    try:
        entry = config[section][key][index]
    except (KeyError, IndexError, TypeError):
        return None
    if not isinstance(entry, dict):
        return str(entry)
    for field in ("BundlePath", "Path", "Comment", "Identifier", "Name"):
        if entry.get(field):
            return str(entry[field])
    return None


def _locate_key(config: dict, key: str, context: str, missing: bool = False):
    """Where a key OpenCore reported under <context> sits, e.g. ('Kernel', 'Kernel > Quirks > Foo').
    For a missing key the first section with a <context> is taken, as the key isn't there to match."""
    if context in config and isinstance(config[context], dict):
        return context, f"{context} > {key}" if key else context
    for section, body in config.items():
        if not isinstance(body, dict) or context not in body:
            continue
        entries = body[context] if isinstance(body[context], list) else [body[context]]
        if not key or any(isinstance(e, dict) and key in e for e in entries) or missing:
            return section, f"{section} > {context}" + (f" > {key}" if key else "")
    return None, f"<{context}>" + (f" > {key}" if key else "")


def _classify(line: str, config: dict, version: str) -> dict:
    """Turn one ocvalidate line into a finding: subject, normalised detail, risk and cause."""
    unknown = UNKNOWN_KEY_RE.match(line)
    if unknown:
        key, context = unknown.group(1) or "", unknown.group(2)
        section, where = _locate_key(config, key, context)
        risk = UNKNOWN_KEY_RISK.get(section, CONFIG)
        cause = f"OpenCore {version} doesn't know {where}, so it ignores it."
        if risk != CONFIG:
            cause += (" BridgePatcher sets it because the Mac needs it, so the kext, patch or quirk it stands for "
                      "is silently missing at boot - the config template and the shipped OpenCore are out of sync.")
        return {"subject": where, "detail": line, "risk": risk, "cause": cause}

    missing = MISSING_KEY_RE.match(line)
    if missing:
        _, where = _locate_key(config, missing.group(1), missing.group(2), missing=True)
        return {"subject": where, "detail": line, "risk": CONFIG,
                "cause": f"config.plist doesn't set {where}, so OpenCore {version} uses its failsafe default for it. "
                         f"The config template is behind the shipped OpenCore's schema."}

    if UNKNOWN_MODEL_RE.search(line):
        platform = config.get("PlatformInfo", {})
        model = platform.get("Generic", {}).get("SystemProductName", "")
        updates = [what for key, what in PLATFORM_UPDATES.items() if platform.get(key)]
        subject = "PlatformInfo > Generic > SystemProductName"
        if platform.get("Automatic") and updates:
            return {"subject": subject, "detail": f"{line} (Automatic on, model {model!r})", "risk": NO_BOOT,
                    "cause": (f"PlatformInfo > Automatic is on, so OpenCore builds this Mac's identity from "
                              f"Generic > SystemProductName ({model!r}). It isn't in OpenCore's model database, so "
                              f"GetMacInfo() falls back to the first entry (MacBook1,1, board-id Mac-F4208CC8, as of "
                              f"OpenCore 1.0.8) and OpenCore writes that Mac's data into the {', '.join(updates)} - "
                              f"boot.efi and macOS then see another Mac's board-id, SMC data and firmware features. "
                              f"Everything that goes by board-id or model (CPU power management, graphics policy, "
                              f"kexts that only load on certain Macs) gets the wrong one. What that does on this Mac "
                              f"hasn't been tested on hardware, but it is never what BridgePatcher meant.")}
        return {"subject": subject, "detail": line, "risk": CONFIG,
                "cause": "OpenCore doesn't know this model, but with PlatformInfo > Automatic off (or no table "
                         "updated) Generic isn't used."}

    # Kernel->Add[3] -> Kernel->Add['Lilu.kext'], so the same bug reads the same on every Mac
    def name(match):
        if match.group(3) is None:
            return match.group(0)
        entry = _entry_name(config, match.group(1), match.group(2), int(match.group(3)))
        return f"{match.group(1)}->{match.group(2)}['{entry}']" if entry else match.group(0)

    detail = SECTION_RE.sub(name, line)
    detail = re.sub(r" at Index \d+ and \d+!$", "!", detail)
    section = SECTION_RE.search(line)
    duplicate = DUPLICATE_RE.match(line)
    if duplicate:
        subject = " > ".join(duplicate.groups())
    elif section:
        entry = _entry_name(config, *section.group(1, 2), int(section.group(3))) if section.group(3) else None
        subject = f"{section.group(1)} > {section.group(2)}" + (f" > {entry}" if entry else "")
    else:
        subject = "OpenCore config"

    for pattern, risk, cause in FINDINGS:
        if pattern.search(line):
            return {"subject": subject, "detail": detail, "risk": risk, "cause": cause.format(version=version)}
    raise AssertionError("FINDINGS ends with a catch-all")


def _prepare_ocvalidate(root: Path) -> Path:
    """The shipped ocvalidate, copied to a private temp dir so it is executable whatever the checkout did."""
    source = root / "payloads" / "OpenCore" / "ocvalidate"
    if not source.is_file():
        raise SystemExit(f"{source} doesn't exist")
    target = Path(tempfile.mkdtemp(prefix="ocvalidate-")) / "ocvalidate"
    shutil.copyfile(source, target)
    target.chmod(stat.S_IRWXU)
    return target


def run_validate(root: Path, configs: Path) -> dict:
    import plistlib

    result = {"fatal": None, "opencore_version": None, "ocvalidate_version": None,
              "scenarios": 0, "t2_macs": [], "non_t2_macs": [], "findings": []}
    manifest_path = configs / MANIFEST
    if not manifest_path.is_file():
        result["fatal"] = "the build step produced no configs - see its log"
        return result
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    result["fatal"] = manifest.get("fatal")
    result["opencore_version"] = version = manifest.get("opencore_version") or "?"
    result["findings"].extend(manifest.get("findings", []))
    scenarios = manifest.get("scenarios", [])
    result["scenarios"] = len(scenarios)
    result["t2_macs"] = sorted({s["model"] for s in scenarios if s["t2"]})
    result["non_t2_macs"] = sorted({s["model"] for s in scenarios if not s["t2"]})

    try:
        ocvalidate = _prepare_ocvalidate(root)
    except (OSError, SystemExit) as e:
        result["fatal"] = result["fatal"] or f"can't run the shipped ocvalidate: {e}"
        return result

    try:
        for scenario in scenarios:
            config_path = configs / scenario["file"]
            with config_path.open("rb") as f:
                config = plistlib.load(f)
            try:
                proc = subprocess.run([str(ocvalidate), str(config_path)], capture_output=True,
                                      timeout=OCVALIDATE_TIMEOUT, check=False)
            except (OSError, subprocess.TimeoutExpired) as e:
                result["fatal"] = f"ocvalidate couldn't run on {scenario['model']} ({scenario['scenario']}): {e}"
                break
            output = (proc.stdout + proc.stderr).decode("utf-8", "replace")

            reported = VERSION_RE.search(output)
            if reported and result["ocvalidate_version"] is None:
                result["ocvalidate_version"] = reported.group(1)
                if reported.group(1) != version:
                    result["fatal"] = (f"payloads/OpenCore/ocvalidate is for OpenCore {reported.group(1)}, but "
                                       f"constants.py ships OpenCore {version} - the shipped OpenCore wasn't tested")
                    break
            if not reported:
                result["fatal"] = f"ocvalidate printed no version on {scenario['model']} - is it really ocvalidate?"
                break

            findings = []
            for line in (raw.strip() for raw in output.splitlines()):
                if line and not NOISE_RE.match(line):
                    findings.append(_classify(line, config, version))
            if proc.returncode != 0 and not findings:
                findings.append({"subject": "config.plist", "detail": f"ocvalidate exited with {proc.returncode}: "
                                 f"{output.strip().splitlines()[-1] if output.strip() else 'no output'}",
                                 "risk": NO_BOOT, "cause": "OpenCore can't read this config.plist at all, so it stops "
                                 "before the boot picker and the Mac can't boot through it."})
            for finding in findings:
                finding.update(check="ocvalidate", model=scenario["model"], t2=scenario["t2"],
                               scenario=scenario["scenario"])
                result["findings"].append(finding)
    finally:
        shutil.rmtree(ocvalidate.parent, ignore_errors=True)

    if not result["fatal"] and result["ocvalidate_version"] is None:
        result["fatal"] = "ocvalidate didn't run on any config"
    return result


def model_order(model: str) -> list:
    """Sort key: MacBookPro4,1 before MacBookPro10,1."""
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", model)]


def group_findings(findings: list) -> list:
    """One entry per distinct bug, with every Mac and scenario it shows up on."""
    groups = {}
    for f in findings:
        key = (f["check"], f["risk"], f["subject"], f["detail"])
        group = groups.setdefault(key, {"check": f["check"], "risk": f["risk"], "subject": f["subject"],
                                        "detail": f["detail"], "cause": f["cause"],
                                        "t2": set(), "non_t2": set(), "scenarios": set()})
        group["t2" if f["t2"] else "non_t2"].add(f["model"])
        group["scenarios"].add(f["scenario"])
    order = {KERNEL_PANIC: 0, NO_BOOT: 1, CONFIG: 2}
    grouped = [dict(g, t2=sorted(g["t2"], key=model_order), non_t2=sorted(g["non_t2"], key=model_order),
                    scenarios=sorted(g["scenarios"]))
               for g in groups.values()]
    grouped.sort(key=lambda g: (order[g["risk"]], -(len(g["t2"]) + len(g["non_t2"])), g["subject"]))
    return grouped


# ----------------------------------------------------------------------------
# Reports
# ----------------------------------------------------------------------------

def _md(text, limit: int = 600) -> str:
    """Text from configs/ocvalidate, safe as Markdown text (also in a table cell)."""
    text = str(text).replace("|", "\\|").replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("@", "@\u200b")[:limit]


def _code(text, table: bool = False) -> str:
    """Text from configs/ocvalidate as a code span. Code spans don't decode entities, so < and > stay."""
    text = str(text).replace("`", "'")[:600]
    return "`" + (text.replace("|", "\\|") if table else text) + "`"


def _macs(models: list, total: int) -> str:
    if not models:
        return "none"
    if total and len(models) == total:
        return f"all {total}"
    return f"{len(models)}: " + ", ".join(_code(m) for m in models)


def _by_mac(failing: list) -> list:
    """Table lines: which Macs each numbered failing finding hits, Macs with the same findings in one row."""
    rows = {}
    for kind in ("t2", "non_t2"):
        models = sorted({m for g in failing for m in g[kind]}, key=model_order)
        for model in models:
            numbers = tuple(n for n, g in enumerate(failing, 1) if model in g[kind])
            rows.setdefault((kind, numbers), []).append(model)
    lines = ["| Macs | What can panic or stop them from booting |", "|---|---|"]
    for (kind, numbers), models in sorted(rows.items(), key=lambda r: (r[0][0], r[0][1])):
        label = "T2" if kind == "t2" else "non-T2"
        what = "<br>".join(f"{n}. {RISK_LABELS[failing[n - 1]['risk']]}: {_md(failing[n - 1]['subject'].split(' > ')[-1])} "
                           f"({_md(failing[n - 1]['detail'], 100)})" for n in numbers)
        lines.append(f"| {len(models)} {label}: {', '.join(_code(m, table=True) for m in models)} | {what} |")
    return lines


def write_issue(path: str, result: dict, groups: list) -> None:
    """The findings part of the tracking issue; the workflow adds the header."""
    failing = [g for g in groups if g["risk"] in FAILING_RISKS]
    other = [g for g in groups if g["risk"] not in FAILING_RISKS]
    n_t2, n_non_t2 = len(result["t2_macs"]), len(result["non_t2_macs"])
    lines = [(f"Tested: OpenCore {_md(result['opencore_version'])} from `payloads/OpenCore` "
              f"(ocvalidate {_md(result['ocvalidate_version'] or '?')}) on {result['scenarios']} EFI builds - "
              f"{n_t2} T2 Macs, {n_non_t2} non-T2 Macs."), ""]
    if result["fatal"]:
        lines += ["## ❌ The check could not run", "", _code(result["fatal"]), "",
                  "Until it runs again, nothing tests the shipped OpenCore against BridgePatcher's EFI builds.", ""]
    if failing:
        lines += [f"## ❌ {len(failing)} way(s) the EFI can panic or stop a Mac from booting", "",
                  "### Which Macs are affected", "",
                  "Each number is explained below: what OpenCore does wrong, why, and in which scenarios.", ""]
        lines += _by_mac(failing) + [""]
        for number, g in enumerate(failing, 1):
            lines += [f"### {number}. {_md(g['subject'])} - {RISK_LABELS[g['risk']]}", "",
                      f"**{CHECK_LABELS.get(g['check'], 'Built EFI')} says:** {_code(g['detail'])}", "",
                      f"**What causes it:** {_md(g['cause'], 2000)}", "",
                      f"**T2 Macs affected:** {_macs(g['t2'], n_t2)}  ",
                      f"**Non-T2 Macs affected:** {_macs(g['non_t2'], n_non_t2)}  ",
                      f"**Scenarios:** {'; '.join(_md(s) for s in g['scenarios'])}", ""]
    if other:
        lines += [f"<details><summary>{len(other)} other finding(s): OpenCore misreads a setting, macOS still boots</summary>",
                  "", "| Where | ocvalidate | Why | T2 Macs | Non-T2 Macs |", "|---|---|---|---|---|"]
        lines += [f"| {_md(g['subject'])} | {_code(g['detail'], table=True)} | {_md(g['cause'])} | "
                  f"{len(g['t2'])} | {len(g['non_t2'])} |" for g in other[:100]]
        lines += ["", "</details>", ""]
    text = "\n".join(lines) + "\n"
    if len(text) > 60000:
        text = text[:59000] + "\n\n…truncated - see the run log.\n"
    Path(path).write_text(text, encoding="utf-8")


def write_summary(path: str, result: dict, groups: list) -> None:
    failing = [g for g in groups if g["risk"] in FAILING_RISKS]
    new = [g for g in failing if g["new"]]
    lines = ["## Shipped OpenCore on T2 and non-T2 Macs", ""]
    if result["fatal"]:
        lines.append(f"❌ The check could not run: {_code(result['fatal'])}")
    elif new:
        lines.append(f"❌ {len(new)} new way(s) the EFI can panic or stop a Mac from booting")
    elif failing:
        lines.append(f"⚠️ {len(failing)} way(s) the EFI can panic or stop a Mac from booting - all already on the base branch")
    else:
        lines.append("✅ The shipped OpenCore found nothing that can panic or stop a T2 or non-T2 Mac from booting.")
    if result.get("fixed"):
        lines.append(f"🎉 Fixes {len(result['fixed'])} that are on the base branch.")
    lines += ["", f"- OpenCore {_md(result['opencore_version'])}, ocvalidate {_md(result['ocvalidate_version'] or '?')}",
              f"- {result['scenarios']} EFI builds: {len(result['t2_macs'])} T2 Macs, {len(result['non_t2_macs'])} non-T2 Macs"]
    if groups:
        lines += ["", "| Risk | New | Where | Says | T2 | Non-T2 |", "|---|---|---|---|---|---|"]
        lines += [f"| {RISK_LABELS[g['risk']]} | {'new' if g['new'] else 'on base'} | {_md(g['subject'])} | "
                  f"{_code(g['detail'], table=True)} | {len(g['t2'])} | {len(g['non_t2'])} |" for g in groups[:200]]
    if failing:
        lines += ["", "### Which Macs are affected", "", "Numbers count the panic and no-boot rows above, in order.", ""]
        lines += _by_mac(failing)
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def _group_key(group: dict) -> tuple:
    return (group["check"], group["risk"], group["subject"], group["detail"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("step", choices=["build", "validate"])
    parser.add_argument("--root", required=True)
    parser.add_argument("--out")
    parser.add_argument("--configs")
    parser.add_argument("--baseline-root")
    parser.add_argument("--baseline-configs")
    parser.add_argument("--json")
    parser.add_argument("--summary")
    parser.add_argument("--issue")
    args = parser.parse_args()

    if args.step == "build":
        if not args.out:
            parser.error("build needs --out")
        out = Path(args.out).resolve()
        manifest = run_build(Path(args.root).resolve(), out)
        print(f"Built {len(manifest['scenarios'])} configs, {len(manifest['findings'])} efi:drivers/opencore:code finding(s)")
        if manifest["fatal"]:
            print(f"could not run: {manifest['fatal']}", file=sys.stderr)
            return 2
        return 0

    if not args.configs:
        parser.error("validate needs --configs")
    if bool(args.baseline_root) != bool(args.baseline_configs):
        parser.error("--baseline-root and --baseline-configs go together")
    print(f"== Validating {args.configs}")
    result = run_validate(Path(args.root).resolve(), Path(args.configs).resolve())
    groups = group_findings(result.pop("findings"))

    # With a baseline (a PR's base branch): findings that are there too are
    # "already on the base branch" and don't fail; failing ones that are only
    # there are fixed - unless this tree couldn't be checked at all
    known, fixed = set(), []
    if args.baseline_configs:
        print(f"== Validating baseline {args.baseline_configs}")
        base = run_validate(Path(args.baseline_root).resolve(), Path(args.baseline_configs).resolve())
        base_groups = group_findings(base.pop("findings"))
        if base["fatal"]:
            print(f"baseline could not be checked ({base['fatal']}) - treating every finding as new")
        else:
            known = {_group_key(g) for g in base_groups}
            if not result["fatal"]:
                current = {_group_key(g) for g in groups}
                fixed = [g for g in base_groups if g["risk"] in FAILING_RISKS and _group_key(g) not in current]
    for g in groups:
        g["new"] = _group_key(g) not in known

    result["groups"] = groups
    result["fixed"] = fixed
    result["failing"] = sum(1 for g in groups if g["risk"] in FAILING_RISKS)
    result["failing_new"] = sum(1 for g in groups if g["risk"] in FAILING_RISKS and g["new"])

    for g in groups:
        print(f"[{g['risk']}{'' if g['new'] else ', on base'}] {g['subject']}: {g['detail']} "
              f"(T2: {len(g['t2'])}, non-T2: {len(g['non_t2'])})")
    for g in fixed:
        print(f"fixed [{g['risk']}] {g['subject']}: {g['detail']}")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=1), encoding="utf-8")
    if args.summary:
        write_summary(args.summary, result, groups)
    if args.issue:
        write_issue(args.issue, result, groups)

    if result["fatal"]:
        print(f"could not run: {result['fatal']}", file=sys.stderr)
        return 2
    return 1 if result["failing_new"] else 0


if __name__ == "__main__":
    sys.exit(main())
