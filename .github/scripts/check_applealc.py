#!/usr/bin/env python3
"""
check_applealc.py: check that AppleALC.kext is bundled and set up correctly for
every Mac the patcher supports.

What this can and can't do: GitHub's runners can't load kexts and have no Intel
HDA codecs, so nobody can hear audio here. What it checks is everything that
decides whether AppleALC *can* work once it reaches a Mac: the bundled kext
itself, and what the real EFI builder puts into config.plist and EFI/OC/Kexts
for every supported model.

Part 1 - the bundled kext (payloads/Kexts/Acidanthera/AppleALC-v<ver>-*.zip),
RELEASE and DEBUG:
  kext-bundle        the zip exists and holds AppleALC.kext with a valid
                     Info.plist, identifier as.vit9696.AppleALC, an executable
                     with an x86_64 slice, Lilu in OSBundleLibraries and a
                     non-empty codec/layout table (HDAConfigDefault)
  kext-version       its version matches constants.applealc_version
  layout-pins        every layout for a codec of a supported Mac (MAC_CODECS)
                     is whole 4-byte verbs and configures only pins the codec
                     has. A pin config sent to a node the codec doesn't have
                     is ignored and the pin keeps the firmware's config (e.g.
                     CS4206 layout 32 configures 0x19-0x1f instead of
                     0x09-0x0f: no speaker on the iMac12,1). Covers the
                     CS4206/CS4207 Macs so far (pins from hda-emu codec dumps)

Part 2 - an EFI build for every model in model_array.SupportedSMBIOS, made from
another Mac (as when building a USB installer), for a Monterey, Ventura, Sonoma,
Sequoia and Tahoe host (HOSTS):
  alc:on       default settings (AppleALC allowed)
  alc:off      "Allow AppleALC Audio" turned off
  alc:debug    DEBUG kexts

Rules for each build where AppleALC is enabled:
  duplicate-entry    only one enabled AppleALC.kext entry
  not-copied         EFI/OC/Kexts/AppleALC.kext and its executable exist, and
                     ExecutablePath / PlistPath point at them
  wrong-version      the copied kext is constants.applealc_version
  wrong-variant      the copied executable is the one from the requested
                     RELEASE/DEBUG zip
  lilu-missing       Lilu.kext is enabled and copied too
  lilu-too-old       Lilu is at least the version AppleALC requires
  load-order         Lilu comes before AppleALC in Kernel > Add (OpenCore loads
                     kexts in that order; a plugin before Lilu doesn't load)
  kernel-range       MinKernel / MaxKernel are valid and MinKernel <= MaxKernel
  entry-fields       the Kernel > Add entry has ExecutablePath
                     Contents/MacOS/AppleALC, PlistPath Contents/Info.plist and
                     Arch Any or x86_64
  layout-conflict    alcid= isn't given twice with different values
  unknown-layout     every layout ID set explicitly (alcid= boot-arg,
                     alc-layout-id property) exists in AppleALC's codec table -
                     an unknown layout means no audio
And for every build:
  disabled-ignored   with "Allow AppleALC Audio" off, AppleALC is not enabled
  simplehda-order    SimpleHDA.kext is only enabled together with AppleALC,
                     and loads after it
Root patches - for every build above (except DEBUG), on the macOS the host runs:
the real root-patch detection runs for the model, with "is AppleALC / SimpleHDA
loaded?" answered from that build's config.plist (enabled, and MinKernel /
MaxKernel cover that macOS), not from a live Mac:
  rp-no-applehda     Tahoe dropped AppleHDA. AppleALC only patches AppleHDA,
                     so with AppleALC loaded, a root patch (Modern Audio, Legacy
                     Audio) or SimpleHDA has to bring it back - otherwise no audio
  rp-applehda-conflict  two root patches overwrite AppleHDA.kext with different
                     versions (e.g. Legacy Realtek 10.11.6 and Modern Audio
                     26.0 Beta 1 on Tahoe) - the last one wins and the stack is
                     mixed (AppleHDA from one release, IOAudioFamily from another)
  rp-applehda-twice  SimpleHDA loaded and a root patch installs AppleHDA on the
                     system volume as well - the stack loads twice
  rp-no-fallback     AppleALC not loaded on a Mac that needs AppleHDA replaced
                     (macOS Mojave+ on the Legacy Audio Macs, Tahoe on all
                     non-T2 Macs - T2 Macs play audio through the T2), but no
                     root patch installs one - no audio
(General OpenCore validity of these configs is check_opencore.py's job: it runs
ocvalidate on macOS.)
Static, over bridgepatcher/:
  rp-kext-check      check_kext_loaded() of AppleALC / SimpleHDA / Lilu compared
                     with `is False` / `is True`: it returns a version string or
                     "", never a bool, so the comparison is never true and the
                     root patch that depends on it is never offered
With --baseline (pull requests):
  dropped            AppleALC is still added on every Mac that gets it on main
                     (a version bump without its zip leaves it out silently)

Usage:
  check_applealc.py --root DIR [--baseline DIR] --json OUT [--summary OUT.md]

--root      the tree to check (a PR checkout, or the repo itself)
--baseline  optional tree to compare against (main). Problems that also exist
            there are reported as "already broken on main" and don't fail.

Exit code: 0 = OK, 1 = problems (new ones, if --baseline is given),
           2 = the check itself could not run against --root.

Host values are simulated (the builder's macOS-only modules are stubbed off
macOS, see check_secure_boot_model.py); nothing here talks to real hardware.
"""

import argparse
import hashlib
import json
import os
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_secure_boot_model import _install_stubs, _problem, _use_package

BUNDLE_CASE = "kext"
CASES = ("alc:on", "alc:off", "alc:debug")
WORKER_TIMEOUT = 40 * 60
APPLE_BOOT_GUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"
ALC_ID = "as.vit9696.AppleALC"
LILU_ID = "as.vit9696.Lilu"
KERNEL_RE = re.compile(r"^\d+(\.\d+){0,2}$")
# Kexts of the audio stack a root patch can replace
# macOS releases each EFI build is made for, and root patches are detected on
HOSTS = ("monterey", "ventura", "sonoma", "sequoia", "tahoe")
AUDIO_KEXTS = ("AppleHDA.kext", "IOAudioFamily.kext", "AppleHDAController.kext")
# Codecs of Macs that get AppleALC, whose pin complexes are known from real hardware:
# codec ID -> (name, pin node IDs, Macs with this codec, where that comes from). Only add a
# codec once its pins are confirmed by a codec dump, and a Mac once a source shows it has
# that codec. AppleALC's layouts carry no codec revision: don't add an ID that several
# chips share unless all of them are confirmed (0x10ec0885 is the ALC889A at revisions
# 0x100101/0x100103 and the ALC885 otherwise; only the ALC889A's pins are confirmed).
_CS420X = ("Cirrus Logic CS4206/CS4207", (*range(0x09, 0x11), 0x12, 0x15),
           ("iMac12,1", "iMac12,2", "MacBookAir3,1", "MacBookAir3,2", "MacBookAir4,1", "MacBookAir4,2",
            "MacBookPro5,3", "MacBookPro5,5", "MacBookPro7,1", "MacBookPro8,1"),
           ("pins: hda-emu codec dumps (git.kernel.org/pub/scm/linux/kernel/git/tiwai/hda-emu.git, codecs/"
            "cs4206-*, cs4207-unknown) of a MacBookAir4,1, MacBookPro7,1, 8,1, 10,1, a mid-2009 MacBook Pro and "
            "a CS4207; Macs: those dumps, the Apple quirks of Linux's CS420x driver (sound/hda/codecs/cirrus/"
            "cs420x.c), and an iMac12,1 in bridgepatcher/BridgePatcher#539"))
MAC_CODECS = {0x10134206: _CS420X, 0x10134207: _CS420X}
PIN_CONFIG_VERBS = range(0x71C, 0x720)  # Set Configuration Default, bytes 0-3

# Mach-O magic numbers
FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007


# ----------------------------------------------------------------------------
# Helpers shared by both sides
# ----------------------------------------------------------------------------

def _has_x86_64(data: bytes) -> bool:
    if len(data) < 8:
        return False
    magic_be = struct.unpack(">I", data[:4])[0]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        count = struct.unpack(">I", data[4:8])[0]
        size = 20 if magic_be == FAT_MAGIC else 32
        for i in range(min(count, 32)):
            off = 8 + i * size
            if struct.unpack(">i", data[off:off + 4])[0] == CPU_TYPE_X86_64:
                return True
        return False
    magic_le, cpu = struct.unpack("<Ii", data[:8])
    return magic_le == MH_MAGIC_64 and cpu == CPU_TYPE_X86_64


def _version_tuple(v) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3]) or (0,)


def _zip_kext(zip_path: Path):
    """(Info.plist dict, executable bytes) of AppleALC.kext inside a zip."""
    with zipfile.ZipFile(zip_path) as z:
        names = z.namelist()
        plist_name = next((n for n in names if n.endswith("AppleALC.kext/Contents/Info.plist")), None)
        if not plist_name:
            raise ValueError("no AppleALC.kext/Contents/Info.plist in the zip")
        info = plistlib.loads(z.read(plist_name))
        exe = info.get("CFBundleExecutable", "AppleALC")
        exe_name = plist_name.replace("Contents/Info.plist", f"Contents/MacOS/{exe}")
        if exe_name not in names:
            raise ValueError(f"executable Contents/MacOS/{exe} missing in the zip")
        return info, z.read(exe_name)


def _layouts(info: dict) -> dict:
    """{layout id: [codec names]} from AppleALC's HDAConfigDefault table."""
    out = {}
    for personality in info.get("IOKitPersonalities", {}).values():
        for entry in personality.get("HDAConfigDefault", []) or []:
            if isinstance(entry, dict) and "LayoutID" in entry:
                out.setdefault(int(entry["LayoutID"]), []).append(str(entry.get("CodecName", "?")))
    return out


def _node_list(nodes) -> str:
    """"0x09-0x10, 0x12, 0x15" for sorted node IDs."""
    runs = []
    for n in nodes:
        if runs and n == runs[-1][1] + 1:
            runs[-1][1] = n
        else:
            runs.append([n, n])
    return ", ".join(f"0x{a:02x}" if a == b else f"0x{a:02x}-0x{b:02x}" for a, b in runs)


def _pin_configs(data: bytes) -> dict:
    """{node: {byte index: value}} that AppleALC ConfigData sets with Set Configuration Default
    (32-bit big-endian HDA verbs: codec address 4 bits, node 8, verb 12, payload 8)."""
    pins = {}
    for i in range(0, len(data) - len(data) % 4, 4):
        word = struct.unpack(">I", data[i:i + 4])[0]
        node, verb = (word >> 20) & 0xFF, (word >> 8) & 0xFFF
        if verb in PIN_CONFIG_VERBS:
            pins.setdefault(node, {})[verb - PIN_CONFIG_VERBS.start] = word & 0xFF
    return pins


def check_layout_pins(info: dict, subject: str) -> list:
    """
    layout-pins: every layout AppleALC has for a codec in MAC_CODECS is whole 4-byte verbs and
    configures only pins the codec has (setting only some of a pin's four config bytes is
    fine: the others keep the firmware's value). A pin config sent to a node the codec doesn't
    have is ignored, so the real pin keeps the firmware's config: AppleALC 1.9.7/1.9.8
    layout 32 for the CS4206/CS4207 configures 0x19-0x1f instead of 0x09-0x0f, which leaves the
    iMac12,1's internal speaker (0x09) configured as S/PDIF out - no sound (#539).
    """
    problems = []
    for personality in info.get("IOKitPersonalities", {}).values():
        for entry in personality.get("HDAConfigDefault", []) or []:
            if not isinstance(entry, dict) or entry.get("CodecID") not in MAC_CODECS:
                continue
            name, valid, macs, _source = MAC_CODECS[entry["CodecID"]]
            what = f"layout {entry.get('LayoutID')} for the {name} (the codec of the {', '.join(macs)})"
            for key in ("ConfigData", "WakeConfigData"):
                data = entry.get(key) or b""
                if not isinstance(data, bytes):
                    continue
                if len(data) % 4:
                    problems.append(_problem(BUNDLE_CASE, subject, f"{what}: {key} is {len(data)} bytes, not whole "
                                             "4-byte verbs - the verbs after the cut are misread", rule="layout-pins"))
                pins = _pin_configs(data)
                wrong = sorted(n for n in pins if n not in valid)
                if wrong:
                    meant = sorted({n - 0x10 for n in wrong if n - 0x10 in valid} - set(pins))
                    hint = f"; {_node_list(meant)} probably meant" if meant else ""
                    problems.append(_problem(BUNDLE_CASE, subject,
                        f"{what}: {key} sets the pin config of node(s) {_node_list(wrong)}, "
                        f"which the codec doesn't have (its pins are {_node_list(valid)}{hint}) - those pins keep the "
                        "firmware's config, so the speaker, jacks or mics on them may not work", rule="layout-pins"))
    return problems


ZIP_RE = re.compile(r"^AppleALC-v(?P<version>.+)-(?P<variant>RELEASE|DEBUG)\.zip$")


def check_bundle(root: Path, version: str) -> tuple:
    """
    Part 1. Checks every AppleALC zip in payloads, whatever its version (the one
    constants.applealc_version names must exist; older/newer ones lying next to
    it are checked too, since the builder's fallback glob can pick them up).
    Returns (problems, layouts from the RELEASE zip of `version`).
    """
    problems, layouts = [], {}
    base = root / "payloads" / "Kexts" / "Acidanthera"
    zips = {(version, "RELEASE"), (version, "DEBUG")}
    for path in base.glob("AppleALC-v*.zip"):
        m = ZIP_RE.match(path.name)
        if m:
            zips.add((m["version"], m["variant"]))
    for zip_version, variant in sorted(zips):
        zip_path = base / f"AppleALC-v{zip_version}-{variant}.zip"
        subject = zip_path.name
        if not zip_path.exists():
            problems.append(_problem(BUNDLE_CASE, subject, "the zip is missing from payloads/Kexts/Acidanthera "
                                     f"(constants.applealc_version is {version})", rule="kext-bundle"))
            continue
        try:
            info, exe = _zip_kext(zip_path)
        except Exception as e:  # noqa: BLE001 - any failure means a broken zip
            problems.append(_problem(BUNDLE_CASE, subject, f"unreadable: {str(e)[:200]}", rule="kext-bundle"))
            continue
        if info.get("CFBundleIdentifier") != ALC_ID:
            problems.append(_problem(BUNDLE_CASE, subject, f"CFBundleIdentifier is {info.get('CFBundleIdentifier')!r}, not {ALC_ID}", rule="kext-bundle"))
        if not _has_x86_64(exe):
            problems.append(_problem(BUNDLE_CASE, subject, "the executable has no x86_64 slice - Intel Macs can't load it", rule="kext-bundle"))
        if LILU_ID not in info.get("OSBundleLibraries", {}):
            problems.append(_problem(BUNDLE_CASE, subject, "Lilu is not in OSBundleLibraries", rule="kext-bundle"))
        found = _layouts(info)
        if not found:
            problems.append(_problem(BUNDLE_CASE, subject, "no codec/layout table (HDAConfigDefault) - AppleALC would patch nothing", rule="kext-bundle"))
        problems.extend(check_layout_pins(info, subject))
        for key in ("CFBundleVersion", "CFBundleShortVersionString"):
            if str(info.get(key)) != zip_version:
                problems.append(_problem(BUNDLE_CASE, subject, f"{key} is {info.get(key)!r}, but the file name says {zip_version!r}", rule="kext-version"))
        if variant == "RELEASE" and zip_version == version:
            layouts = found
    return problems, layouts


# ----------------------------------------------------------------------------
# Worker side - runs inside a subprocess, with cwd/sys.path set to the tree
# ----------------------------------------------------------------------------

def _worker(root: str, case: str, out_path: str) -> None:
    import copy
    import logging

    os.chdir(root)
    sys.path.insert(0, root)
    _use_package(root)
    if sys.platform != "darwin":
        _install_stubs()
    logging.disable(logging.CRITICAL)

    from bridgepatcher import constants
    from bridgepatcher.datasets import example_data, model_array, os_data, smbios_data
    from bridgepatcher.efi_builder import build
    from bridgepatcher.support import utilities

    try:
        utilities.disable_cls()
    except Exception:  # noqa: BLE001, S110 - only clears the terminal
        pass
    utilities.get_nvram = lambda *args, **kwargs: None
    utilities.get_rom = lambda *args, **kwargs: None

    problems, checked, errors = [], 0, []
    enabled_on = []
    models = [m for m in model_array.SupportedSMBIOS if m in smbios_data.smbios_dictionary]
    hosts = tuple((name.capitalize(), getattr(os_data.os_data, name)) for name in HOSTS)
    version = constants.Constants().applealc_version
    _, layouts = check_bundle(Path(root), version)

    expected_exe = {}
    for variant in ("RELEASE", "DEBUG"):
        try:
            _, exe = _zip_kext(Path(root) / "payloads/Kexts/Acidanthera" / f"AppleALC-v{version}-{variant}.zip")
            expected_exe[variant] = hashlib.sha256(exe).hexdigest()
        except (OSError, ValueError, zipfile.BadZipFile):
            pass

    from bridgepatcher.sys_patch.patchsets import detect
    from bridgepatcher.sys_patch.patchsets.base import PatchType

    # detect.py's own patchset list, so a new audio patchset is covered automatically
    original_detect = detect.HardwarePatchsetDetection._detect
    detect.HardwarePatchsetDetection._detect = lambda self: None
    patchset_classes = list(detect.HardwarePatchsetDetection(constants.Constants(), disabled_patchsets=[])._hardware_variants)
    detect.HardwarePatchsetDetection._detect = original_detect

    def loaded_from(config, xnu):
        # What check_kext_loaded() would say on a Mac booted with this config.plist
        loaded = {}
        for k in config.get("Kernel", {}).get("Add", []):
            if k.get("Enabled") is not True:
                continue
            # MinKernel/MaxKernel against the Darwin major version this macOS runs
            lo = _version_tuple(k.get("MinKernel") or "0")[:1]
            hi = _version_tuple(k.get("MaxKernel") or "999")[:1]
            if not lo <= (xnu,) <= hi:
                continue
            bundle_id = {"AppleALC.kext": ALC_ID, "Lilu.kext": LILU_ID,
                         "SimpleHDA.kext": "cn.laobamac.SimpleHDA"}.get(k.get("BundlePath"))
            if bundle_id:
                loaded[bundle_id] = "1.0.0"
        return loaded

    def applehda_root_patches(model, xnu, loaded):
        # Names of the root patchsets that would install AppleHDA.kext on this Mac
        real_check = utilities.check_kext_loaded
        utilities.check_kext_loaded = lambda bundle_id, *a, **k: loaded.get(bundle_id, "")
        try:
            return _applehda_root_patches(model, xnu)
        finally:
            utilities.check_kext_loaded = real_check

    def _applehda_root_patches(model, xnu):
        # [(patch name, {audio kext: version})] in the order sys_patch applies them
        rc = constants.Constants()
        rc.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
        rc.computer.real_model = rc.computer.reported_model = model
        rc.detected_os = xnu
        found = []
        for cls in patchset_classes:
            try:
                item = cls(xnu_major=xnu, xnu_minor=0, os_build="SIM1", global_constants=rc)
                patches = item.patches()
                installs = []
                for patch_name, body in patches.items():
                    files = body.get(PatchType.OVERWRITE_SYSTEM_VOLUME, {}).get("/System/Library/Extensions", {}) \
                        if isinstance(body, dict) else {}
                    if "AppleHDA.kext" in files:
                        installs.append((patch_name, {k: v for k, v in files.items() if k in AUDIO_KEXTS}))
                if installs and item.present() and not item.native_os():
                    found.extend(installs)
            except Exception:  # noqa: BLE001, S112 - GPU patchsets probe hardware the simulated host lacks
                continue
        return found

    legacy_audio_models = set()
    try:
        import inspect

        from bridgepatcher.sys_patch.patchsets.hardware.misc import legacy_audio
        legacy_audio_models = set(re.findall(r'"((?:iMac|MacBook|MacBookAir|MacBookPro|Macmini|MacPro)\d+,\d+)"',
                                             inspect.getsource(legacy_audio.LegacyAudio.present)))
    except (ImportError, OSError, TypeError):
        pass

    def kext_entries(config, bundle):
        return [(i, k) for i, k in enumerate(config.get("Kernel", {}).get("Add", []))
                if k.get("BundlePath") == bundle and k.get("Enabled") is True]

    for model in models:
        for host_name, host_os in hosts:
            subject = f"{model} ({host_name} host)"
            c = constants.Constants()
            c.computer = copy.deepcopy(example_data.iMac.iMac201_Stock)
            c.detected_os = host_os
            c.validate = True
            c.custom_model = model
            if case == "alc:off":
                c.set_alc_usage = False
            if case == "alc:debug":
                c.kext_debug = True
                c.kext_variant = "DEBUG"
            variant = c.kext_variant

            release = Path(c.opencore_release_folder)
            config_path = release / "EFI" / "OC" / "config.plist"
            if config_path.exists():
                config_path.unlink()
            try:
                build.BuildOpenCore(model, c)
            except SystemExit as e:
                errors.append({"case": case, "subject": subject, "message": f"builder exited with code {e.code}"})
                continue
            except Exception as e:  # noqa: BLE001 - reported as "couldn't check"
                errors.append({"case": case, "subject": subject, "message": f"{type(e).__name__}: {str(e)[:300]}"})
                continue
            if not config_path.exists():
                errors.append({"case": case, "subject": subject, "message": "builder did not write EFI/OC/config.plist"})
                continue
            with config_path.open("rb") as f:
                config = plistlib.load(f)
            checked += 1
            kexts_dir = release / "EFI" / "OC" / "Kexts"

            def p(rule, message, subject=subject):
                problems.append(_problem(case, subject, message, rule=rule))

            alc = kext_entries(config, "AppleALC.kext")
            lilu = kext_entries(config, "Lilu.kext")
            simplehda = kext_entries(config, "SimpleHDA.kext")

            if case != "alc:debug":
                loaded = loaded_from(config, host_os)
                alc_loaded = ALC_ID in loaded and LILU_ID in loaded
                simplehda_loaded = alc_loaded and "cn.laobamac.SimpleHDA" in loaded
                installs = applehda_root_patches(model, host_os, loaded)
                patches = [name for name, _ in installs]
                # T2 Macs play audio through the T2 (BridgeAudio), not AppleHDA
                needs_hda = model not in model_array.T2Macs and (host_os >= os_data.os_data.tahoe or (
                    model in legacy_audio_models and host_os >= os_data.os_data.mojave))
                versions = {files["AppleHDA.kext"] for _, files in installs}
                if len(installs) > 1 and len(versions) > 1:
                    # sys_patch applies patchsets in order, so the last one's AppleHDA stays,
                    # next to whatever else the earlier ones installed
                    final = {}
                    for _, files in installs:
                        final.update(files)
                    what = "; ".join(f"{name} installs " + ", ".join(f"{k.removesuffix('.kext')} {v}" for k, v in files.items())
                                     for name, files in installs)
                    left = ", ".join(f"{k.removesuffix('.kext')} {v}" for k, v in final.items())
                    last = installs[-1][0]
                    if len(set(final.values())) > 1:
                        outcome = f"{last} is applied last, leaving {left}: a mixed audio stack"
                    else:
                        outcome = f"{last} is applied last and overwrites the others, so they do nothing ({left} stays)"
                    p("rp-applehda-conflict", f"{len(installs)} root patches overwrite AppleHDA with different versions ({what}) - {outcome}")
                if simplehda_loaded and patches:
                    p("rp-applehda-twice", f"SimpleHDA is loaded and the {', '.join(patches)} root patch installs AppleHDA "
                                           "on the system volume too - the audio stack loads twice")
                elif alc_loaded and needs_hda and host_os >= os_data.os_data.tahoe and not patches and not simplehda_loaded:
                    p("rp-no-applehda", "AppleALC is loaded, but macOS Tahoe has no AppleHDA and no root patch "
                                        "(Modern Audio / Legacy Audio) or SimpleHDA brings it back - AppleALC has nothing to patch, no audio")
                elif not alc_loaded and needs_hda and not patches and not simplehda_loaded:
                    p("rp-no-fallback", "AppleALC is not loaded and no root patch replaces AppleHDA on this macOS - no audio")

            if simplehda and not alc:
                p("simplehda-order", "SimpleHDA.kext is enabled without AppleALC.kext - it can't attach")
            elif simplehda and alc and simplehda[0][0] < alc[0][0]:
                p("simplehda-order", "SimpleHDA.kext loads before AppleALC.kext")

            if case == "alc:off":
                if alc:
                    p("disabled-ignored", "AppleALC.kext is enabled although \"Allow AppleALC Audio\" is off")
                continue
            if not alc:
                continue
            enabled_on.append(subject)

            if len(alc) > 1:
                p("duplicate-entry", f"{len(alc)} enabled AppleALC.kext entries in Kernel > Add")
            index, entry = alc[0]

            expected_fields = {"ExecutablePath": "Contents/MacOS/AppleALC", "PlistPath": "Contents/Info.plist"}
            for field, value in expected_fields.items():
                if entry.get(field) != value:
                    p("entry-fields", f"Kernel > Add > AppleALC.kext {field} is {entry.get(field)!r}, expected {value!r}")
            if entry.get("Arch") not in ("Any", "x86_64"):
                p("entry-fields", f"Kernel > Add > AppleALC.kext Arch is {entry.get('Arch')!r} - OpenCore skips it on x86_64")

            bundle = kexts_dir / "AppleALC.kext"
            exe_rel = entry.get("ExecutablePath", "")
            plist_rel = entry.get("PlistPath", "")
            info = None
            if not bundle.is_dir():
                p("not-copied", "AppleALC.kext is enabled in config.plist but missing from EFI/OC/Kexts")
            else:
                if not (bundle / exe_rel).is_file() or not exe_rel:
                    p("not-copied", f"ExecutablePath {exe_rel!r} doesn't exist in the copied kext")
                if not (bundle / plist_rel).is_file() or not plist_rel:
                    p("not-copied", f"PlistPath {plist_rel!r} doesn't exist in the copied kext")
                try:
                    with (bundle / "Contents" / "Info.plist").open("rb") as f:
                        info = plistlib.load(f)
                except (OSError, plistlib.InvalidFileException):
                    p("not-copied", "the copied kext has no readable Contents/Info.plist")
                if info and str(info.get("CFBundleVersion")) != version:
                    p("wrong-version", f"the copied AppleALC is {info.get('CFBundleVersion')}, expected {version}")
                exe_path = bundle / "Contents" / "MacOS" / (info or {}).get("CFBundleExecutable", "AppleALC")
                if (exe_path.is_file() and variant in expected_exe
                        and hashlib.sha256(exe_path.read_bytes()).hexdigest() != expected_exe[variant]):
                    p("wrong-variant", f"the copied AppleALC executable is not the one from the {variant} zip")

            if not lilu:
                p("lilu-missing", "AppleALC.kext is enabled but Lilu.kext isn't - AppleALC won't load")
            else:
                if lilu[0][0] > index:
                    p("load-order", "Lilu.kext comes after AppleALC.kext in Kernel > Add - AppleALC won't load")
                lilu_plist = kexts_dir / "Lilu.kext" / "Contents" / "Info.plist"
                if not lilu_plist.is_file():
                    p("lilu-missing", "Lilu.kext is enabled in config.plist but missing from EFI/OC/Kexts")
                elif info:
                    with lilu_plist.open("rb") as f:
                        lilu_ver = plistlib.load(f).get("CFBundleVersion", "0")
                    needed = info.get("OSBundleLibraries", {}).get(LILU_ID, "0")
                    if _version_tuple(lilu_ver) < _version_tuple(needed):
                        p("lilu-too-old", f"Lilu {lilu_ver} is older than the {needed} AppleALC needs")

            lo, hi = entry.get("MinKernel", ""), entry.get("MaxKernel", "")
            for name, value in (("MinKernel", lo), ("MaxKernel", hi)):
                if value and not KERNEL_RE.match(value):
                    p("kernel-range", f"{name} {value!r} is not a valid kernel version")
            if lo and hi and KERNEL_RE.match(lo) and KERNEL_RE.match(hi) and _version_tuple(lo) > _version_tuple(hi):
                p("kernel-range", f"MinKernel {lo} is above MaxKernel {hi} - AppleALC never loads")

            wanted = []
            boot_args = config.get("NVRAM", {}).get("Add", {}).get(APPLE_BOOT_GUID, {}).get("boot-args", "").split()
            wanted += [("alcid boot-arg", a.split("=", 1)[1]) for a in boot_args if a.startswith("alcid=")]
            for path, props in config.get("DeviceProperties", {}).get("Add", {}).items():
                if "alc-layout-id" in props:
                    value = props["alc-layout-id"]
                    if isinstance(value, bytes):
                        value = int.from_bytes(value[:4], "little")
                    wanted.append((f"alc-layout-id at {path}", value))
            alcids = sorted({str(v) for w, v in wanted if w == "alcid boot-arg"})
            if len(alcids) > 1:
                p("layout-conflict", f"alcid is set {len(alcids)} times with different values ({', '.join(alcids)}) - "
                                     "only the first one counts")
            for where, value in wanted:
                try:
                    layout = int(value)
                except (TypeError, ValueError):
                    p("unknown-layout", f"{where} is {value!r}, not a number")
                    continue
                if layouts and layout not in layouts:
                    p("unknown-layout", f"{where} is layout {layout}, which AppleALC {version} doesn't have for any codec - no audio")

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"case": case, "checked": checked, "problems": problems, "errors": errors,
                   "enabled_on": enabled_on}, f)


# ----------------------------------------------------------------------------
# Driver side
# ----------------------------------------------------------------------------

def _tree_version(root: Path) -> str:
    text = (root / "bridgepatcher" / "constants.py").read_text(encoding="utf-8", errors="replace") \
        if (root / "bridgepatcher" / "constants.py").exists() else ""
    m = re.search(r'applealc_version\s*:\s*str\s*=\s*"([^"]+)"', text)
    return m.group(1) if m else ""


STATIC_CASE = "static"
CHECKED_KEXT_IDS = (ALC_ID, LILU_ID, "cn.laobamac.SimpleHDA")


def check_static(root: Path) -> list:
    """rp-kext-check: check_kext_loaded() of an audio kext compared with a bool."""
    import ast
    problems = []
    package = root / "bridgepatcher"
    for path in sorted(package.rglob("*.py")) if package.is_dir() else []:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue  # check_python.py reports these
        for node in ast.walk(tree):
            if not isinstance(node, ast.Compare) or not isinstance(node.left, ast.Call):
                continue
            func = node.left.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name != "check_kext_loaded" or not node.left.args:
                continue
            arg = node.left.args[0]
            if not (isinstance(arg, ast.Constant) and arg.value in CHECKED_KEXT_IDS):
                continue
            for op, comp in zip(node.ops, node.comparators):
                if isinstance(op, (ast.Is, ast.IsNot, ast.Eq, ast.NotEq)) and isinstance(comp, ast.Constant) \
                        and isinstance(comp.value, bool):
                    where = f"{path.relative_to(root)}:{node.lineno}"
                    problems.append(_problem(STATIC_CASE, where,
                        f"check_kext_loaded(\"{arg.value}\") is compared with {comp.value}, but it returns a version "
                        f"string or \"\" - never a bool - so this is never true (use == \"\" / != \"\")",
                        rule="rp-kext-check"))
    return problems


def run_tree(root: Path) -> dict:
    results = {"cases": {}, "problems": [], "errors": [], "fatal": None, "enabled_on": {}}

    start = time.time()
    version = _tree_version(root)
    if not version:
        results["fatal"] = "applealc_version not found in bridgepatcher/constants.py"
        return results
    bundle_problems, layouts = check_bundle(root, version)
    results["version"], results["layouts"] = version, len(layouts)
    results["problems"].extend(bundle_problems)
    zip_count = len(list((root / "payloads/Kexts/Acidanthera").glob("AppleALC-v*.zip")))
    results["cases"][BUNDLE_CASE] = {"checked": zip_count, "problems": len(bundle_problems), "errors": 0,
                                     "seconds": round(time.time() - start)}
    print(f"[{BUNDLE_CASE}] AppleALC {version}: {len(layouts)} layout IDs, problems {len(bundle_problems)}")

    static_problems = check_static(root)
    results["problems"].extend(static_problems)
    results["cases"][STATIC_CASE] = {"checked": 1, "problems": len(static_problems), "errors": 0, "seconds": 0}
    print(f"[{STATIC_CASE}] problems {len(static_problems)}")

    for case in CASES:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            out = tmp.name
        start = time.time()
        try:
            proc = subprocess.run(
                [sys.executable, os.path.abspath(__file__), "--worker", "--root", str(root), "--case", case, "--out", out],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=WORKER_TIMEOUT, check=False,
            )
            data = json.loads(Path(out).read_text(encoding="utf-8")) if proc.returncode == 0 else None
        except subprocess.TimeoutExpired:
            proc, data = None, None
        finally:
            Path(out).unlink(missing_ok=True)

        if data is None:
            tail = (proc.stderr.decode("utf-8", "replace")[-1500:] if proc else "timed out")
            results["fatal"] = results["fatal"] or f"{case}: the check could not run ({tail.strip().splitlines()[-1] if tail.strip() else 'no output'})"
            results["cases"][case] = {"checked": 0, "problems": 0, "errors": 1, "seconds": round(time.time() - start)}
            print(f"[{case}] could not run:\n{tail}", file=sys.stderr)
            continue

        results["cases"][case] = {"checked": data["checked"], "problems": len(data["problems"]),
                                  "errors": len(data["errors"]), "seconds": round(time.time() - start)}
        results["problems"].extend(data["problems"])
        results["errors"].extend(data["errors"])
        results["enabled_on"][case] = data.get("enabled_on", [])
        print(f"[{case}] checked {data['checked']}, AppleALC enabled in {len(data.get('enabled_on', []))}, "
              f"problems {len(data['problems'])}, could not check {len(data['errors'])} ({round(time.time() - start)}s)")

    if not results["fatal"] and not any(c["checked"] for k, c in results["cases"].items() if k in CASES):
        results["fatal"] = "nothing could be checked - every build failed"
    return results


def _key(p):
    return (p["case"], p["subject"], p.get("rule"), p["message"])


CASE_LABELS = {"alc:on": "default", "alc:off": "AppleALC off", "alc:debug": "DEBUG kexts",
               BUNDLE_CASE: "bundled kext", "static": "code"}


def by_model(problems: list) -> list:
    """
    One row per model and problem: the same problem in several builds (Sequoia /
    Tahoe host, RELEASE / DEBUG) is listed once with all the builds it hits.
    [{"model", "rule", "message", "builds": [...]}], sorted by model.
    """
    rows = {}
    for p in problems:
        subject = p["subject"]
        model, _, host = subject.partition(" (")
        host = host.rstrip(")").replace(" host", "")
        build = CASE_LABELS.get(p["case"], p["case"]) + (f", {host}" if host else "")
        kind = "kext" if p["case"] in (BUNDLE_CASE, "static") else "model"
        row = rows.setdefault((model, p.get("rule"), p["message"]),
                              {"model": model, "kind": kind, "rule": p.get("rule"), "message": p["message"], "builds": []})
        if build not in row["builds"]:
            row["builds"].append(build)
    return sorted(rows.values(), key=lambda r: (r["model"], r["rule"] or "", r["message"]))


def write_summary(path: str, result: dict) -> None:
    lines = ["## AppleALC check", ""]
    if result["fatal"]:
        lines.append(f"❌ The check could not run: `{result['fatal']}`")
    elif result["new"]:
        lines.append(f"❌ {len(result['new'])} problem(s)")
    else:
        lines.append(f"✅ AppleALC {result.get('version', '?')} is bundled correctly and set up correctly in every EFI build.")
    lines += ["", ("_Static check: GitHub's runners can't load kexts or play audio. "
                   "It checks everything that decides whether AppleALC can work on the Mac._"),
              "", "| Build | Checked | AppleALC enabled | Problems | Couldn't check |", "|---|---|---|---|---|"]
    for case, c in result["cases"].items():
        enabled = len(result.get("enabled_on", {}).get(case, [])) if case in CASES else "–"
        lines.append(f"| `{case}` | {c['checked']} | {enabled} | {c['problems']} | {c['errors']} |")
    for title, items in (("Where AppleALC won't work", result["new_by_model"]),
                         ("Already broken on main", result["known_by_model"])):
        if items:
            models = sorted({r["model"] for r in items if r["kind"] == "model"})
            lines += ["", f"### {title} ({len(models)} model(s))", "", ", ".join(f"`{m}`" for m in models) or "_(only the bundled kext)_",
                      "", "| Model | Problem | Builds | Rule |", "|---|---|---|---|"]
            lines += [f"| `{r['model']}` | {r['message']} | {'; '.join(r['builds'])} | `{r['rule']}` |" for r in items[:300]]
    if result["errors"]:
        lines += ["", f"<details><summary>{len(result['errors'])} build(s) couldn't be checked</summary>", "",
                  "| Build | Model | Error |", "|---|---|---|"]
        lines += [f"| `{e['case']}` | `{e['subject']}` | {e['message']} |" for e in result["errors"][:100]]
        lines += ["", "</details>"]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--baseline")
    parser.add_argument("--json")
    parser.add_argument("--summary")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--case", help=argparse.SUPPRESS)
    parser.add_argument("--out", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.worker:
        _worker(os.path.abspath(args.root), args.case, args.out)
        return 0

    print(f"== Checking {args.root}")
    current = run_tree(Path(args.root).resolve())

    known_keys = set()
    if args.baseline:
        print(f"== Checking baseline {args.baseline}")
        base = run_tree(Path(args.baseline).resolve())
        if base["fatal"]:
            print(f"baseline could not be checked ({base['fatal']}) - treating every problem as new")
        else:
            known_keys = {_key(p) for p in base["problems"]}
            # A version bump without its zip (or a builder change) makes the builder
            # quietly leave AppleALC out - nothing above would notice that.
            for case in ("alc:on", "alc:debug"):
                if case not in current["enabled_on"]:
                    continue
                now = set(current["enabled_on"][case])
                for subject in sorted(set(base["enabled_on"].get(case, [])) - now):
                    current["problems"].append(_problem(case, subject,
                        "AppleALC.kext is no longer added (it is on main) - this Mac loses audio "
                        "(missing zip for the new version, or a builder change?)", rule="dropped"))

    new = [p for p in current["problems"] if _key(p) not in known_keys]
    known = [p for p in current["problems"] if _key(p) in known_keys]
    result = {"fatal": current["fatal"], "version": current.get("version"), "cases": current["cases"],
              "enabled_on": current["enabled_on"], "new": new, "known": known, "errors": current["errors"],
              "new_by_model": by_model(new), "known_by_model": by_model(known)}

    for p in new:
        print(f"PROBLEM [{p['case']}] [{p.get('rule')}] {p['subject']}: {p['message']}")
    for p in known:
        print(f"already on main [{p['case']}] [{p.get('rule')}] {p['subject']}: {p['message']}")
    for e in current["errors"][:50]:
        print(f"could not check [{e['case']}] {e['subject']}: {e['message']}")

    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=1), encoding="utf-8")
    if args.summary:
        write_summary(args.summary, result)

    if current["fatal"]:
        return 2
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
