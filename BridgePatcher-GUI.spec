# -*- mode: python ; coding: utf-8 -*-

import os
import sys
import time
import subprocess
import importlib.util
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

# Fix: Use PyInstaller's built-in global 'SPECPATH' instead of '__file__'
try:
    SPEC_DIR = Path(SPECPATH).resolve()
except NameError:
    SPEC_DIR = Path(os.getcwd()).resolve()

sys.path.append(str(SPEC_DIR))

from bridgepatcher import constants

block_cipher = None

# Fix: Use the corrected SPEC_DIR absolute variable
datas = [
   (str(SPEC_DIR / 'payloads.dmg'), '.'),
   (str(SPEC_DIR / 'Universal-Binaries.dmg'), '.'),
]

# Fix: Use the corrected SPEC_DIR absolute variable
if (SPEC_DIR / "DortaniaInternalResources.dmg").exists():
   datas.append((str(SPEC_DIR / 'DortaniaInternalResources.dmg'), '.'))

# Include the complete upstream and fork license terms in binary distributions.
datas.append((str(SPEC_DIR / "LICENSE.txt"), "."))
# License notices of the bundled open-source kexts (checked by .github/scripts/check_kext_licenses.py)
datas.append((str(SPEC_DIR / "THIRD-PARTY-NOTICES.txt"), "."))

# sigstore checks the build attestation of updates (bridgepatcher/support/attestation.py)
# and reads its bundled Sigstore trust root from data files, which PyInstaller doesn't
# collect on its own. Without sigstore, updates can't be verified once attestations are
# required, so such a build is refused.
if importlib.util.find_spec("sigstore") is not None:
   datas += collect_data_files("sigstore")
elif constants.UPDATE_ATTESTATION_REQUIRED:
   raise SystemExit("sigstore is not installed, but UPDATE_ATTESTATION_REQUIRED is set: this build could never install an update")
else:
   print("WARNING: sigstore is not installed, this build can't verify the build attestation of updates")


a = Analysis([str(SPEC_DIR / 'BridgePatcher-GUI.command')],
             pathex=[],
             binaries=[],
             datas=datas,
             hiddenimports=[],
             hookspath=[],
             hooksconfig={},
             runtime_hooks=[],
             excludes=['_curses', 'curses'],
             win_no_prefer_redirects=False,
             win_private_assemblies=False,
             cipher=block_cipher,
             noarchive=False)

pyz = PYZ(a.pure,
          a.zipped_data,
          cipher=block_cipher)

exe = EXE(pyz,
          a.scripts,
          [],
          exclude_binaries=True,
          name=constants.APP_EXECUTABLE_NAME,
          debug=False,
          bootloader_ignore_signals=False,
          strip=False,
          upx=True,
          console=False,
          disable_windowed_traceback=False,
          target_arch="universal2",
          codesign_identity=None,
          entitlements_file=None)

coll = COLLECT(exe,
               a.binaries,
               a.zipfiles,
               a.datas,
               strip=False,
               upx=True,
               upx_exclude=[],
               name=constants.APP_NAME)

app = BUNDLE(coll,
             name=constants.APP_BUNDLE_NAME,
             icon=str(SPEC_DIR / "payloads/Resources/AppIcons/OC-Patcher.icns"), # Fix: Use the corrected SPEC_DIR variable and Resources path
             bundle_identifier=constants.Constants().bundle_identifier,
             info_plist={
                "CFBundleName": constants.APP_NAME,
                "LSApplicationCategoryType": "public.app-category.utilities",
                "CFBundleDisplayName": constants.APP_NAME,
                "CFBundleVersion": constants.Constants().patcher_version,
                "CFBundleShortVersionString": constants.Constants().patcher_version,
                "NSHumanReadableCopyright": constants.Constants().copyright_date,
                "LSMinimumSystemVersion": "10.13.6",
                "NSRequiresAquaSystemAppearance": False,
                "NSHighResolutionCapable": True,
                "Build Date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
                "BuildMachineOSBuild": subprocess.run(["/usr/bin/sw_vers", "-buildVersion"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode().strip(),
                "NSPrincipalClass": "NSApplication",
             })
