"""
t1_security.py: T1 Security Chip detection
"""

import logging

from ..base import BaseHardware, HardwareVariant

from ...base import PatchType

from .....constants import Constants
from .....support   import utilities

from .....datasets.os_data import os_data


class T1SecurityChip(BaseHardware):

    def __init__(self, xnu_major, xnu_minor, os_build, global_constants: Constants) -> None:
        super().__init__(xnu_major, xnu_minor, os_build, global_constants)

        self._t1_kexts_loaded: bool = None  # Cached result of _tahoe_t1_kexts_loaded()
        self._logged_native_keystore: bool = False


    def name(self) -> str:
        """
        Display name for end users
        """
        return f"{self.hardware_variant()}: T1 Security Chip"


    def present(self) -> bool:
        """
        Targeting T1 Security Chip
        """
        return self._computer.t1_chip


    def native_os(self) -> bool:
        """
        Dropped support with macOS 14, Sonoma
        """
        return self._xnu_major < os_data.sonoma.value


    def hardware_variant(self) -> HardwareVariant:
        """
        Type of hardware variant
        """
        return HardwareVariant.MISCELLANEOUS


    def _tahoe_t1_kexts_loaded(self) -> bool:
        """
        Whether the booted EFI injected the legacy T1 kexts on macOS Tahoe

        BridgePatcher: KernelRelayHost is gone from macOS since 15.0 Beta 3, so on Tahoe it's
        only loaded when OpenCore injected it, i.e. when the EFI was built with "T1 Touch ID on
        macOS Tahoe" (constants.t1_tahoe_touch_id). By default the EFI leaves Tahoe on its native
        keystore (efi_builder/misc.py _t1_handling()): the Touch ID userspace below can't
        do anything there, so it isn't installed.
        """
        if self._t1_kexts_loaded is None:
            self._t1_kexts_loaded = utilities.t1_tahoe_kexts_loaded()
        return self._t1_kexts_loaded


    def patches(self) -> dict:
        """
        Patches for T1 Security Chip
        """
        if self.native_os() is True:
            return {}

        tahoe_feature_flags = {
            PatchType.EXECUTE: {
                "/usr/bin/defaults write /Library/Preferences/FeatureFlags/Domain/MessageProtection.plist KyberInTheSEPRegisteredKeys -dict Enabled -bool false": True,
            },
        }

        if self._xnu_major >= os_data.tahoe and self._tahoe_t1_kexts_loaded() is False:
            # BridgePatcher: native keystore on Tahoe (default EFI build), no Touch ID / Apple Pay
            # userspace, as there are no T1 kexts for it to talk to
            if self._logged_native_keystore is False:
                logging.info("- T1 Mac on macOS Tahoe using native keystore (KernelRelayHost not loaded): skipping Touch ID / Apple Pay userspace patches")
                logging.info("- To enable Touch ID on Tahoe, toggle OpenCore > Extras > 'T1 Touch ID on macOS Tahoe', rebuild OpenCore, reboot, then revert and reapply root patches")
                self._logged_native_keystore = True
            return {
                "T1 Security Chip": {
                    **tahoe_feature_flags,
                },
            }

        return {
            "T1 Security Chip": {
                PatchType.OVERWRITE_SYSTEM_VOLUME: {
                    # Required for Apple Pay
                    "/usr/lib": {
                        "libNFC_Comet.dylib":          "13.6",
                        "libNFC_HAL.dylib":            "13.6",

                        "libnfshared.dylib":           "13.6",
                        "libnfshared.dylibOld.dylib":  "13.6",
                        "libnfstorage.dylib":          "13.6",
                        "libnfrestore.dylib":          "13.6",

                        "libPN548_API.dylib":          "13.6"
                    },
                    "/usr/libexec": {
                        "biometrickitd":      "13.6",    # Required for Touch ID
                        "nfcd":               "13.6",    # Required for Apple Pay
                        "nfrestore_service":  "13.6",    # Required for Apple Pay
                        **({ "seld": "26.0-25G229" } if self._xnu_major >= os_data.tahoe else {}),
                    },
                    "/usr/standalone/firmware/nfrestore/firmware/fw": {
                        "PN549_FW_02_01_5A_rev88207.bin":         "13.6",
                        "SN100V_FW_A3_01_01_81_rev127208.bin":    "13.6",
                        "SN200V_FW_B1_02_01_86_rev127266.bin":    "13.6",
                        "SN300V_FW_B0_02_01_22_rev129172.bin":    "13.6",
                    }
                },
                PatchType.MERGE_SYSTEM_VOLUME: {
                    **({
                        "/System/Library/Frameworks/LocalAuthentication.framework/Support": {
                            "SharedUtils.framework": f"13.6-{self._xnu_major}" if self._xnu_major < os_data.sequoia else f"13.7.1-{self._xnu_major}",  # Required for Password Authentication (SharedUtils.framework)
                            **({ "MechanismPlugins": "15.0 Beta 4" } if self._xnu_major >= os_data.sequoia else {}), # Required to add a TouchID fingerprint
                            **({ "ModulePlugins": "15.1" } if self._xnu_float >= self.macOS_15_2 else {}),
                            **({ "ModuleBase.framework": "15.2" } if self._xnu_float >= self.macOS_15_3 else {}),
                        },
                    } if self._xnu_major < os_data.tahoe else {}),
                    "/System/Library/PrivateFrameworks": {
                        "EmbeddedOSInstall.framework": "13.6",  # Required for biometrickitd
                        **({ "LocalAuthenticationCore.framework": "26.0-25G229" } if self._xnu_major >= os_data.tahoe else {}),
                        **({ "NearField.framework": "14.7.2-25" if self._xnu_major >= os_data.tahoe else "14.7.2" } if self._xnu_major >= os_data.sequoia else {}),
                    },
                },
                **(tahoe_feature_flags if self._xnu_major >= os_data.tahoe else {}),
            },
        }
