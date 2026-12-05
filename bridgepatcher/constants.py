"""
constants.py: Defines versioning, file paths and other settings for the patcher
"""

import re
import logging
from pathlib   import Path
from typing    import Optional
from packaging import version

from .datasets import os_data
from .detections import device_probe
from .support import gatekeeper


APP_NAME:                  str = "BridgePatcher"
APP_BUNDLE_NAME:           str = f"{APP_NAME}.app"
APP_EXECUTABLE_NAME:       str = APP_NAME
LEGACY_APP_NAME:           str = "OpenCore-Patcher-T2"
LEGACY_APP_BUNDLE_NAME:    str = f"{LEGACY_APP_NAME}.app"
LEGACY_APP_EXECUTABLE_NAME: str = LEGACY_APP_NAME
APP_INSTALL_DIRECTORY:     str = "/Library/Application Support/albert-mueller/BridgePatcher"
LEGACY_APP_INSTALL_DIRECTORY: str = "/Library/Application Support/albert-mueller/OpenCore-Patcher-T2"
INSTALLER_PKG_NAME:        str = f"{APP_NAME}.pkg"
UNINSTALLER_PKG_NAME:      str = f"{APP_NAME}-Uninstaller.pkg"
LEGACY_UNINSTALLER_PKG_NAME: str = "OpenCore-Patcher-Uninstaller.pkg"
# Whether an update is only offered and installed if its build attestation verifies
# (support/attestation.py). Off while releases without one are still current: until
# then a missing or failing attestation is only logged. Turn on once every release the
# updater can offer carries one, and only in a build that bundles sigstore.
UPDATE_ATTESTATION_REQUIRED: bool = False
NVRAM_GUID:          str = "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102"
NVRAM_PREFIX:        str = f"{APP_NAME}-"
LEGACY_NVRAM_PREFIX: str = "OCLP-"
NVRAM_VARIABLES:     tuple = ("Version", "Model", "Settings", "Spoofed-SN", "Spoofed-MLB")
ROOT_PATCH_MANIFEST_NAME:        str = f"{APP_NAME}.plist"
ROOT_PATCH_MANIFEST:             str = f"/System/Library/CoreServices/{ROOT_PATCH_MANIFEST_NAME}"
ROOT_PATCH_MANIFEST_VERSION_KEY: str = APP_NAME
LEGACY_ROOT_PATCH_MANIFEST_NAME:        str = "OpenCore-Legacy-Patcher.plist"
LEGACY_ROOT_PATCH_MANIFEST:             str = f"/System/Library/CoreServices/{LEGACY_ROOT_PATCH_MANIFEST_NAME}"
LEGACY_ROOT_PATCH_MANIFEST_VERSION_KEY: str = "OpenCore Legacy Patcher"  # branding: keep - manifest key of legacy installs


def patcher_version_display_name(patcher_version: str) -> str:
    """
    Readable name of a patcher version, for display only

    Release tags stay purely numeric so the updater can compare them, ie.:
    - 4.0.0.2000003.8.1     -> 4.0.0 alpha 20.3.8.1 (4.0.0.2000003.8.1)
    - 4.0.0.2000004.0.0.8   -> 4.0.0 pre-alpha 8 for alpha 20.4 (4.0.0.2000004.0.0.8)
    - 4.0.0.2000004.6.0.0.1 -> 4.0.0 pre-alpha 1 for alpha 20.4.6 (4.0.0.2000004.6.0.0.1)

    A trailing ".0.0.N" marks pre-alpha N of the alpha in front of it.

    The exact version is always kept in the name, so it can't hide which build
    this really is. Versions in any other format are returned unchanged.
    """
    match = re.fullmatch(r"(\d+\.\d+\.\d+)\.(\d+)(\d{5})((?:\.\d+)*)", patcher_version)
    if match is None:
        return patcher_version

    base, alpha, alpha_minor, extra = match.groups()
    alpha_name = f"{int(alpha)}.{int(alpha_minor)}"
    pre_alpha = re.fullmatch(r"((?:\.\d+)*?)\.0\.0\.([1-9]\d*)", extra)
    if pre_alpha is not None:
        alpha_extra, pre_alpha_number = pre_alpha.groups()
        name = f"{base} pre-alpha {pre_alpha_number} for alpha {alpha_name}{alpha_extra}"
    else:
        name = f"{base} alpha {alpha_name}{extra}"

    return f"{name} ({patcher_version})"


class Constants:
    def __init__(self) -> None:
        # Patcher Versioning
        self.patcher_version:                 str = "4.0.0.2000005.4"
        self.patcher_version_label:           str = patcher_version_display_name(self.patcher_version)
        self.copyright_date:                  str = "Copyright © 2020-2026 Dortania and OpenCore Legacy Patcher contributors · © 2026 BridgePatcher contributors"
        self.bundle_identifier:               str = "com.bridgepatcher.bridgepatcher"

        # URLs
        self.patcher_support_pkg_version:     str = "2.0.9"
        self.url_patcher_support_pkg:         str = "https://github.com/dortania/PatcherSupportPkg/releases/download/"
        self.guide_link:                      str = "https://bridgepatcher.github.io/"
        self.repo_link:                       str = "https://github.com/bridgepatcher/BridgePatcher/"
        self.github_issues_link:              str = "https://github.com/bridgepatcher/BridgePatcher/issues"
        self.github_discussions_link:         str = "https://github.com/bridgepatcher/BridgePatcher/discussions"
        self.chatgpt_link:                    str = "https://chatgpt.com"

        self.update_channels: dict = {
            "official": {
                "label": "BridgePatcher - Official (recommended)",
                "repo":  "https://github.com/bridgepatcher/BridgePatcher/",
            },
        }
        self.update_channel:           str = "official"  # Channel selected in the GUI
        self.installed_update_channel: str = "official"  # Channel the installed build was last updated from
        self.update_channel_status:    dict = {}

        # End-of-life status of the main project (repo_link), filled once per session by
        # support/project_status.py: None = unknown/not checked yet, otherwise a
        # project_status.ProjectStatus. Archived/deleted/replaced shows the end-of-life
        # warning in the main menu with a download button for Dortania's OpenCore Legacy Patcher.
        self.project_status                     = None
        self.project_status_checked:   bool = False
        self.project_eol_notice_shown: bool = False

        self.custom_installer_version=self.patcher_version
        self.installer_pkg_url:               str = f"{self.repo_link.rstrip('/')}/releases/download/{self.patcher_version}/AutoPkg-Assets-T2.pkg"

        # OpenCore Versioning
        self.opencore_version_non_t2: str  = "1.0.9" # Non-T2 Macs
        self.opencore_version_t2:     str  = self.opencore_version_non_t2 # T2 Macs now use the same OpenCore
        self.opencore_build_for_t2:   bool = True    # Set by efi_builder/build.py for the target model


        # Kext Versioning
        ## Acidanthera
        ## https://github.com/acidanthera
        self.lilu_version:               str = "1.7.2"  #      Lilu
        self.whatevergreen_version:      str = "1.7.1"  #      WhateverGreen
        self.whatevergreen_navi_version: str = "1.7.1-Navi"  # WhateverGreen (Navi Patch)
        self.airportbcrmfixup_version:   str = "2.2.1"  #      AirPortBrcmFixup
        self.nvmefix_version:            str = "1.1.3"  #      NVMeFix
        self.applealc_version:           str = "1.9.8"  #      AppleALC
        self.restrictevents_version:     str = "1.1.7"  #      RestrictEvents (rolling - acidanthera/RestrictEvents@b70aaa4, javascriptcore branch)
        self.featureunlock_version:      str = "1.1.8"  #      FeatureUnlock
        self.debugenhancer_version:      str = "1.1.1"  #      DebugEnhancer
        self.cpufriend_version:          str = "1.3.0"  #      CPUFriend
        self.cslvfixup_version:          str = "2.6.1"  #      CSLVFixup
        self.bluetool_version:           str = "2.7.2"  #      BlueToolFixup (BrcmPatchRAM)
        self.autopkg_version:            str = "1.0.4"  #      AutoPkgInstaller
        self.cryptexfixup_version:       str = "1.0.5"  #      CryptexFixup
        self.nvme_fix_version:           str = "1.1.3"  #      NVMeFix
        self.kext_updater_version:       str = "3.8.5"  #      KextUpdater

        ## Matteo (Medelcartelinc / matteoiacca)
        ## https://github.com/Medelcartelinc
        self.appleans2disabler_version:  str = "1.0.0"  #      AppleANS2Disabler (T2 internal SSD)
        self.t2tahoefixup_version:       str = "1.0.26" #      T2TahoeFixup

        ## laobamac
        ## https://github.com/laobamac/SimpleHDA
        ## Not bundled (no redistribution license): downloaded while building OpenCore
        self.simplehda_version:          str = "1.0.1"  #      SimpleHDA (macOS Tahoe AppleHDA injection)
        self.simplehda_sha256:           str = "f2fc55da290b2f42cfc2b6fc6415d28fdce5d95c9249d0b689470fe8f75f5982"  # SimpleHDA-Tahoe-v1.0.1-RELEASE.zip

        ## Apple
        ## https://www.apple.com
        self.marvel_version:        str = "1.0.1"  #  MarvelYukonEthernet
        self.nforce_version:        str = "1.0.1"  #  nForceEthernet
        self.piixata_version:       str = "1.0.1"  #  AppleIntelPIIXATA
        self.piixata_monterey_version: str = "1.0.0"  # AppleIntelPIIXATA (Monterey)
        self.fw_kext:               str = "1.0.1"  #  IOFireWireFamily
        self.apple_trackpad:        str = "1.0.1"  #  AppleUSBTrackpad
        self.apple_isight_version:  str = "1.0.0"  #  AppleiSight
        self.apple_raid_version:    str = "1.0.0"  #  AppleRAIDCard
        self.apfs_zlib_version:     str = "12.3.1"  # NoAVXFSCompressionTypeZlib
        self.apfs_zlib_v2_version:  str = "12.6"  #   NoAVXFSCompressionTypeZlib (patched with AVXpel)
        self.apfs_zlib_tahoe_version: str = "26.7"  # NoAVXFSCompressionTypeZlib for macOS Tahoe (patched with AVXpel)
        self.multitouch_version:    str = "1.0.0"  #  AppleUSBMultitouch
        self.topcase_version:       str = "1.0.0"  #  AppleUSBTopCase
        self.topcase_inj_version:   str = "1.0.0"  #  AppleTopCaseInjector
        self.intel_82574l_version:  str = "1.0.0"  #  Intel82574L
        self.intel_8254x_version:   str = "1.0.0"  #  AppleIntel8254XEthernet
        self.apple_usb_11_injector: str = "1.0.0"  #  AppleUSBUHCI/OHCI
        self.aicpupm_version:       str = "1.0.0"  #  AppleIntelCPUPowerManagement/Client
        self.s3x_nvme_version:      str = "1.0.0"  #  IONVMeFamily (14.0 Beta 1, S1X and S3X classes)
        self.apple_camera_version:  str = "1.0.0"  #  AppleCameraInterface (14.0 Beta 1)
        self.t1_sse_version:        str = "1.1.0"  #  AppleSSE      (13.6 - T1 support)
        self.t1_key_store_version:  str = "1.1.0"  #  AppleKeyStore (13.6 - T1 support)
        self.t1_key_store_tahoe_version: str = "1.2.0"  #  AppleKeyStore (26.0 - T1 support, from Dortania)
        self.t1_credential_version: str = "1.0.0"  #  AppleCredentialManager (13.6 - T1 support)
        self.t1_corecrypto_version: str = "1.0.1"  #  corecrypto    (13.6 - T1 support)
        self.apple_spi_version:     str = "1.0.0"  #  AppleHSSPISupport   (14.4 Beta 1)
        self.apple_spi_hid_version: str = "1.0.0"  #  AppleHSSPIHIDDriver (14.4 Beta 1)
        self.kernel_relay_version:  str = "1.0.0"  #  KernelRelayHost (15.0 Beta 3)

        ## Apple - Dortania Modified
        self.bcm570_version:           str = "1.0.2"  # CatalinaBCM5701Ethernet
        self.i210_version:             str = "1.0.0"  # CatalinaIntelI210Ethernet
        self.corecaptureelcap_version: str = "1.0.2"  # corecaptureElCap
        self.io80211elcap_version:     str = "2.0.1"  # IO80211ElCap
        self.io80211legacy_version:    str = "1.0.0"  # IO80211FamilyLegacy (Ventura)
        self.ioskywalk_version:        str = "1.2.0"  # IOSkywalkFamily (Ventura)
        self.airport_atheros_tahoe_version: str = "1.0.1"  # AirPortAtheros40-Tahoe
        self.airport_brcmnic_tahoe_version: str = "1.0.0"  # AirPortBrcmNIC-Tahoe
        self.bigsursdxc_version:       str = "1.0.0"  # BigSurSDXC
        self.monterey_ahci_version:    str = "1.0.0"  # CatalinaAHCI

        ## Apple - Jazzzny Modified
        self.aquantia_version: str = "1.1.0"  # AppleEthernetAbuantiaAqtion

        ## Dortania
        ## https://github.com/dortania
        self.backlight_injector_version:     str = "1.1.0"  # BacklightInjector
        self.backlight_injectorA_version:    str = "1.0.0"  # BacklightInjector (iMac9,1)
        self.smcspoof_version:               str = "1.0.0"  # SMC-Spoof
        self.mce_version:                    str = "1.0.0"  # AppleMCEReporterDisabler
        self.btspoof_version:                str = "1.0.0"  # Bluetooth-Spoof
        self.aspp_override_version:          str = "1.0.1"  # ACPI_SMC_PlatformPlugin Override
        self.ecm_override_version:           str = "1.0.0"  # AppleUSBECM Override
        self.rsrhelper_version:              str = "1.0.2"  # RSRHelper
        self.amfipass_version:               str = "1.4.1"  # AMFIPass
        self.amfipass_compatibility_version: str = "1.2.1"  # Minimum AMFIPass version required

        ## Syncretic
        ## https://forums.macrumors.com/members/syncretic.1173816/
        ## https://github.com/reenigneorcim/latebloom
        self.mousse_version:     str = "0.95-Dortania"  # MouSSE
        self.telemetrap_version: str = "1.0.0"  #         telemetrap

        ## cdf
        ## https://github.com/cdf/Innie
        self.innie_version: str = "1.3.1"  # Innie

        ## arter97
        ## https://github.com/arter97/SimpleMSR/
        self.simplemsr_version: str = "1.0.0"  # SimpleMSR

        ## blackgate
        ## https://github.com/blackgate/AMDGPUWakeHandler
        self.gpu_wake_version: str = "1.0.0"

        ## flagersgit
        ## https://github.com/flagersgit/KDKlessWorkaround
        self.kdkless_version: str = "1.0.0"

        ## Jazzzny
        self.legacy_keyboard: str = "1.0.0"  # LegacyKeyboardInjector - Jazzzny

        # Get resource path
        self.current_path:  Path = Path(__file__).parent.parent.resolve()
        self.original_path: Path = Path(__file__).parent.parent.resolve()
        self.payload_path:  Path = self.current_path / Path("payloads")


        # Patcher Settings
        ## Internal settings
        self.allow_oc_everywhere:       bool = False  # Set whether Patcher can be run on unsupported Macs
        self.gui_mode:                  bool = False  # Determine whether running in a GUI or TUI
        self.cli_mode:                  bool = True  #  Determine if running in CLI mode
        self.validate:                  bool = False  # Enable validation testing for CI
        self.recovery_status:           bool = False  # Detect if booted into RecoveryOS
        self.snooze_updates:            int = 0  #  Snooze updates for a number of days
        self.auto_update:               bool = True # install found updates without asking; False = still check, but ask first
        self.next_update_check:         str = "" # Value of when the ext update will be
        self.app_mode:                  str = "albert"    # "albert" or "matteo"
        self.wxpython_variant:          bool = False  # Determine if using wxPython variant
        self.has_checked_updates:       bool = False  # Determine if check for updates has been run
        self.next_update_check_time:    float = 0.0  # time.time() when the open app checks for updates again, see update_check_interval
        self.update_check_offline:      bool = False  # The last update check couldn't reach GitHub, retried as soon as the network is back
        self.update_check_interval:     int = 21600  # Seconds between automatic update checks while the app stays open, same as the update-check LaunchAgent's schedule (every 6 hours, StartCalendarInterval)
        self.update_check_retry_interval: int = 60  # Seconds between retries of an update check that is waiting for the network or for the main menu to be idle
        self.root_patcher_succeeded:    bool = False  # Determine if root patcher succeeded
        self.start_build_install:       bool = False  # Determine if build install should be started
        self.host_is_non_metal:         bool = False  # Determine if host is non-metal (ie. enable UI hacks)
        self.needs_to_open_preferences: bool = False  # Determine if preferences need to be opened
        self.host_is_hackintosh:        bool = False  # Determine if host is Hackintosh
        self.host_is_vmware_vm:         bool = False  # Dev/test only: host is running under VMware (VM board-id), never true on real Mac hardware; bypasses the SIP validation gate so root-patching syntax can be exercised in a VM
        self.allow_vmware_root_patching: bool = False  # Dev/test only, NEVER exposed as a GUI Settings checkbox - must be hand-edited to True in this file and run from source. Narrower than allow_oc_everywhere (which IS a GUI checkbox any user could flip): only takes effect when host_is_vmware_vm is also True, so it can only ever unlock the Root Patching button for a detected VMware VM, never for hackintoshes/real unsupported Macs in general. See gui_support.CheckProperties.host_can_build().
        self.allow_oc_on_shared_t2_esp: bool = False  # Dev/test only, NEVER exposed as a GUI Settings checkbox - hand-edit to True and run from source. When False (default), OpenCore is never installed to an EFI partition on a T2 Mac target if Windows or Linux is detected on that disk/ESP; a separate FAT32 OpenCore partition is required instead. See support/install.py
        self.vmware_simulated_model:    str = ""  # Dev/test only, hand-edit + no GUI control, read once at startup and only when host_is_vmware_vm and allow_vmware_root_patching are both True. Mac model that root patch detection should see (eg. "iMac11,2"), overriding computer.real_model. Drives every patchset whose present() checks a hardcoded model list (legacy_audio, gmux, pcie_webcam, t1_security, usb11). Note model_array.py is NOT consulted by detection at all - see _apply_vmware_simulated_hardware() in application_entry.py
        self.vmware_simulated_gpu:      str = ""  # Dev/test only, same gating as vmware_simulated_model. PCI "vendor:device" hex pair (eg. "1002:6821" = AMD Legacy GCN v1) injected into computer.gpus, since every graphics patchset matches on device_probe archs rather than on a model. IDs run through the real device_probe classes, so the arch comes from pci_data exactly as it does for physical hardware
        self.should_nuke_kdks:          bool = True  #  Determine if KDKs should be nuked if unused in /L*/D*/KDKs
        self.launcher_binary:            str = None  #  Determine launch binary path (ie. Python vs PyInstaller)
        self.launcher_script:            str = None  #  Determine launch file path   (None if PyInstaller)
        self.booted_oc_disk:             str = None  #  Determine current disk BridgePatcher's OpenCore booted from
        self.unpack_thread                   = None  #  Determine if unpack thread finished (threading.Thread)
        self.update_stage:               int = 0  #     Determine update stage (see gui_support.py)
        self.log_filepath:              Path = None  #  Path to log file
        self.thread_sleep_interval:    float = 0.01  #  Sleep interval between UI updates (seconds) - balance between UI responsiveness and CPU usage
        self.Experimental_Features:     bool = False
        self.t2_installer_workaround:   bool = False
        self.allow_t2_experimental_kext:bool = False
        self.True_Developer_Mode:       bool = False
        self.oc_build_path:             Path = None

        self.commit_info: tuple = (None, None, None)  # Commit info (Branch, Commit Date, Commit URL)

        ## Hardware
        self.computer: device_probe.Computer = None  # type: ignore
        self.custom_model:     Optional[str] = None

        ## OpenCore Settings
        self.opencore_debug: bool = False # Enable OpenCore debug
        self.boot_efi:       bool = False # Use EFI/BOOT/BOOTx64.efi vs boot.efi bootstrap
        self.showpicker:     bool = True  # Show or Hide OpenCore's Boot Picker
        self.nvram_write:    bool = True  # Write to hardware NVRAM
        self.oc_timeout:      int = 5  #    Set OpenCore timeout

        ## Kext Settings
        self.kext_debug:  bool = False  # Enables Lilu debug and DebugEnhancer
        self.kext_variant: str = "RELEASE"

        ## NVRAM Settings
        self.verbose_debug: bool = False  # -v
        self.power_button_nmi: bool = False  # debug=0x8104, a short power button press triggers an NMI panic

        ## SMBIOS Settings
        self.serial_settings:     str  = "None"  #    Set SMBIOS level used
        self.override_smbios:     str  = "Default"  # Set SMBIOS model used
        self.allow_native_spoofs: bool = False  #     Allow native models to receive spoofs

        ### Serial Number Overrides
        self.custom_serial_number:       str = ""  # Set SMBIOS serial number
        self.custom_board_serial_number: str = ""  # Set SMBIOS board serial number

        ## FeatureUnlock Settings
        self.fu_status:    bool = False  # Enable FeatureUnlock
        self.fu_arguments: str  = None   # Set FeatureUnlock arguments

        ## Security Settings
        self.sip_status:     bool = True  #  System Integrity Protection
        self.secure_status:  bool = False  # Secure Boot Model
        self.vault:          bool = False  # EFI Vault
        self.disable_cs_lv:  bool = False  # Disable Library validation
        self.disable_amfi:   bool = False  # Disable AMFI

        ## T1 Security Chip Settings
        self.t1_tahoe_touch_id: bool = False  # macOS 26 Tahoe on T1 Macs: inject the legacy T1 kexts (AppleKeyStore-Tahoe etc.) for Touch ID.
                                              # Off by default: with them, userspace can't reach the keystore (aks connection failed), Data Protection
                                              # class C stays locked and iCloud sync (Photos, Messages, Maps) and keychain break. Off = Tahoe's native keystore.

        ## OS Settings
        self.os_support:        float = 12.0
        self.detected_os:         int = 0  #  Major Kernel Version
        self.detected_os_minor:   int = 0  #  Minor Kernel Version
        self.detected_os_build:   str = ""  # OS Build
        self.detected_os_version: str = ""  # OS Version

        ## Boot Volume Settings
        self.firewire_boot: bool = False  # Allow macOS FireWire Boot (kernel)
        self.nvme_boot:     bool = False  # Allow UEFI NVMe Boot
        self.xhci_boot:     bool = False  # Allow UEFI XHCI Boot

        ## Graphics Settings
        self.tahoe_ui_render:             bool = False # Experimental macOS Tahoe UI Fixes
        self.allow_ts2_accel:             bool = True  #  Set TeraScale 2 Acceleration support
        self.drm_support:                 bool = False  # Set iMac14,x DRM support
        self.force_nv_web:                bool = False  # Force Nvidia Web Drivers on Tesla and Kepler
        self.force_output_support:        bool = False  # Force Output support for Mac Pros with PC VBIOS
        self.amd_gop_injection:           bool = False  # Set GOP Injection support
        self.nvidia_kepler_gop_injection: bool = False  # Set Kepler GOP Injection support

        ### MXM GPU Support
        self.metal_build: bool = False  # Set MXM Build support
        self.imac_vendor: str = "None"  # Set MXM GPU vendor
        self.imac_model:  str = "" #      Set MXM GPU model

        ## Miscellaneous build settings
        self.disallow_cpufriend:     bool = False  # Disable CPUFriend
        self.enable_wake_on_wlan:    bool = False  # Allow Wake on WLAN for modern Broadcom
        self.disable_tb:             bool = False  # Disable Thunderbolt Controller
        self.dGPU_switch:            bool = False  # Set Display GPU Switching for Windows
        self.force_surplus:          bool = False  # Force SurPlus patch in newer OSes
        self.force_latest_psp:       bool = False  # Force latest PatcherSupportPkg
        self.disable_fw_throttle:    bool = False  # Disable MSR Power Control and XCPM
        self.software_demux:         bool = False  # Enable Software Demux patch set
        self.force_vmm:              bool = False  # Force VMM patch
        self.disable_connectdrivers: bool = False  # Disable ConnectDrivers (hibernation)
        self.set_vmm_cpuid:          bool = False  # Set VMM bit inside CPUID
        self.disable_mediaanalysisd: bool = False  # Set mediaanalysisd to spawn
        self.set_alc_usage:          bool = True  #  Set AppleALC usage
        self.allow_modern_audio:     bool = True  #  Restore AppleHDA.kext on macOS Tahoe (Apple dropped analog audio for non-T2 audio routing)
        self.simplehda_audio:        bool = True  #  macOS Tahoe: restore audio from the EFI with SimpleHDA on supported models (model_array.SimpleHDAAudio), instead of the Modern Audio root patch
        self.allow_3rd_party_drives: bool = True  #  Allow ThirdPartyDrives quirk
        self.allow_nvme_fixing:      bool = True  #  Allow NVMe Kernel Space Patches
        self.apfs_trim_timeout:      bool = True  #  Set APFS Trim timeout
        self.disable_internal_ssd:   bool = False #  T2 only: hide the internal SSD (ANS2) from macOS via AppleANS2Disabler, to boot from an external USB SSD
        self.custom_sip_value:        int = None  #  Set custom SIP value

        ## Non-Metal OS support
        self.legacy_accel_support = [
            os_data.os_data.big_sur,
            os_data.os_data.monterey,
            os_data.os_data.ventura,
            os_data.os_data.sonoma,
            os_data.os_data.sequoia,
            os_data.os_data.tahoe
        ]

    @property
    def special_build(self):
        """
        Special builds are used for testing. They do not get updates through the updater
        """

        try:
            logging.info("Checking if the version is special")
            version.parse(self.patcher_version)
            return False
        except version.InvalidVersion:
            logging.info("We have confirmed that this is a special version")
            logging.info("You won't receive automatic updates.")
            return True
        except Exception as e:
            logging.error(f"We could not confirm whether you're using a special version: {e}")
            logging.info("You won't receive any updates to prevent an attacker from abusing the update API for malware delivery or denial of service attacks.")
            return True

    # Payload Location

    # Support Disk Images
    @property
    def payload_path_dmg(self):
        return self.original_path / Path("payloads.dmg")

    @property
    def payload_local_binaries_root_path_dmg(self):
        return self.original_path / Path("Universal-Binaries.dmg")

    @property
    def overlay_psp_path_dmg(self):
        return self.original_path / Path("DortaniaInternalResources.dmg")

    # OpenCore
    @property
    def opencore_version(self) -> str:
        """
        Veraltete Logik, die für Kompabilität reserviert ist, T2 Macs jetzt erhalten auch OpenCore 1.0.8 wie all anderen Macs
        Vorher, wegen Fehlern auf T2 Macs ins OpenCorePkg wurde ausschließlich nur von unseren Fork gebildet statt von Accidantheras offizielles Build
        """
        return self.opencore_version_t2 if self.opencore_build_for_t2 is True else self.opencore_version_non_t2

    @property
    def opencore_zip_name(self) -> str:
        """
        OpenCore-{DEBUG,RELEASE}.zip for T2 Macs, OpenCore-NON-T2-{DEBUG,RELEASE}.zip otherwise
        """
        variant = "DEBUG" if self.opencore_debug is True else "RELEASE"
        if self.opencore_build_for_t2 is True or self.opencore_build_for_t2 is False:
            return f"OpenCore-{variant}.zip"
        # Only an explicit True/False selects a package; anything else is a bug upstream
        raise ValueError(f"opencore_build_for_t2 must be True or False, got {self.opencore_build_for_t2!r}")

    @property
    def opencore_zip_source(self):
        return self.payload_path / Path("OpenCore") / Path(self.opencore_zip_name)

    @property
    def plist_template(self):
        return self.payload_path / Path("Config/config.plist")

    # Launch Services
    @property
    def launch_services_path(self):
        return self.payload_path / Path("Launch Services")

    @property
    def auto_patch_launch_agent_path(self):
        return self.launch_services_path / Path("com.bridgepatcher.bridgepatcher.auto-patch.plist")

    @property
    def rsr_monitor_launch_daemon_path(self):
        return self.launch_services_path / Path("com.bridgepatcher.bridgepatcher.rsr-monitor.plist")

    @property
    def update_launch_daemon_path(self):
        return self.launch_services_path / Path("com.bridgepatcher.bridgepatcher.macos-update.plist")

    @property
    def kdk_launch_daemon_path(self):
        return self.launch_services_path / Path("com.bridgepatcher.bridgepatcher.os-caching.plist")

    # ACPI
    @property
    def pci_ssdt_path(self):
        return self.payload_path / Path("ACPI/SSDT-CPBG.aml")

    @property
    def windows_ssdt_path(self):
        return self.payload_path / Path("ACPI/SSDT-PCI.aml")

    @property
    def demux_ssdt_path(self):
        return self.payload_path / Path("ACPI/SSDT-DGPU.aml")

    # Drivers
    @property
    def sequoia_apfs_driver_path(self):
        return self.payload_path / Path("Drivers/apfs_aligned.efi")

    @property
    def nvme_driver_path(self):
        return self.payload_path / Path("Drivers/NvmExpressDxe.efi")

    @property
    def exfat_legacy_driver_path(self):
        return self.payload_path / Path("Drivers/ExFatDxeLegacy.efi")

    @property
    def amd_gop_driver_path(self):
        return self.payload_path / Path("Drivers/AMDGOP.efi")

    @property
    def nvidia_kepler_gop_driver_path(self):
        return self.payload_path / Path("Drivers/NVGOP_GK.efi")

    @property
    def xhci_driver_path(self):
        return self.payload_path / Path("Drivers/XhciDxe.efi")

    @property
    def usb_bus_driver_path(self):
        return self.payload_path / Path("Drivers/UsbBusDxe.efi")

    @property
    def diags_launcher_path(self):
        return self.payload_path / Path("Drivers/diags.efi")

    @property
    def link_rate_driver_path(self):
        return self.payload_path / Path("Drivers/FixPCIeLinkRate.efi")

    @property
    def installer_sh_path(self):
        return self.payload_path / Path("Installer.sh")

    # Kexts
    @property
    def payload_kexts_path(self):
        return self.payload_path / Path("Kexts")

    @property
    def lilu_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/Lilu-v{self.lilu_version}-{self.kext_variant}.zip")

    @property
    def whatevergreen_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/WhateverGreen-v{self.whatevergreen_version}-{self.kext_variant}.zip")

    @property
    def whatevergreen_navi_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/WhateverGreen-v{self.whatevergreen_navi_version}-{self.kext_variant}.zip")

    @property
    def airportbcrmfixup_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/AirportBrcmFixup-v{self.airportbcrmfixup_version}-{self.kext_variant}.zip")

    @property
    def restrictevents_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/RestrictEvents-{self.restrictevents_version}-{self.kext_variant}.zip")

    @property
    def t2tahoefixup_path(self):
        # Only a Release build of T2TahoeFixup is bundled (the Debug build was dropped in #561
        # because it lagged behind the Release build), so it is used for both kext_variant values.
        return self.payload_kexts_path / Path(f"T2/T2TahoeFixup-{self.t2tahoefixup_version}-Release.zip")

    @property
    def appleans2disabler_path(self):
        # Codeless kext (Info.plist only): claims the T2's internal NVMe controller
        # (ANS2, PCI 106b:2005) with a dummy IOService so AppleANS2 never attaches.
        return self.payload_kexts_path / Path(f"T2/AppleANS2Disabler-{self.appleans2disabler_version}.zip")



    @property
    def efi_disabler_path(self):
        return self.payload_kexts_path / Path("Acidanthera/EFICheckDisabler.zip")

    @property
    def bcm570_path(self):
        return self.payload_kexts_path / Path(f"Ethernet/CatalinaBCM5701Ethernet-v{self.bcm570_version}.zip")

    @property
    def aquantia_path(self):
        return self.payload_kexts_path / Path(f"Ethernet/AppleEthernetAbuantiaAqtion-v{self.aquantia_version}.zip")

    @property
    def i210_path(self):
        return self.payload_kexts_path / Path(f"Ethernet/CatalinaIntelI210Ethernet-v{self.i210_version}.zip")

    @property
    def marvel_path(self):
        return self.payload_kexts_path / Path(f"Ethernet/MarvelYukonEthernet-v{self.marvel_version}.zip")

    @property
    def nforce_path(self):
        return self.payload_kexts_path / Path(f"Ethernet/nForceEthernet-v{self.nforce_version}.zip")

    @property
    def intel_82574l_path(self):
        return self.payload_kexts_path / Path(f"Ethernet/Intel82574L-v{self.intel_82574l_version}.zip")

    @property
    def intel_8254x_path(self):
        return self.payload_kexts_path / Path(f"Ethernet/AppleIntel8254XEthernet-v{self.intel_8254x_version}.zip")

    @property
    def apple_usb_11_injector_path(self):
        return self.payload_kexts_path / Path(f"USB/USB1.1-Injector-v{self.apple_usb_11_injector}.zip")

    @property
    def aicpupm_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleIntelCPUPowerManagement-v{self.aicpupm_version}.zip")

    @property
    def aicpupm_client_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleIntelCPUPowerManagementClient-v{self.aicpupm_version}.zip")

    @property
    def mce_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleMCEReporterDisabler-v{self.mce_version}.zip")

    @property
    def bigsursdxc_path(self):
        return self.payload_kexts_path / Path(f"Misc/BigSurSDXC-v{self.bigsursdxc_version}.zip")

    @property
    def monterey_ahci_path(self):
        return self.payload_kexts_path / Path(f"Misc/MonteAHCIPort-v{self.monterey_ahci_version}.zip")

    @property
    def apfs_zlib_path(self):
        return self.payload_kexts_path / Path(f"Misc/NoAVXFSCompressionTypeZlib-v{self.apfs_zlib_version}.zip")

    @property
    def apfs_zlib_v2_path(self):
        return self.payload_kexts_path / Path(f"Misc/NoAVXFSCompressionTypeZlib-AVXpel-v{self.apfs_zlib_v2_version}.zip")

    @property
    def apfs_zlib_tahoe_path(self):
        return self.payload_kexts_path / Path(f"Misc/NoAVXFSCompressionTypeZlib-AVXpel-Tahoe-v{self.apfs_zlib_tahoe_version}.zip")

    @property
    def multitouch_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleUSBMultitouch-v{self.multitouch_version}.zip")

    @property
    def top_case_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleUSBTopCase-v{self.topcase_version}.zip")

    @property
    def top_case_inj_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleTopCaseInjector-v{self.topcase_inj_version}.zip")

    @property
    def t1_key_store_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleKeyStore-v{self.t1_key_store_version}.zip")

    @property
    def t1_key_store_tahoe_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleKeyStore-Tahoe-v{self.t1_key_store_tahoe_version}.zip")

    @property
    def t1_credential_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleCredentialManager-v{self.t1_credential_version}.zip")

    @property
    def t1_sse_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleSSE-v{self.t1_sse_version}.zip")

    @property
    def t1_corecrypto_path(self):
        return self.payload_kexts_path / Path(f"Misc/corecrypto_T1-v{self.t1_corecrypto_version}.zip")

    @property
    def apple_spi_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleHSSPISupport-v{self.apple_spi_version}.zip")

    @property
    def apple_spi_hid_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleHSSPIHIDDriver-v{self.apple_spi_hid_version}.zip")

    @property
    def kernel_relay_path(self):
        return self.payload_kexts_path / Path(f"Misc/KernelRelayHost-v{self.kernel_relay_version}.zip")

    @property
    def mousse_path(self):
        return self.payload_kexts_path / Path(f"SSE/AAAMouSSE-v{self.mousse_version}.zip")

    @property
    def telemetrap_path(self):
        return self.payload_kexts_path / Path(f"SSE/telemetrap-v{self.telemetrap_version}.zip")

    @property
    def corecaptureelcap_path(self):
        return self.payload_kexts_path / Path(f"Wifi/corecaptureElCap-v{self.corecaptureelcap_version}.zip")

    @property
    def io80211elcap_path(self):
        return self.payload_kexts_path / Path(f"Wifi/IO80211ElCap-v{self.io80211elcap_version}.zip")

    @property
    def io80211legacy_path(self):
        return self.payload_kexts_path / Path(f"Wifi/IO80211FamilyLegacy-v{self.io80211legacy_version}.zip")

    @property
    def ioskywalk_path(self):
        return self.payload_kexts_path / Path(f"Wifi/IOSkywalkFamily-v{self.ioskywalk_version}.zip")

    @property
    def airport_atheros_tahoe_path(self):
        return self.payload_kexts_path / Path(f"Wifi/AirPortAtheros40-Tahoe-v{self.airport_atheros_tahoe_version}.zip")

    @property
    def airport_brcmnic_tahoe_path(self):
        return self.payload_kexts_path / Path(f"Wifi/AirPortBrcmNIC-Tahoe-v{self.airport_brcmnic_tahoe_version}.zip")

    @property
    def applealc_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/AppleALC-v{self.applealc_version}-{self.kext_variant}.zip")

    @property
    def simplehda_url(self):
        return f"https://github.com/laobamac/SimpleHDA/releases/download/v{self.simplehda_version}/SimpleHDA-Tahoe-v{self.simplehda_version}-RELEASE.zip"

    @property
    def simplehda_path(self):
        # Downloaded, never shipped. "downloads/" is git-ignored, so a from-source
        # checkout can't accidentally commit (and redistribute) it.
        return self.payload_path / Path(f"downloads/SimpleHDA-Tahoe-v{self.simplehda_version}-RELEASE.zip")

    @property
    def piixata_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleIntelPIIXATA-v{self.piixata_version}.zip")

    @property
    def piixata_monterey_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleIntelPIIXATA-Monterey-v{self.piixata_monterey_version}.zip")

    @property
    def backlight_injector_path(self):
        return self.payload_kexts_path / Path(f"Misc/BacklightInjector-v{self.backlight_injector_version}.zip")

    @property
    def backlight_injectorA_path(self):
        return self.payload_kexts_path / Path(f"Misc/BacklightInjectorA-v{self.backlight_injectorA_version}.zip")

    @property
    def cpufriend_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/CPUFriend-v{self.cpufriend_version}-{self.kext_variant}.zip")

    @property
    def smcspoof_path(self):
        return self.payload_kexts_path / Path(f"Misc/SMC-Spoof-v{self.smcspoof_version}.zip")

    @property
    def btspoof_path(self):
        return self.payload_kexts_path / Path(f"Misc/Bluetooth-Spoof-v{self.btspoof_version}.zip")

    @property
    def aspp_override_path(self):
        return self.payload_kexts_path / Path(f"Misc/ASPP-Override-v{self.aspp_override_version}.zip")

    @property
    def ecm_override_path(self):
        return self.payload_kexts_path / Path(f"Misc/ECM-Override-v{self.ecm_override_version}.zip")

    @property
    def nvmefix_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/NVMeFix-v{self.nvmefix_version}-{self.kext_variant}.zip")

    @property
    def featureunlock_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/FeatureUnlock-v{self.featureunlock_version}-{self.kext_variant}.zip")

    @property
    def debugenhancer_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/DebugEnhancer-v{self.debugenhancer_version}-{self.kext_variant}.zip")

    @property
    def bluetool_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/BlueToolFixup-v{self.bluetool_version}-{self.kext_variant}.zip")

    @property
    def autopkg_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/AutoPkgInstaller-v{self.autopkg_version}-{self.kext_variant}.zip")

    @property
    def cryptexfixup_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/CryptexFixup-v{self.cryptexfixup_version}-{self.kext_variant}.zip")

    @property
    def rsrhelper_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/RSRHelper-v{self.rsrhelper_version}-{self.kext_variant}.zip")

    @property
    def cslvfixup_path(self):
        return self.payload_kexts_path / Path(f"Acidanthera/CSLVFixup-v{self.cslvfixup_version}.zip")

    @property
    def amfipass_path(self):
        # AMFIPass is release only
        return self.payload_kexts_path / Path(f"Acidanthera/AMFIPass-v{self.amfipass_version}-RELEASE.zip")

    @property
    def innie_path(self):
        return self.payload_kexts_path / Path(f"Misc/Innie-v{self.innie_version}-{self.kext_variant}.zip")

    @property
    def simplemsr_path(self):
        return self.payload_kexts_path / Path(f"Misc/SimpleMSR-v{self.simplemsr_version}.zip")

    @property
    def gpu_wake_path(self):
        return self.payload_kexts_path / Path(f"Misc/AMDGPUWakeHandler-v{self.gpu_wake_version}.zip")

    @property
    def apple_trackpad_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleUSBTrackpad-v{self.apple_trackpad}.zip")

    @property
    def apple_isight_path(self):
        return self.payload_kexts_path / Path(f"Misc/LegacyUSBVideoSupport-v{self.apple_isight_version}.zip")

    @property
    def legacy_keyboard_path(self):
        return self.payload_kexts_path / Path(f"Misc/LegacyKeyboardInjector-v{self.legacy_keyboard}.zip")

    @property
    def apple_raid_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleRAIDCard-v{self.apple_raid_version}.zip")

    @property
    def kdkless_path(self):
        return self.payload_kexts_path / Path(f"Misc/KDKlessWorkaround-v{self.kdkless_version}-{self.kext_variant}.zip")

    @property
    def s3x_nvme_path(self):
        return self.payload_kexts_path / Path(f"Misc/IOS3XeFamily-v{self.s3x_nvme_version}.zip")

    @property
    def apple_camera_path(self):
        return self.payload_kexts_path / Path(f"Misc/AppleCameraInterface-v{self.apple_camera_version}.zip")

    @property
    def plist_folder_path(self):
        return self.payload_kexts_path / Path("Plists")

    @property
    def usb_maps_path(self):
        return self.plist_folder_path / Path("USBMaps")

    @property
    def usb_map_template_path(self):
        return self.plist_folder_path / Path("USB-Map.kext")

    @property
    def platform_plugin_plist_path(self):
        return self.plist_folder_path / Path("PlatformPlugin")

    @property
    def fw_family_path(self):
        return self.payload_kexts_path / Path(f"FireWire/IOFireWireFamily-v{self.fw_kext}.zip")

    @property
    def fw_sbp2_path(self):
        return self.payload_kexts_path / Path(f"FireWire/IOFireWireSBP2-v{self.fw_kext}.zip")

    @property
    def fw_bus_path(self):
        return self.payload_kexts_path / Path(f"FireWire/IOFireWireSerialBusProtocolTransport-v{self.fw_kext}.zip")

    # Build Location
    @property
    def build_path(self):
        if self.oc_build_path is None:
            return self.current_path / Path("Build-Folder/")
        else:
            return self.oc_build_path.parent

    @property
    def oc_build_folder_name(self) -> str:
        """
        Name of the folder the built EFI ends up in.

        Carries the target model so builds for different machines can sit next
        to each other in the same parent folder instead of overwriting one
        another. Falls back to the plain name when no model is known yet (the
        payload zip's own top-level folder is always the plain name, see
        payloads/OpenCore/Update-OpenCore.command).
        """
        model = self.custom_model or (self.computer.real_model if self.computer else None)
        if not model:
            return "OpenCore-Build"
        return f"OpenCore-Build-{str(model).replace('/', '-')}"

    @property
    def opencore_release_folder(self):
        return self.build_path / Path(self.oc_build_folder_name)

    @property
    def opencore_zip_copied(self):
        return self.build_path / Path(self.opencore_zip_name)

    @property
    def oc_folder(self):
        return self.opencore_release_folder / Path("EFI/OC/")

    @property
    def plist_path(self):
        return self.oc_folder / Path("config.plist")

    @property
    def acpi_path(self):
        return self.oc_folder / Path("ACPI")

    @property
    def drivers_path(self):
        return self.oc_folder / Path("Drivers")

    @property
    def kexts_path(self):
        return self.oc_folder / Path("Kexts")

    @property
    def resources_path(self):
        return self.oc_folder / Path("Resources")

    @property
    def map_kext_folder(self):
        return self.kexts_path / Path("USB-Map.kext")

    @property
    def map_kext_folder_tahoe(self):
        return self.kexts_path / Path("USB-Map-Tahoe.kext")

    @property
    def map_contents_folder(self):
        return self.map_kext_folder / Path("Contents")

    @property
    def map_contents_folder_tahoe(self):
        return self.map_kext_folder_tahoe / Path("Contents")

    @property
    def pp_kext_folder(self):
        return self.kexts_path / Path("CPUFriendDataProvider.kext")

    @property
    def pp_contents_folder(self):
        return self.pp_kext_folder / Path("Contents")

    @property
    def agdp_kext_folder(self):
        return self.kexts_path / Path("AGDP-Override.kext")

    @property
    def agdp_contents_folder(self):
        return self.agdp_kext_folder / Path("Contents")

    @property
    def agpm_kext_folder(self):
        return self.kexts_path / Path("AGPM-Override.kext")

    @property
    def agpm_contents_folder(self):
        return self.agpm_kext_folder / Path("Contents")

    @property
    def amc_kext_folder(self):
        return self.kexts_path / Path("AMC-Override.kext")

    @property
    def amc_contents_folder(self):
        return self.amc_kext_folder / Path("Contents")

    # Tools
    def _opencore_utility_path(self, utility: str) -> Path:
        """
        Path to an OpenCore utility in payloads/OpenCore/<utility>

        ocvalidate and macserial are the same binaries for T2 and non-T2 Macs
        """
        utility_path = self.payload_path / Path(f"OpenCore/{utility}")

        # A quarantined download makes Gatekeeper refuse to launch these unsigned
        # binaries, which used to abort the whole OpenCore build/installation
        return gatekeeper.prepare_executable(utility_path)

    @property
    def macserial_path(self):
        return self._opencore_utility_path("macserial")

    @property
    def disklabel_path(self):
        return self._opencore_utility_path("disklabel")

    @property
    def vault_path(self):
        return self.payload_path / Path("Tools/CreateVault/sign.command")

    @property
    def ocvalidate_path(self):
        return self._opencore_utility_path("ocvalidate")

    @property
    def helper_app_path(self):
        return self.payload_path / Path("Tools/BridgePatcher.app/Contents/MacOS/BridgePatcher")

    @property
    def rsrrepair_userspace_path(self):
        return self.payload_path / Path("Tools/RSRRepair")

    # Icons
    @property
    def icns_resource_path(self):
        # Running from source (or launcher binary not yet known): use the repo payloads
        if self.launcher_script or not self.launcher_binary:
            return self.payload_path / Path("Resources/AppIcons")
        return Path(self.launcher_binary).parent.parent / Path("Resources")

    @property
    def app_icons_resource_path(self):
        # PNG icons for the GUI. They live next to the .icns files: in
        # payloads/Resources/AppIcons from source, and in Contents/Resources in the
        # built app (ci_tooling/build_modules/application.py copies the whole folder).
        return self.icns_resource_path


    @property
    def patch_icon_path(self):
        if self.detected_os < os_data.os_data.big_sur:
            return self.app_icons_resource_path / Path("OC-Patch-WrenchAndScrewDriver.png")
        # There is no "OC-Patch-Wrench.icns" - newer OSes than Tahoe reuse the newest icon
        return self.app_icons_resource_path / Path(f"OC-Patch-{min(self.detected_os, os_data.os_data.tahoe)}.png")


    @property
    def app_icon_path(self):
        # Icon shown OUTSIDE the app windows: Dock icon while running, admin prompts,
        # update/auto-patcher dialogs, DMG mounts. Only macOS 26 Tahoe and newer in
        # Dark Mode get the dark variant here, as before.
        return self._resolve_app_icon(self.use_dark_app_icon)

    @property
    def in_app_icon_path(self):
        # Logo drawn INSIDE the app windows (main menu). Gets the dark variant on
        # every macOS with a Dark Mode, i.e. macOS 10.14 Mojave and newer.
        return self._resolve_app_icon(self.use_dark_in_app_icon)

    def _resolve_app_icon(self, dark: bool) -> Path:
        # Falls back to the regular icon if the dark file is missing (e.g. an older build).
        if dark:
            dark_icon = self.icns_resource_path / Path("OC-Patcher-Dark.icns")
            if dark_icon.exists():
                return dark_icon
        return self.icns_resource_path / Path("OC-Patcher.icns")

    @property
    def use_dark_app_icon(self) -> bool:
        """
        True when running on macOS 26 Tahoe or newer with Dark Mode active.
        Used for the Dock icon and the app's system dialogs.
        """
        if self.detected_os >= os_data.os_data.tahoe:
            return self.system_is_dark_mode()
        else:
            return False

    @property
    def use_dark_in_app_icon(self) -> bool:
        """
        True when running on macOS 10.14 Mojave or newer with Dark Mode active.
        Used only for the logos drawn inside the app (main menu, About).
        Dark Mode (and NSAppearanceNameDarkAqua) doesn't exist before Mojave.
        """
        if self.detected_os >= os_data.os_data.mojave:
            return self.system_is_dark_mode()
        else:
            return False

    @staticmethod
    def system_is_dark_mode() -> bool:
        """
        Determine whether the current appearance is Dark Mode.

        Prefers NSApp's effective appearance (accurate for "Auto" and for live
        switches while the GUI is running). Without an NSApplication instance
        (CLI, auto-patcher, privileged contexts) the AppleInterfaceStyle global
        preference is read instead. Any failure is treated as Light Mode.
        """
        try:
            from AppKit import NSApp, NSAppearanceNameAqua, NSAppearanceNameDarkAqua
            app = NSApp()
            if app is not None:
                match = app.effectiveAppearance().bestMatchFromAppearancesWithNames_([NSAppearanceNameAqua, NSAppearanceNameDarkAqua])
                return match == NSAppearanceNameDarkAqua
        except Exception:
            pass

        try:
            from Foundation import NSUserDefaults
            style = NSUserDefaults.standardUserDefaults().stringForKey_("AppleInterfaceStyle")
            return style is not None and str(style).lower() == "dark"
        except Exception:
            return False

    @property
    def app_icon_path_png(self):
        # Only used inside the app (About window), so Mojave+ like in_app_icon_path
        if self.use_dark_in_app_icon:
            dark_icon = self.icns_resource_path / Path("OC-Patcher-Dark.png")
            # In the built app the PNG lives in BridgePatcher.assets, not on disk
            from .support import image_handler
            if image_handler.exists(dark_icon):
                return dark_icon
        return self.app_icons_resource_path / Path("OC-Patcher.png")

    @property
    def icon_path_external(self):
        return self.payload_path / Path("Resources/DriveIcons/External/.VolumeIcon.icns")

    @property
    def icon_path_internal(self):
        return self.payload_path / Path("Resources/DriveIcons/Internal/.VolumeIcon.icns")

    @property
    def icon_path_sd(self):
        return self.payload_path / Path("Resources/DriveIcons/SD-Card/.VolumeIcon.icns")

    @property
    def icon_path_ssd(self):
        return self.payload_path / Path("Resources/DriveIcons/SSD/.VolumeIcon.icns")

    @property
    def icon_path_macos_generic(self):
        return self.app_icons_resource_path / Path("Generic.png")

    @property
    def icon_path_macos_big_sur(self):
        return self.app_icons_resource_path / Path("BigSur.png")

    @property
    def icon_path_macos_monterey(self):
        return self.app_icons_resource_path / Path("Monterey.png")

    @property
    def icon_path_macos_ventura(self):
        return self.app_icons_resource_path / Path("Ventura.png")

    @property
    def icon_path_macos_sonoma(self):
        return self.app_icons_resource_path / Path("Sonoma.png")

    @property
    def icon_path_macos_sequoia(self):
        return self.app_icons_resource_path / Path("Sequoia.png")

    @property
    def icon_path_macos_tahoe(self):
        return self.app_icons_resource_path / Path("Tahoe.png")

    @property
    def gui_path(self):
        return self.payload_path / Path("Resources/Resources.zip")

    @property
    def installer_pkg_path(self):
        return self.payload_path / Path("AutoPkg-Assets-T2.pkg")

    @property
    def installer_pkg_zip_path(self):
        return self.payload_path / Path("AutoPkg-Assets-T2.pkg.zip")

    # Apple Payloads Paths
    @property
    def payload_local_binaries_root_path(self):
        return self.payload_path / Path("Universal-Binaries")

    @property
    def kdk_download_path(self):
        return self.payload_path / Path("KDK.dmg")

    @property
    def metallib_download_path(self):
        return self.payload_path / Path("MetallibSupportPkg.pkg")

    @property
    def icons_path(self):
        return [
            str(self.icon_path_macos_generic),
            str(self.icon_path_macos_big_sur),
            str(self.icon_path_macos_monterey),
            str(self.icon_path_macos_ventura),
            str(self.icon_path_macos_sonoma),
            str(self.icon_path_macos_sequoia),
            str(self.icon_path_macos_tahoe),
        ]

    sbm_values = [
        "j137ap",  #  iMacPro1,1
        "j680ap",  #  MacBookPro15,1
        "j132ap",  #  MacBookPro15,2
        "j174ap",  #  Macmini8,1
        "j140kap",  # MacBookAir8,1
        "j780ap",  #  MacBookPro15,3
        "j213ap",  #  MacBookPro15,4
        "j140aap",  # MacBookAir8,2
        "j152fap",  # MacBookPro16,1
        "j160ap",  #  MacPro7,1
        "j230kap",  # MacBookAir9,1
        "j214kap",  # MacBookPro16,2
        "j223ap",  #  MacBookPro16,3
        "j215ap",  #  MacBookPro16,4
        "j185ap",  #  iMac20,1
        "j185fap",  # iMac20,2
        "x86legacy",  # non-T2 Macs/VMs, Monterey's boot.efi enforces this on all Macs
    ]

    sandy_board_id_stock = [
        "Mac-94245B3640C91C81",  # MacBookPro8,1
        "Mac-94245A3940C91C80",  # MacBookPro8,2
        "Mac-942459F5819B171B",  # MacBookPro8,3
        "Mac-C08A6BB70A942AC2",  # MacBookAir4,1
        "Mac-742912EFDBEE19B3",  # MacBookAir4,2
        "Mac-8ED6AF5B48C039E1",  # Macmini5,1
        "Mac-4BC72D62AD45599E",  # Macmini5,2
        "Mac-7BA5B2794B2CDB12",  # Macmini5,3
        "Mac-942B5BF58194151B",  # iMac12,1
        "Mac-942B59F58194171B",  # iMac12,2
        "Mac-94245AF5819B141B",  # AppleInternal MacBookPro8,3
        "Mac-942B5B3A40C91381",  # AppleInternal iMac12,2
    ]

    @property
    def patcher_name(self) -> str: # Anzeigename der App (früher "OpenCore Legacy Patcher T2"); sollte hier niemals T1 returnen, sonst es würde den Patcher selbst verwirren
        return APP_NAME

    @property
    def update_repo_link(self) -> str:
        """
        GitHub repository of the currently selected update channel
        (unknown channel keys fall back to the official repository)
        """
        return self._effective_update_channel["repo"]

    @property
    def update_releases_api_url(self) -> str:
        """
        GitHub API /releases endpoint of the selected update channel
        """
        return self.update_repo_link.replace("https://github.com/", "https://api.github.com/repos/").strip("/") + "/releases"

    @property
    def update_channel_label(self) -> str:
        return self._effective_update_channel["label"]

    @property
    def _effective_update_channel(self) -> dict:
        """
        Selected channel, or the official one if the selection is unknown or
        its repository is known to be gone (offline fork account)
        """
        if self.update_channel_status.get(self.update_channel) is False:
            return self.update_channels["official"]
        return self.update_channels.get(self.update_channel) or self.update_channels["official"]

    @property
    def available_update_channels(self) -> dict:
        """
        Channels shown in Settings: every channel whose repository is not known to be gone
        """
        return {
            key: channel for key, channel in self.update_channels.items()
            if key == "official" or self.update_channel_status.get(key) is not False
        }

    @property
    def selectable_update_channels(self) -> dict:
        """
        Channels offered in the Settings dropdown: the official one, every fork
        whose repository was confirmed reachable in this session, and the
        currently selected channel unless it is known to be gone.

        Forks that are still unchecked (launch check not finished yet) or whose
        state is unknown (no internet, timeout, rate limit, GitHub hiccup) are
        left out, so a fork that isn't available right now is never offered.
        The selected channel stays listed while unknown, so a user who is just
        offline doesn't see their choice silently replaced in the dropdown.
        """
        return {
            key: channel for key, channel in self.update_channels.items()
            if key == "official"
            or self.update_channel_status.get(key) is True
            or (key == self.update_channel and self.update_channel_status.get(key) is not False)
        }

    @property
    def update_channel_switch_pending(self) -> bool:
        """
        True when the user picked a different channel than the one the
        installed build came from. Version numbers of two different
        repositories are not comparable, so the updater then offers the
        channel's newest release even if its version number is lower.
        """
        selected  = self.update_channel if self.update_channel in self.available_update_channels else "official"
        installed = self.installed_update_channel if self.installed_update_channel in self.update_channels else "official"
        return selected != installed

    @property
    def patcher_full_name(self) -> str:
        return f"{self.patcher_name} version {self.patcher_version_label}"
