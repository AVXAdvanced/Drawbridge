"""
auto_update.py: Automatic root patch and OpenCore updates

After BridgePatcher itself was updated, the root patches on the system volume and
the OpenCore build on the EFI partition are still the ones of the previous build.
This module brings both up to date on its own, unless the user turned it off in
Settings > App ("Turn Off Auto Root Patch Updates" / "Turn Off Auto OpenCore
Updates"). Neither setting needs Experimental Features.

Flow (bridgepatcher/BridgePatcher#570, with the review's points addressed):

  Logged in, online (auto-patch LaunchAgent, or right after an in-app update):
    1. Root patches: if the installed root patches are from another build, run every
       check root patching itself would run (SIP, AMFI, SecureBootModel, FileVault,
       free space, a staged macOS update, ...) *before* touching anything. Then
       download and install everything patching needs (Kernel Debug Kit,
       MetallibSupportPkg). The PatcherSupportPkg must be the one bundled with the
       app. Nothing is left that needs the internet: the boot daemon below runs
       before login, without Wi-Fi. Offline, nothing is done until the next login.
    2. Without asking: write the state file, install a one-shot LaunchDaemon and
       revert the root patches (in this session, takes effect at the next restart).
    3. OpenCore: if the booted OpenCore is older than the installed app, build it
       and install it to the EFI partition OpenCore booted from. Takes effect at the
       next restart, so it costs no restart of its own. Only once the next boot can't
       meet the previous build's root patches: none installed (OpenCore-only setups),
       already this build's, or reverted in step 2. A new OpenCore booting the old
       root patches (ex. after AMFIPass, AMFI or SIP settings changed) can keep the
       Mac from booting, so then the user is asked instead (start.py).
    4. Ask for a restart: "Restart Now" restarts through loginwindow, "Later" leaves
       the update prepared. It then finishes at whatever restart comes next, and
       every login until then asks again. "Later" lasts at most 14 days: then a
       second one-shot LaunchDaemon (the restart deadline) warns for 10 minutes and
       restarts the Mac on its own.

  Boot daemon (root, before login, offline):
    5. Remove its own LaunchDaemon plist *first*, so it never runs a second time,
       whatever happens next. The attempt counter in the state file is a second
       guard against loops.
    6. Re-check everything (same app build, same macOS build, system volume really
       reverted, nothing missing offline, every patchset detected when it was staged
       still detected), patch, and only restart if patching succeeded. Success is
       only reported at the login after the Mac booted the new root patches.
       On any failure it does NOT restart: the Mac stays on Apple's sealed snapshot,
       which always boots (only without the root patches). The next login tells the
       user what went wrong and offers the root patcher.

  That is two restarts in total (revert -> patch), down from three, and the
  OpenCore update rides along with the first one.

The state file lives in a root-only directory, never in the user-writable settings
file, because it steers what a root process does at boot.

Steps 1-2 and 6 hold the system change lock (support/system_lock.py), like all root
patching and OpenCore installs: nothing else patches the system volume meanwhile.
"""

import os
import re
import sys
import time
import logging
import threading
import plistlib
import tempfile
import subprocess

from pathlib  import Path
from datetime import datetime, timedelta
from typing   import Callable, Optional

from packaging import version

from ... import constants

from ...datasets import os_data
from ...support  import (
    utilities,
    global_settings,
    subprocess_wrapper,
    network_handler,
    system_lock,
)
from ..patchsets import (
    HardwarePatchsetDetection,
    HardwarePatchsetSettings,
    HardwarePatchsetValidation,
    detect,
)
from .install import InstallAutomaticPatchingServices


# Global settings keys (Settings > App). Missing means "on": both are opt-out.
AUTO_ROOT_PATCH_UPDATES_KEY: str = "AutoRootPatchUpdates"
AUTO_OPENCORE_UPDATES_KEY:   str = "AutoOpenCoreUpdates"

# Remembers which build last installed OpenCore automatically, so a login before
# the restart that boots it does not build and install the same OpenCore again
AUTO_OPENCORE_INSTALLED_KEY: str = "AutoOpenCoreUpdateInstalled"

# Remembers for which build the user was already told why the automatic root patch
# update could not run, so the same notice does not come up at every login
AUTO_ROOT_PATCH_SKIP_NOTICE_KEY: str = "AutoRootPatchUpdateSkipNotice"

# Seconds to wait before each further try to unmount the EFI partition after an
# automatic OpenCore update (about 5 minutes in total), see _unmount_when_idle()
UNMOUNT_RETRY_DELAYS: tuple = (10, 20, 30, 60, 60, 120)

# Root-only state (see module docstring)
STATE_DIRECTORY: str = system_lock.STATE_DIRECTORY
STATE_FILE:      str = f"{STATE_DIRECTORY}/auto-root-patch-update.plist"

DAEMON_LABEL: str = "com.bridgepatcher.bridgepatcher.auto-root-patch-update"
DAEMON_PATH:  str = f"/Library/LaunchDaemons/{DAEMON_LABEL}.plist"
DAEMON_LOG:   str = "/var/log/bridgepatcher-auto-root-patch-update.log"
DAEMON_ARGUMENT: str = "--auto_root_patch_update"

# Restarts the Mac once "Later" ran out (STATE_MAX_AGE), see run_deadline_restart().
# Its argument must not contain DAEMON_ARGUMENT, see _boot_daemon_running().
DEADLINE_LABEL:    str = "com.bridgepatcher.bridgepatcher.auto-root-patch-restart"
DEADLINE_PATH:     str = f"/Library/LaunchDaemons/{DEADLINE_LABEL}.plist"
DEADLINE_ARGUMENT: str = "--auto_root_patch_restart"

# Warning shown before the deadline restart, and how long a restart through
# loginwindow may take (apps saving and quitting) before it's forced
DEADLINE_WARNING_SECONDS:  int = 10 * 60
DEADLINE_GRACEFUL_SECONDS: int = 5 * 60

STATE_FORMAT: int = 1

class Stage:
    REVERTED  = "reverted"   # Root patches reverted, waiting for the restart into Apple's snapshot
    PATCHING  = "patching"   # The boot daemon is patching (or died while doing so)
    COMPLETED = "completed"  # Patched, restarting into the new snapshot
    FAILED    = "failed"     # Gave up, Mac left on Apple's sealed snapshot
    CANCELLED = "cancelled"  # Turned off in Settings in between

class RootPatchUpdate:
    """
    Result of AutomaticUpdates.prepare_root_patch_update()
    """
    NOT_NEEDED = "not needed"  # Root patches are this build's, from a newer build, or none are installed
    TURNED_OFF = "turned off"  # From another build, but automatic root patch updates are off
    DEFERRED   = "deferred"    # From another build, offline: tried again at the next login
    STOPPED    = "stopped"     # From another build, couldn't be prepared (user was told), they stay active
    STAGED     = "staged"      # Reverted: the next boot is Apple's snapshot, the boot daemon patches

# The previous build's root patches stay active at the next boot: the new OpenCore
# must not be installed without asking (see the module docstring, step 3)
OLD_ROOT_PATCHES_ACTIVE: set = {RootPatchUpdate.TURNED_OFF, RootPatchUpdate.DEFERRED, RootPatchUpdate.STOPPED}

# The boot daemon patches once. A second start for the same state means the first
# one died (crash, power loss, kernel panic) - try again is exactly the loop to avoid.
MAX_ATTEMPTS: int = 1

# How long "Later" lasts: then the Mac restarts on its own to finish the update
# (run_deadline_restart()). Not a limit for the boot daemon: by then the old root
# patches are already reverted, and refusing to patch would leave the Mac without
# any (ex. after it was switched off through the deadline).
STATE_MAX_AGE: timedelta = timedelta(days=14)

# Free space on the Data volume needed before reverting. Merging a Kernel Debug Kit
# into the system volume and rebuilding the Kernel Collections need a few GB, and a
# full disk halfway through patching is the failure the review asked to rule out.
MIN_FREE_SPACE_WITH_KDK:    int = 15 * 1024 ** 3
MIN_FREE_SPACE_WITHOUT_KDK: int =  5 * 1024 ** 3

# Validation results that must not stop an automatic update:
# - "Revert first" is exactly what the automatic update does
# - the summaries are derived from the others
# - a missing network is only reported for resources the update downloads first
IGNORED_VALIDATIONS: set = {
    HardwarePatchsetValidation.PATCHING_NOT_POSSIBLE,
    HardwarePatchsetValidation.UNPATCHING_NOT_POSSIBLE,
    HardwarePatchsetValidation.REPATCHING_NOT_SUPPORTED,
    HardwarePatchsetValidation.MISSING_NETWORK_CONNECTION,
}


def auto_root_patch_updates_enabled() -> bool:
    """
    Whether root patches are updated automatically (Settings > App)
    """
    return global_settings.GlobalEnviromentSettings().read_property(AUTO_ROOT_PATCH_UPDATES_KEY) is not False


def auto_opencore_updates_enabled() -> bool:
    """
    Whether OpenCore is updated automatically (Settings > App)
    """
    return global_settings.GlobalEnviromentSettings().read_property(AUTO_OPENCORE_UPDATES_KEY) is not False


def _strip_v(value) -> str:
    return str(value or "").strip().removeprefix("v")


def _parse_version(value) -> Optional[version.Version]:
    try:
        return version.parse(_strip_v(value))
    except (version.InvalidVersion, TypeError):
        return None


class AutomaticUpdates:
    """
    Automatic root patch and OpenCore updates, see module docstring
    """

    def __init__(self, global_constants: constants.Constants,
                 ask:    Callable[[str, str, str], bool] = None,
                 notify: Callable[[str, str], None] = None) -> None:
        """
        Parameters:
            ask:    (message, cancel label, confirm label) -> True if confirmed
            notify: (title, message) -> None
        Both default to AppleScript dialogs, which work from the LaunchAgent and
        from the GUI alike.
        """
        self.constants: constants.Constants = global_constants
        self._ask    = ask    or self._ask_applescript
        self._notify = notify or self._notify_applescript
        self._services = InstallAutomaticPatchingServices(self.constants)
        # Why update_opencore() didn't install OpenCore, for the prompt the auto
        # patcher falls back to (start.py). Empty when there was nothing to report.
        self.opencore_error: str = ""
        # Whether that was a failure the user is notified about right away, not a
        # setup where OpenCore isn't updated automatically anyway (custom model, ...)
        self.opencore_failed: bool = False


    # ------------------------------------------------------------------
    # Dialogs
    # ------------------------------------------------------------------

    def _ask_applescript(self, message: str, cancel_label: str, confirm_label: str) -> bool:
        message = subprocess_wrapper.applescript_quote(message)
        cancel_label = subprocess_wrapper.applescript_quote(cancel_label)
        confirm_label = subprocess_wrapper.applescript_quote(confirm_label)
        args = [
            "/usr/bin/osascript",
            "-e",
            f'display dialog "{message}" buttons {{"{cancel_label}", "{confirm_label}"}} '
            f'default button "{confirm_label}" cancel button "{cancel_label}" '
            f'with icon POSIX file "{self.constants.app_icon_path}"',
        ]
        try:
            return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).returncode == 0
        except Exception as e:
            logging.error(f"- Failed to show dialog: {e}")
            return False


    def _notify_applescript(self, title: str, message: str) -> None:
        title = subprocess_wrapper.applescript_quote(title)
        message = subprocess_wrapper.applescript_quote(message)
        args = [
            "/usr/bin/osascript",
            "-e",
            f'display dialog "{message}" with title "{title}" buttons {{"OK"}} default button "OK" '
            f'with icon POSIX file "{self.constants.app_icon_path}"',
        ]
        try:
            subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except Exception as e:
            logging.error(f"- Failed to show dialog: {e}")


    def _progress(self, message: str) -> None:
        """
        Non-blocking notification for steps that take a while
        """
        message = subprocess_wrapper.applescript_quote(message)
        try:
            subprocess.Popen(
                ["/usr/bin/osascript", "-e", f'display notification "{message}" with title "BridgePatcher"'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
        except Exception as e:
            logging.error(f"- Failed to show notification: {e}")


    # ------------------------------------------------------------------
    # What is outdated
    # ------------------------------------------------------------------

    def root_patches_outdated(self) -> bool:
        """
        Whether the root patches on the booted system volume come from another build

        Same comparison root patching uses to demand a revert first
        ('_validation_check_repatching_not_possible()'), limited to the "other build"
        cases. Root patches from a *newer* build than the running app (ie. the app was
        downgraded) are left alone.
        """
        manifest = detect.read_root_volume_manifest()
        if not manifest:
            return False

        installed_version = utilities.manifest_patcher_version(manifest)
        installed_psp     = manifest.get("PatcherSupportPkg")
        running_version   = f"v{self.constants.patcher_version}"
        running_psp       = f"v{self.constants.patcher_support_pkg_version}"

        if installed_version and installed_version != running_version:
            installed_parsed = _parse_version(installed_version)
            running_parsed   = _parse_version(running_version)
            if installed_parsed and running_parsed and installed_parsed > running_parsed:
                logging.info(f"- Root patches are from a newer build ({installed_version} vs {running_version}), leaving them alone")
                return False
            logging.info(f"- Root patches are from another build ({installed_version} vs {running_version})")
            return True

        if installed_psp and installed_psp != running_psp:
            logging.info(f"- Root patches use another PatcherSupportPkg ({installed_psp} vs {running_psp})")
            return True

        if manifest.get("Commit URL") != self.constants.commit_info[2]:
            logging.info("- Root patches are from another commit")
            return True

        return False


    def opencore_outdated(self) -> bool:
        """
        Whether the booted OpenCore is older than the installed app
        """
        booted = self.constants.computer.booted_patcher_version
        if not booted:
            return False
        if booted == self.constants.patcher_version:
            return False
        if self.constants.special_build is True:
            return True
        booted_parsed  = _parse_version(booted)
        running_parsed = _parse_version(self.constants.patcher_version)
        if booted_parsed is None or running_parsed is None:
            return False
        return running_parsed > booted_parsed


    # ------------------------------------------------------------------
    # OpenCore
    # ------------------------------------------------------------------

    def _wait_for_payloads(self) -> None:
        thread = getattr(self.constants, "unpack_thread", None)
        if thread is not None and thread.is_alive():
            logging.info("- Waiting for payloads to be mounted")
            thread.join()


    def _diskutil_info(self, identifier: str) -> dict:
        try:
            return plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "info", "-plist", identifier], stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout)
        except Exception:
            return {}


    def _partition_has_booted_opencore(self, partition: str) -> bool:
        """
        Whether an EFI partition holds the OpenCore that is booted right now: its
        config.plist was built by the build the booted OpenCore reports in NVRAM
        (efi_builder/build.py _set_revision(): "Build-Version" = "<version> - <date>"),
        or by a newer one, when OpenCore was updated there since the last restart
        """
        booted_version = self.constants.computer.booted_patcher_version
        mount_point = self._diskutil_info(partition).get("MountPoint")
        mounted_here = False
        if not mount_point:
            result = subprocess_wrapper.run_as_root(["/usr/sbin/diskutil", "mount", partition], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if result.returncode != 0:
                logging.info(f"  - Could not mount {partition}")
                return False
            mounted_here = True
            mount_point = self._diskutil_info(partition).get("MountPoint")

        found = False
        try:
            if mount_point:
                config = plistlib.loads((Path(mount_point) / "EFI" / "OC" / "config.plist").read_bytes())
                build_version = str(config.get("#Revision", {}).get("Build-Version", ""))
                built_version = build_version.split(" - ")[0].strip()
                built_parsed = _parse_version(built_version)
                booted_parsed = _parse_version(booted_version)
                found = built_version == booted_version or (built_parsed is not None and booted_parsed is not None and built_parsed >= booted_parsed)
                logging.info(f"  - {partition}: OpenCore built by {build_version or 'an unknown build'}")
            else:
                logging.info(f"  - {partition}: no mount point after mounting it")
        except FileNotFoundError:
            logging.info(f"  - {partition}: no OpenCore")
        except Exception as e:
            logging.info(f"  - {partition}: could not read its OpenCore config: {e}")
        finally:
            # install_opencore() mounts the partition it installs to on its own
            if mounted_here:
                subprocess_wrapper.run_as_root(["/usr/sbin/diskutil", "umount", partition], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return found


    def _efi_partitions(self, whole_disk: str) -> list:
        try:
            disk_list = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist", whole_disk], stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout)
            partitions = disk_list["AllDisksAndPartitions"][0].get("Partitions", [])
        except Exception as e:
            logging.info(f"  - Could not list the partitions of {whole_disk}: {e}")
            return []
        return [entry["DeviceIdentifier"] for entry in partitions if entry.get("Content") == "EFI" and entry.get("DeviceIdentifier")]


    def _find_booted_opencore_partition(self) -> Optional[str]:
        """
        Find the EFI partition OpenCore booted from without OpenCore's boot-path

        OpenCore doesn't always expose boot-path to macOS (not on every T2 Mac), so
        constants.booted_oc_disk can be unknown even though our OpenCore is booted.
        Check the EFI partitions of every physical disk, the macOS disk first
        (OpenCore may as well sit on an external drive while macOS is on the
        internal one), and only accept an EFI partition whose OpenCore was built by
        the booted build or a newer one (updated since the last restart). Nothing is guessed: no match, or more than one, means no
        automatic update.
        """
        if not self.constants.computer.booted_patcher_version:
            logging.info("- The booted OpenCore reports no BridgePatcher version, not looking for its partition")
            return None

        whole_disks = []
        macos_disk = utilities.get_disk_path()
        for store in utilities.find_apfs_physical_volume(macos_disk):
            whole_disk = self._diskutil_info(store).get("ParentWholeDisk")
            if whole_disk and whole_disk not in whole_disks:
                whole_disks.append(whole_disk)
        try:
            all_disks = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist"], stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout).get("WholeDisks", [])
        except Exception as e:
            logging.info(f"  - Could not list the disks: {e}")
            all_disks = []
        for whole_disk in all_disks:
            # Disk images and APFS containers are "Virtual" and have no EFI partition of ours
            if whole_disk not in whole_disks and self._diskutil_info(whole_disk).get("VirtualOrPhysical") != "Virtual":
                whole_disks.append(whole_disk)

        logging.info(f"- OpenCore didn't expose its boot path, looking for it (macOS on {macos_disk}, disks: {whole_disks or 'none found'})")
        found = []
        for whole_disk in whole_disks:
            efi_partitions = self._efi_partitions(whole_disk)
            logging.info(f"  - EFI partitions on {whole_disk}: {efi_partitions or 'none'}")
            found += [partition for partition in efi_partitions if self._partition_has_booted_opencore(partition)]

        if len(found) == 1:
            logging.info(f"- Found the booted OpenCore on {found[0]}")
            return found[0]
        if found:
            logging.info(f"- Several EFI partitions hold an OpenCore of the booted build or newer ({', '.join(found)}), can't tell which one booted")
        else:
            logging.info(f"- No EFI partition holds the booted OpenCore ({self.constants.computer.booted_patcher_version}) or a newer one")
        return None


    def _opencore_not_updated(self, reason: str, error: bool = False, failed: bool = True) -> bool:
        """
        Log and remember why OpenCore was not updated automatically

        Parameters:
            error:  Log as an error
            failed: The update should have happened, notify the user (start.py)

        Returns:
            bool: always False, update_opencore()'s result
        """
        if error:
            logging.error(f"- {reason}")
        else:
            logging.info(f"- {reason}, not updating OpenCore automatically")
        self.opencore_error = reason
        self.opencore_failed = failed
        return False


    def update_opencore(self, root_patch_update: str = RootPatchUpdate.NOT_NEEDED) -> bool:
        """
        Build OpenCore and install it to the EFI partition it booted from

        Parameters:
            root_patch_update: prepare_root_patch_update()'s result in this run. While
                               the previous build's root patches stay active at the next
                               boot, OpenCore is not installed (module docstring, step 3).

        Returns:
            bool: True if a new OpenCore was installed
        """
        if not auto_opencore_updates_enabled():
            logging.info("- Automatic OpenCore updates are turned off")
            return False

        if global_settings.GlobalEnviromentSettings().read_property(AUTO_OPENCORE_INSTALLED_KEY) == self.constants.patcher_version:
            logging.info("- OpenCore of this build is already installed, waiting for a restart")
            return False

        if root_patch_update in OLD_ROOT_PATCHES_ACTIVE:
            # Not a failure the user is notified about: the OpenCore prompt start.py
            # falls back to says why, and installing from there is the user's choice
            return self._opencore_not_updated(
                "The root patches of the previous BridgePatcher build are still installed, and the new OpenCore "
                "might not boot with them. Update the root patches first from BridgePatcher's root patching menu",
                failed=False,
            )

        if self.constants.custom_model is not None:
            return self._opencore_not_updated("A custom model is set", failed=False)
        if self.constants.host_is_hackintosh is True:
            return self._opencore_not_updated("Hackintosh detected", failed=False)
        if self.constants.launcher_script is not None:
            return self._opencore_not_updated("Running from source", failed=False)

        # Lazy imports: efi_builder and the installer pull in most of the app, and
        # sys_patch (which imports this package) must not depend on them
        from ...efi_builder import build
        from ...support     import install
        from ...wx_gui      import gui_support

        if not gui_support.CheckProperties(self.constants).host_can_build():
            return self._opencore_not_updated("This Mac can't build OpenCore")

        partition = self.constants.booted_oc_disk
        if not partition:
            # Not stored in constants.booted_oc_disk: start.py's boot drive check would
            # then ask to move an OpenCore on an external drive to the internal one,
            # which it can't do without OpenCore's boot-path either
            partition = self._find_booted_opencore_partition()
        if not partition:
            return self._opencore_not_updated("Could not find the partition OpenCore booted from")

        self._wait_for_payloads()

        logging.info(f"- Updating OpenCore automatically ({self.constants.computer.booted_patcher_version} -> {self.constants.patcher_version}) on {partition}")
        try:
            build.BuildOpenCore(self.constants.computer.real_model, self.constants)
        except (Exception, SystemExit):
            self._opencore_not_updated("Building OpenCore failed", error=True)
            logging.exception("Stack Trace:")
            return False

        if not (Path(self.constants.opencore_release_folder) / "EFI" / "OC").exists():
            return self._opencore_not_updated("Building OpenCore produced no EFI/OC folder", error=True)

        try:
            installed = install.tui_disk_installation(self.constants).install_opencore(partition)
        except (Exception, SystemExit):
            # install_opencore() calls sys.exit(3) on some failures; the auto patcher
            # has more to do after this, so it must not take the process down
            self._opencore_not_updated(f"Installing OpenCore to {partition} failed", error=True)
            logging.exception("Stack Trace:")
            return False

        if installed is not True:
            return self._opencore_not_updated(f"Installing OpenCore to {partition} failed", error=True)

        global_settings.GlobalEnviromentSettings().write_property(AUTO_OPENCORE_INSTALLED_KEY, self.constants.patcher_version)
        logging.info("- OpenCore updated, takes effect at the next restart")
        # Not a daemon thread: the auto patcher process stays alive until it's done
        threading.Thread(target=self._unmount_when_idle, args=(partition,)).start()
        return True


    def _unmount_when_idle(self, partition: str) -> None:
        """
        Unmount the EFI partition OpenCore was installed to, once nothing uses it anymore

        install_opencore() gives up after a few seconds, since the GUI waits for it. Right
        after the copy, an external drive's EFI partition often stays busy for longer
        (ex. Spotlight indexing the new files), and nothing tried again, so it stayed
        mounted until ejected by hand. In the background there's time to wait. Never
        forced: a forced unmount of a FAT volume that is still written to can corrupt it.
        """
        result = None
        for delay in UNMOUNT_RETRY_DELAYS:
            if not self._diskutil_info(partition).get("MountPoint"):
                if result is not None:
                    logging.info(f"- Unmounted {partition}")
                return
            logging.info(f"- {partition} is still mounted, trying to unmount it again in {delay} seconds")
            time.sleep(delay)
            result = subprocess_wrapper.run_as_root(["/usr/sbin/diskutil", "umount", partition], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if self._diskutil_info(partition).get("MountPoint"):
            logging.warning(f"- Could not unmount {partition}, it stays mounted until it's ejected or the Mac restarts")
            if result is not None:
                subprocess_wrapper.log(result)
        else:
            logging.info(f"- Unmounted {partition}")


    # ------------------------------------------------------------------
    # Root patches: before the first restart
    # ------------------------------------------------------------------

    def _installed_binary_is_running(self) -> bool:
        """
        The boot daemon runs the installed copy of the app. Only stage an update if
        that copy is what is running now, so the checks below were made by the same
        build that will patch.
        """
        binary = Path(self._services._resolve_patcher_binary())
        if not binary.exists():
            logging.info(f"- Installed patcher not found: {binary}")
            return False
        try:
            if binary.resolve() == Path(sys.executable).resolve():
                return True
        except OSError:
            pass
        try:
            info = plistlib.load((binary.parent.parent / "Info.plist").open("rb"))
        except Exception:
            return False
        return info.get("CFBundleShortVersionString") == self.constants.patcher_version or info.get("CFBundleVersion") == self.constants.patcher_version


    @staticmethod
    def _blocking_validations(device_properties: dict) -> list:
        return [
            key.replace("Validation: ", "") for key, value in device_properties.items()
            if key.startswith("Validation:") and value is True and key not in IGNORED_VALIDATIONS
        ]


    def preflight(self) -> tuple:
        """
        Everything that would make the boot daemon fail, checked before anything changes

        Returns:
            (detection, "") if the update can run, (None, reason) otherwise
        """
        if not auto_root_patch_updates_enabled():
            return None, "Automatic root patch updates are turned off in Settings."
        if self.constants.launcher_script is not None:
            return None, "Automatic root patch updates are not available when running from source."
        if self.constants.detected_os < os_data.os_data.big_sur:
            return None, "Automatic root patch updates need macOS Big Sur or newer."
        if self.constants.computer.real_model and self.constants.computer.real_model.startswith("VMware"):
            return None, "Automatic root patch updates are not available in virtual machines."
        # No PatcherSupportPkg check: Universal-Binaries.dmg always comes from the app's
        # own payloads (sys_patch/utilities/dmg_mount.py), so the boot daemon never
        # needs the internet for it
        if not self._installed_binary_is_running():
            return None, "The installed copy of BridgePatcher is not the one running."
        if utilities.fetch_staged_update(variant="Update")[0] is not None:
            return None, "A macOS update is waiting to be installed. Install it first."
        if Path(DAEMON_PATH).exists() or Path(DEADLINE_PATH).exists() or Path(STATE_FILE).exists():
            return None, "An automatic root patch update is already in progress."

        detection = HardwarePatchsetDetection(self.constants)
        if not detection.patches:
            return None, "This Mac needs no root patches."
        if not detection.can_unpatch:
            return None, "The root patches can't be reverted on this Mac right now."

        blockers = self._blocking_validations(detection.device_properties)
        if blockers:
            return None, "Root patching is not possible right now: " + "; ".join(blockers)

        needs_kdk = detection.device_properties.get(HardwarePatchsetSettings.KERNEL_DEBUG_KIT_REQUIRED, False) is True
        required  = MIN_FREE_SPACE_WITH_KDK if needs_kdk else MIN_FREE_SPACE_WITHOUT_KDK
        data_volume = "/System/Volumes/Data" if Path("/System/Volumes/Data").exists() else "/"
        try:
            free = utilities.get_free_space(data_volume)
        except Exception as e:
            return None, f"Could not determine the free disk space: {e}"
        if free < required:
            return None, f"Not enough free disk space: {free / 1024 ** 3:.1f} GB free, {required / 1024 ** 3:.0f} GB needed."

        return detection, ""


    def _install_kdk(self) -> str:
        from ...support import kdk_handler

        logging.info("- Downloading Kernel Debug Kit")
        kdk = kdk_handler.KernelDebugKitObject(self.constants, self.constants.detected_os_build, self.constants.detected_os_version)
        if kdk.success is False:
            return f"Kernel Debug Kit: {kdk.error_msg or 'not available'}"
        download = kdk.retrieve_download()
        if download is None:
            return "" if kdk.success else f"Kernel Debug Kit: {kdk.error_msg or 'not available'}"
        download.download(spawn_thread=False)
        if not download.download_complete:
            return "Kernel Debug Kit: the download did not finish."
        if kdk.validate_kdk_checksum() is False:
            return f"Kernel Debug Kit: {kdk.error_msg or 'checksum validation failed'}"
        # Installed to /Library/Developer/KDKs: the download itself sits in the
        # payloads overlay, which is gone after the restart
        if not kdk_handler.KernelDebugKitUtilities().install_kdk_dmg(Path(self.constants.kdk_download_path)):
            return "Kernel Debug Kit: installing it failed."
        return ""


    def _install_metallib(self) -> str:
        from ...support import metallib_handler

        logging.info("- Downloading MetallibSupportPkg")
        metallib = metallib_handler.MetalLibraryObject(self.constants, self.constants.detected_os_build, self.constants.detected_os_version)
        if metallib.success is False:
            return f"MetallibSupportPkg: {metallib.error_msg or 'not available'}"
        download = metallib.retrieve_download()
        if download is None:
            return "" if metallib.success else f"MetallibSupportPkg: {metallib.error_msg or 'not available'}"
        download.download(spawn_thread=False)
        if not download.download_complete:
            return "MetallibSupportPkg: the download did not finish."
        if not metallib.install_metallib():
            return f"MetallibSupportPkg: {metallib.error_msg or 'installing it failed'}"
        return ""


    def prepare_offline_resources(self, detection: HardwarePatchsetDetection) -> str:
        """
        Download and install everything root patching needs from the internet

        Returns:
            str: "" on success, otherwise why not
        """
        properties = detection.device_properties
        missing = [
            name for key, name in (
                (HardwarePatchsetSettings.KERNEL_DEBUG_KIT_MISSING,     "Kernel Debug Kit"),
                (HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_MISSING, "MetallibSupportPkg"),
            ) if properties.get(key) is True
        ]
        if missing:
            # Downloads land in the payloads overlay (constants.kdk_download_path, ...)
            self._wait_for_payloads()
            self._progress(f"Downloading {' and '.join(missing)} for the root patch update. This can take a while.")

        if properties.get(HardwarePatchsetSettings.KERNEL_DEBUG_KIT_MISSING) is True:
            error = self._install_kdk()
            if error:
                return error
        if properties.get(HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_MISSING) is True:
            error = self._install_metallib()
            if error:
                return error

        # Ask detection itself, the boot daemon will
        recheck = HardwarePatchsetDetection(self.constants).device_properties
        for missing in (HardwarePatchsetSettings.KERNEL_DEBUG_KIT_MISSING, HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_MISSING):
            if recheck.get(missing) is True:
                return f"{missing.replace('Settings: ', '')} after downloading it."
        return ""


    def _settings_owner_uid(self) -> int:
        try:
            return os.stat(global_settings.SETTINGS_PLIST_PATH).st_uid
        except OSError:
            return os.getuid()


    def _new_state(self, detection: HardwarePatchsetDetection) -> dict:
        manifest = detect.read_root_volume_manifest()
        return {
            "Format":              STATE_FORMAT,
            "Stage":               Stage.REVERTED,
            "Target Version":      self.constants.patcher_version,
            "PatcherSupportPkg":   self.constants.patcher_support_pkg_version,
            "Previous Version":    _strip_v(utilities.manifest_patcher_version(manifest)) if manifest else "",
            "OS Build":            self.constants.detected_os_build,
            "Created":             datetime.now().isoformat(timespec="seconds"),
            "Attempts":            0,
            # Detected online, with everything: the boot daemon refuses to patch less
            # (offline, detection may keep only the networking patches)
            "Patchsets":           sorted(detection.patches),
            "Settings Owner UID":  self._settings_owner_uid(),
            "Reason":              "",
        }


    def _stage(self, detection: HardwarePatchsetDetection) -> str:
        """
        Write the state file, install the boot daemon and schedule the restart deadline

        Returns:
            str: "" on success, otherwise why not (and nothing is left behind)
        """
        state = self._new_state(detection)
        deadline = self._deadline(state)
        try:
            self._services.install_root_owned_file(STATE_FILE, plistlib.dumps(state))
            self._services.install_auto_root_patch_update_daemon(DAEMON_PATH, DAEMON_LABEL, DAEMON_LOG)
            # Local time, like datetime.now() everywhere in the state
            self._services.install_auto_root_patch_update_daemon(
                DEADLINE_PATH, DEADLINE_LABEL, DAEMON_LOG,
                argument=DEADLINE_ARGUMENT,
                start_calendar_interval={"Month": deadline.month, "Day": deadline.day, "Hour": deadline.hour, "Minute": deadline.minute},
            )
            self._services.load_launch_daemon(DEADLINE_PATH)
            logging.info(f"- Restart deadline: {deadline:%Y-%m-%d %H:%M}")
        except Exception as e:
            logging.error(f"- Failed to stage the automatic root patch update: {e}")
            logging.exception("Stack Trace:")
            self.clear()
            return f"Could not prepare the update: {e}"
        return ""


    def clear(self) -> None:
        """
        Remove the boot daemon, the restart deadline and the state file
        """
        try:
            self._services.unload_launch_daemon(DEADLINE_LABEL)
        except Exception as e:
            logging.error(f"- Failed to unload {DEADLINE_LABEL}: {e}")
        for path in (DAEMON_PATH, DEADLINE_PATH, STATE_FILE):
            try:
                self._services.remove_root_owned_file(path)
            except Exception as e:
                logging.error(f"- Failed to remove {path}: {e}")


    def _revert(self) -> bool:
        from ..sys_patch import PatchSysVolume

        self.constants.root_patcher_succeeded = False
        try:
            PatchSysVolume(self.constants.computer.real_model, self.constants, None).start_unpatch()
        except Exception:
            logging.error("- Reverting root patches failed")
            logging.exception("Stack Trace:")
            return False
        return self.constants.root_patcher_succeeded is True


    def _restart_with_prompt(self) -> None:
        """
        Restart through loginwindow, so open apps can still save their documents
        """
        try:
            subprocess.run(
                ["/usr/bin/osascript", "-e", 'tell application "loginwindow" to «event aevtrrst»'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )
        except Exception as e:
            logging.error(f"- Failed to restart: {e}")


    def _skip_notice(self, reason: str) -> None:
        """
        Tell the user once per build why the root patches were not updated
        """
        settings = global_settings.GlobalEnviromentSettings()
        if settings.read_property(AUTO_ROOT_PATCH_SKIP_NOTICE_KEY) == self.constants.patcher_version:
            return
        settings.write_property(AUTO_ROOT_PATCH_SKIP_NOTICE_KEY, self.constants.patcher_version)
        self._notify(
            "Root Patches Not Updated",
            f"BridgePatcher could not update your root patches automatically:\n\n{reason}\n\n"
            "Your Mac keeps its current root patches. You can update them from BridgePatcher's root patching menu.",
        )


    def prepare_root_patch_update(self) -> str:
        """
        Logged-in part of the automatic root patch update, up to the revert

        Doesn't ask for the restart: OpenCore is installed in between (start.py), and
        "Restart Now" would restart before it. Call offer_restart() afterwards.

        Returns:
            str: a RootPatchUpdate value
        """
        if utilities.check_seal() is True or not self.root_patches_outdated():
            return RootPatchUpdate.NOT_NEEDED
        if not auto_root_patch_updates_enabled():
            logging.info("- Automatic root patch updates are turned off")
            return RootPatchUpdate.TURNED_OFF

        # Offline, root patch detection hides what's missing: it keeps only the
        # networking patches and clears "Kernel Debug Kit / MetallibSupportPkg missing"
        # (detect.py _handle_missing_network_connection()). preflight() would then
        # pass, nothing would be downloaded, and the offline boot daemon would install
        # the networking patches alone and report success. Try again at the next login
        # instead - often the network just wasn't up yet, so no notice for this.
        if network_handler.NetworkUtilities().verify_network_connection() is False:
            logging.info("- No internet connection, not updating root patches automatically until the next login")
            return RootPatchUpdate.DEFERRED

        # Held from the checks to the revert: root patching started meanwhile (ex. from
        # the GUI this update was started from) would otherwise run alongside it
        with system_lock.hold("Automatic root patch update") as locked:
            if not locked:
                logging.info("- Another process is changing the system, not updating root patches automatically until the next login")
                return RootPatchUpdate.DEFERRED
            return self._prepare_root_patch_update_locked()


    def _prepare_root_patch_update_locked(self) -> str:
        """
        prepare_root_patch_update() from the checks on, with the system change lock held
        """
        detection, reason = self.preflight()
        if detection is None:
            logging.info(f"- Not updating root patches automatically: {reason}")
            self._skip_notice(reason)
            return RootPatchUpdate.STOPPED

        # Prepared without asking: nothing below needs a restart right away, the
        # user is only asked when to restart (see _offer_restart())
        logging.info("- Preparing the automatic root patch update")
        error = self.prepare_offline_resources(detection)
        if error:
            logging.error(f"- Preparing the automatic root patch update failed: {error}")
            # Once per build, like the other reasons: a failed download is tried
            # again at the next login and must not bring up a dialog every time
            self._skip_notice(f"Downloading what the update needs failed: {error}")
            return RootPatchUpdate.STOPPED

        error = self._stage(detection)
        if error:
            self._notify("Root Patches Not Updated", f"{error}\n\nNothing was changed.")
            return RootPatchUpdate.STOPPED

        if not self._revert():
            self.clear()
            self._notify(
                "Root Patches Not Updated",
                "Removing the old root patches failed. Nothing was changed, your Mac keeps its current root patches.",
            )
            return RootPatchUpdate.STOPPED

        logging.info("- Old root patches removed, the new ones are installed at the next restart")
        return RootPatchUpdate.STAGED


    def offer_restart(self) -> None:
        """
        Ask for the restart of an update prepare_root_patch_update() staged
        """
        self._offer_restart(self.load_state())


    @staticmethod
    def _deadline(state: Optional[dict]) -> datetime:
        """
        When "Later" runs out and the Mac restarts on its own (see STATE_MAX_AGE)
        """
        try:
            created = datetime.fromisoformat(str((state or {}).get("Created")))
        except ValueError:
            created = datetime.now()
        return created + STATE_MAX_AGE


    def _offer_restart(self, state: Optional[dict]) -> None:
        """
        Ask for the restart that finishes a prepared root patch update

        The user decides when: "Later" keeps the update prepared, and it finishes at
        whatever restart comes next (asked again at every login until then). At the
        latest after STATE_MAX_AGE the Mac restarts on its own (run_deadline_restart()).
        """
        deadline = self._deadline(state)
        if datetime.now() >= deadline:
            # The deadline passed while nobody was logged in or the Mac was asleep:
            # don't wait for the next calendar run, restart right away
            logging.info(f"- Restart deadline ({deadline:%Y-%m-%d %H:%M}) passed, restarting to finish the automatic root patch update")
            self._progress("Your Mac restarts now to finish updating the root patches.")
            self._restart_with_prompt()
            return

        if self._ask(
            f"BridgePatcher {self.constants.patcher_version} has prepared the update of your root patches. "
            "It finishes when your Mac restarts:\n"
            "1. the new root patches are installed before the login window shows up\n"
            "2. then your Mac restarts once more on its own\n\n"
            "Until then, your Mac keeps working with its current root patches. "
            f"If it hasn't restarted by {deadline:%Y-%m-%d %H:%M}, it restarts on its own then, after a 10 minute warning.\n\n"
            "Save your work before restarting. Do not turn off your Mac while it updates.",
            "Later",
            "Restart Now",
        ):
            logging.info("- Restarting to finish the automatic root patch update")
            self._restart_with_prompt()
        else:
            logging.info(f"- User chose to restart later, the update finishes at the next restart (at the latest {deadline:%Y-%m-%d %H:%M})")


    # ------------------------------------------------------------------
    # Root patches: boot daemon
    # ------------------------------------------------------------------

    @classmethod
    def load_state(cls) -> Optional[dict]:
        """
        Read the state file, only if it (and its directory) can only have been
        written by root
        """
        path = Path(STATE_FILE)
        if not path.exists():
            return None
        if not system_lock.path_is_root_only(Path(STATE_DIRECTORY)) or not system_lock.path_is_root_only(path):
            logging.error(f"- Ignoring {STATE_FILE}: not owned by root or writable by others")
            return None
        try:
            state = plistlib.loads(path.read_bytes())
        except Exception as e:
            logging.error(f"- Failed to read {STATE_FILE}: {e}")
            return None
        if not isinstance(state, dict) or state.get("Format") != STATE_FORMAT:
            logging.error(f"- Ignoring {STATE_FILE}: unknown format")
            return None
        return state


    @staticmethod
    def _write_state_as_root(state: dict) -> None:
        """
        Only used by the boot daemon, which runs as root
        """
        Path(STATE_DIRECTORY).mkdir(mode=0o755, parents=True, exist_ok=True)
        fd, temp_path = tempfile.mkstemp(dir=STATE_DIRECTORY, prefix=".state-")
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(plistlib.dumps(state))
            os.chmod(temp_path, 0o644)
            os.replace(temp_path, STATE_FILE)
        except Exception:
            Path(temp_path).unlink(missing_ok=True)
            raise


    def _restore_settings_owner(self, state: dict) -> None:
        """
        Anything this root run wrote to the settings file must stay the user's
        """
        uid = state.get("Settings Owner UID")
        if not isinstance(uid, int) or uid == 0:
            return
        try:
            if Path(global_settings.SETTINGS_PLIST_PATH).exists() and os.stat(global_settings.SETTINGS_PLIST_PATH).st_uid == 0:
                os.chown(global_settings.SETTINGS_PLIST_PATH, uid, -1)
        except OSError as e:
            logging.error(f"- Failed to restore the owner of the settings file: {e}")


    def _finish(self, state: dict, stage: str, reason: str = "") -> None:
        state["Stage"]    = stage
        state["Reason"]   = reason
        state["Finished"] = datetime.now().isoformat(timespec="seconds")
        if reason:
            logging.error(f"- Automatic root patch update {stage}: {reason}")
        try:
            self._write_state_as_root(state)
        except Exception as e:
            logging.error(f"- Failed to write {STATE_FILE}: {e}")
        self._restore_settings_owner(state)


    def _check_state_still_valid(self, state: dict) -> str:
        if state.get("Target Version") != self.constants.patcher_version:
            return f"BridgePatcher changed in between ({state.get('Target Version')} -> {self.constants.patcher_version})."
        if state.get("PatcherSupportPkg") != self.constants.patcher_support_pkg_version:
            return "The PatcherSupportPkg changed in between."
        if state.get("OS Build") != self.constants.detected_os_build:
            return f"macOS changed in between ({state.get('OS Build')} -> {self.constants.detected_os_build})."
        try:
            datetime.fromisoformat(str(state.get("Created")))
        except ValueError:
            return "The update's state is invalid."
        return ""


    def _restart_now(self) -> None:
        """
        Restart after patching. Before login nobody can lose work; if somebody did log
        in meanwhile, ask through their loginwindow instead.
        """
        try:
            console_uid = os.stat("/dev/console").st_uid
        except OSError:
            console_uid = 0

        if console_uid == 0:
            logging.info("- Restarting")
            subprocess.run(["/sbin/shutdown", "-r", "now"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            return

        logging.info("- A user is logged in, asking them to restart")
        subprocess.run(
            ["/bin/launchctl", "asuser", str(console_uid),
             "/usr/bin/osascript", "-e", 'tell application "loginwindow" to «event aevtrrst»'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )


    def run_boot_daemon(self) -> None:
        """
        Boot daemon part of the automatic root patch update (--auto_root_patch_update)
        """
        logging.info("- Automatic root patch update (boot daemon)")
        if os.geteuid() != 0:
            logging.error("- Must run as root (from its LaunchDaemon)")
            return

        # First of all: never run again. launchd already loaded the job for this
        # boot, so removing the plist only stops the next boots from starting it.
        try:
            Path(DAEMON_PATH).unlink(missing_ok=True)
        except OSError as e:
            logging.error(f"- Failed to remove {DAEMON_PATH}: {e}")

        # The restart deadline is no longer needed once the Mac restarted. Never let
        # this cleanup stop the patching below.
        try:
            self._services.unload_launch_daemon(DEADLINE_LABEL)
        except Exception as e:
            logging.error(f"- Failed to unload {DEADLINE_LABEL}: {e}")
        try:
            Path(DEADLINE_PATH).unlink(missing_ok=True)
        except OSError as e:
            logging.error(f"- Failed to remove {DEADLINE_PATH}: {e}")

        state = self.load_state()
        if state is None:
            logging.info("- Nothing to do")
            return
        if state.get("Stage") != Stage.REVERTED:
            logging.info(f"- Stage is {state.get('Stage')}, nothing to do")
            return

        state["Attempts"] = int(state.get("Attempts", 0)) + 1
        state["Stage"]    = Stage.PATCHING
        state["Started"]  = datetime.now().isoformat(timespec="seconds")
        try:
            self._write_state_as_root(state)
        except Exception as e:
            # Without a recorded attempt the loop guard can't work: don't patch
            logging.error(f"- Failed to write {STATE_FILE}: {e}")
            return

        try:
            # Before login, but with auto-login the GUI root patcher can already be
            # started while this patches
            with system_lock.hold("Automatic root patch update (boot daemon)") as locked:
                if not locked:
                    self._finish(state, Stage.FAILED, "Another BridgePatcher process was changing the system while the Mac started up.")
                    return
                self._patch_from_boot_daemon(state)
        except BaseException as e:
            logging.exception("Stack Trace:")
            self._finish(state, Stage.FAILED, f"Unexpected error: {e}")


    def _patch_from_boot_daemon(self, state: dict) -> None:
        from ..sys_patch import PatchSysVolume

        if state["Attempts"] > MAX_ATTEMPTS:
            self._finish(state, Stage.FAILED, "An earlier attempt did not finish.")
            return

        if not auto_root_patch_updates_enabled():
            self._finish(state, Stage.CANCELLED, "Automatic root patch updates were turned off in Settings.")
            return

        reason = self._check_state_still_valid(state)
        if reason:
            self._finish(state, Stage.FAILED, reason)
            return

        if utilities.check_seal() is False:
            # The revert didn't take effect (or something else patched meanwhile):
            # patching over it is what a revert was required for in the first place
            self._finish(state, Stage.FAILED, "The system volume still has root patches, the revert did not take effect.")
            return

        self._wait_for_payloads()

        detection = HardwarePatchsetDetection(self.constants)

        # Offline, detection can drop everything but the networking patches and clear
        # "Kernel Debug Kit / MetallibSupportPkg missing" with them (detect.py
        # _handle_missing_network_connection()), so the checks below would pass for a
        # partial patch. Compare with what was detected online when the update was staged.
        expected = state.get("Patchsets")
        if not isinstance(expected, list):
            self._finish(state, Stage.FAILED, "The update's state is invalid.")
            return
        left_out = sorted(set(expected) - set(detection.patches))
        if left_out:
            self._finish(state, Stage.FAILED, f"Only part of the root patches could be installed while the Mac starts up, without: {', '.join(left_out)}.")
            return

        if not detection.patches:
            self._finish(state, Stage.COMPLETED, "")
            return
        properties = detection.device_properties
        for missing in (HardwarePatchsetSettings.KERNEL_DEBUG_KIT_MISSING, HardwarePatchsetSettings.METALLIB_SUPPORT_PKG_MISSING):
            if properties.get(missing) is True:
                self._finish(state, Stage.FAILED, f"{missing.replace('Settings: ', '')}, and the internet is not available while the Mac starts up.")
                return
        if not detection.can_patch:
            detection.detailed_errors()
            blockers = self._blocking_validations(properties)
            self._finish(state, Stage.FAILED, "Root patching is not possible: " + ("; ".join(blockers) or "see the log"))
            return

        utilities.disable_sleep_while_running()
        self.constants.root_patcher_succeeded = False
        PatchSysVolume(self.constants.computer.real_model, self.constants, properties).start_patch()

        if self.constants.root_patcher_succeeded is not True:
            # No new snapshot was sealed: the Mac stays on Apple's snapshot
            self._finish(state, Stage.FAILED, f"Root patching failed, see {DAEMON_LOG}.")
            return

        # A new snapshot waits for the restart: handle_previous_run() only reports
        # success once it's booted
        state["Patched"] = True
        self._finish(state, Stage.COMPLETED, "")
        self._restart_now()


    def run_deadline_restart(self) -> None:
        """
        Restart deadline (--auto_root_patch_restart): "Later" ran out, restart the Mac
        so the boot daemon finishes the update

        Warns the logged-in user first, restarts through their loginwindow so apps can
        still save, and forces the restart only if that didn't happen in time.
        """
        logging.info("- Automatic root patch update (restart deadline)")
        if os.geteuid() != 0:
            logging.error("- Must run as root (from its LaunchDaemon)")
            return

        state = self.load_state()
        # Only in the session that prepared the update: the boot daemon removes its own
        # plist at the next boot, after which there is nothing to restart for
        if state is None or state.get("Stage") != Stage.REVERTED or not Path(DAEMON_PATH).exists():
            logging.info("- No prepared update waits for a restart, nothing to do")
            return
        if not auto_root_patch_updates_enabled():
            # Cancelled by the boot daemon at the next restart, see the Settings warning
            logging.info("- Automatic root patch updates were turned off, not restarting")
            return
        deadline = self._deadline(state)
        if datetime.now() < deadline:
            logging.info(f"- Restart deadline is {deadline:%Y-%m-%d %H:%M}, not yet")
            return

        try:
            console_uid = os.stat("/dev/console").st_uid
        except OSError:
            console_uid = 0

        if console_uid == 0:
            logging.info("- Nobody is logged in, restarting")
            subprocess.run(["/sbin/shutdown", "-r", "now"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            return

        logging.info(f"- Restart deadline reached, restarting in {DEADLINE_WARNING_SECONDS // 60} minutes")
        message = subprocess_wrapper.applescript_quote(
            "BridgePatcher prepared the update of your root patches 14 days ago, and your Mac hasn't restarted since.\n\n"
            f"Your Mac restarts in {DEADLINE_WARNING_SECONDS // 60} minutes to finish the update. Save your work now."
        )
        try:
            subprocess.run(
                ["/bin/launchctl", "asuser", str(console_uid), "/usr/bin/osascript", "-e",
                 f'display dialog "{message}" with title "BridgePatcher" buttons {{"Restart Now"}} default button "Restart Now" '
                 f'with icon POSIX file "{self.constants.app_icon_path}" giving up after {DEADLINE_WARNING_SECONDS}'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=DEADLINE_WARNING_SECONDS + 60
            )
        except subprocess.TimeoutExpired:
            pass

        self._restart_now()
        # Still running after the grace period: an app or the user kept loginwindow
        # from restarting. Restart anyway, the update must not wait any longer.
        time.sleep(DEADLINE_GRACEFUL_SECONDS)
        logging.info("- The Mac didn't restart through loginwindow, forcing the restart")
        subprocess.run(["/sbin/shutdown", "-r", "now"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


    # ------------------------------------------------------------------
    # Login: report what the boot daemon did
    # ------------------------------------------------------------------

    @staticmethod
    def _restarted_since(timestamp) -> bool:
        """
        Whether the Mac booted after 'timestamp' (local time, isoformat)

        Unknown counts as restarted: waiting for a restart that already happened would
        ask for it at every login.
        """
        try:
            finished = datetime.fromisoformat(str(timestamp))
            output = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.boottime"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False).stdout.decode("utf-8", errors="replace")
        except (ValueError, OSError, subprocess.SubprocessError) as e:
            logging.info(f"- Could not tell when the Mac last booted: {e}")
            return True
        match = re.search(r"sec = (\d+)", output)
        if match is None:
            logging.info(f"- Could not tell when the Mac last booted: {output.strip()}")
            return True
        # 'finished' is local time, like every timestamp in the state
        return int(match.group(1)) > finished.timestamp()


    @staticmethod
    def _boot_daemon_running() -> bool:
        try:
            output = subprocess.run(["/bin/ps", "-axo", "command="], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout
        except Exception:
            return False
        return any(DAEMON_ARGUMENT in line for line in output.decode("utf-8", errors="replace").splitlines())


    def handle_previous_run(self, open_root_patcher: Callable[[], None] = None) -> bool:
        """
        Called at login: report the outcome of the boot daemon and clean up

        Returns:
            bool: True while an automatic root patch update is in progress or just
                  failed - the auto patcher must not offer root patching on its own then
        """
        if not Path(STATE_FILE).exists() and not Path(DAEMON_PATH).exists() and not Path(DEADLINE_PATH).exists():
            return False

        state = self.load_state()
        if state is None:
            # Unreadable or not ours: nothing to act on, but don't leave a daemon behind
            if not self._boot_daemon_running():
                self.clear()
            return False

        stage = state.get("Stage")
        if stage in (Stage.REVERTED, Stage.PATCHING):
            if self._boot_daemon_running():
                logging.info("- Automatic root patch update is still running")
                return True
            if stage == Stage.REVERTED and Path(DAEMON_PATH).exists():
                logging.info("- Automatic root patch update waits for a restart")
                self._offer_restart(state)
                return True
            # Neither running nor scheduled: it died
            stage = Stage.FAILED
            state["Reason"] = state.get("Reason") or "The update stopped before it finished."

        if stage == Stage.COMPLETED and state.get("Patched") is True:
            # The boot daemon's restart can be cancelled (a user logged in meanwhile):
            # until the new snapshot is booted, the Mac runs on Apple's, and the auto
            # patcher must not offer root patching on top of the update
            booted_version = _strip_v(utilities.manifest_patcher_version(detect.read_root_volume_manifest()))
            if booted_version != state.get("Target Version"):
                if not self._restarted_since(state.get("Finished")):
                    logging.info("- Root patches were updated, the restart into them is still pending")
                    if self._ask(
                        f"BridgePatcher has updated your root patches to {state.get('Target Version')}. "
                        "They're used once your Mac restarts.\n\nSave your work before restarting.",
                        "Later",
                        "Restart Now",
                    ):
                        self._restart_with_prompt()
                    return True
                stage = Stage.FAILED
                state["Reason"] = "Your Mac restarted, but not into the updated root patches."

        self.clear()

        if stage == Stage.COMPLETED:
            self._notify("Root Patches Updated", f"Your root patches were updated to BridgePatcher {state.get('Target Version')}.")
            return False

        reason = state.get("Reason") or "Unknown error."
        if stage == Stage.CANCELLED:
            message = f"The automatic root patch update was cancelled:\n\n{reason}\n\nYour Mac runs without root patches right now."
        else:
            message = (
                f"The automatic root patch update failed:\n\n{reason}\n\n"
                "Your Mac was left without root patches, which it always boots with - "
                "only some hardware (ex. graphics acceleration, Wi-Fi) may not work until it is patched again."
            )
        logging.error(f"- {message}")
        if self._ask(f"{message}\n\nWould you like to open BridgePatcher's root patcher now?", "Not Now", "Open Root Patcher"):
            if open_root_patcher is not None:
                open_root_patcher()
        return True
