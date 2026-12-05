"""
package.py: Generate packages (Installer, Uninstaller, AutoPkg-Assets)
"""

import tempfile
import macos_pkg_builder
import plistlib
import macos_pkg_builder.distribution_pkg
from xml.etree import ElementTree as ET
import rich
from pathlib import Path

def _patched_generate_component_file(self) -> Path:
    bundle = None
    if self._pkg_file_structure:
        for source, destination in self._pkg_file_structure.items():
            if Path(source, "Contents", "Info.plist").exists():
                bundle = destination
                break
    if bundle is None:
        raise ValueError("No valid bundle found in the provided file structure.")
    contents = [{
        "BundleHasStrictIdentifier": False,
        "BundleIsRelocatable":       self._pkg_allow_relocation,
        "BundleIsVersionChecked":    True,
        "BundleOverwriteAction":     "upgrade",
        "RootRelativeBundlePath":    bundle,
    }]
    file = tempfile.NamedTemporaryFile(delete=False)
    plistlib.dump(contents, Path(file.name).open("wb"))
    return Path(file.name)

macos_pkg_builder.flat_pkg.FlatPackage._generate_component_file = _patched_generate_component_file


# Minimum macOS version the packages (Installer, Uninstaller, AutoPkg-Assets)
# may be installed on. macos_pkg_builder has no option for this, so the
# requirement is injected into the Distribution XML it generates. Installer.app
# and the `installer` CLI both refuse to install on older systems.
PKG_MINIMUM_MACOS: str = "10.13"

_original_prepare_distribution_file = macos_pkg_builder.distribution_pkg.DistributionPackage._prepare_distribution_file

def _patched_prepare_distribution_file(self, input_file) -> None:
    _original_prepare_distribution_file(self, input_file)

    tree = ET.parse(input_file.name)
    root = tree.getroot()
    for existing in root.findall("allowed-os-versions"):
        root.remove(existing)
    allowed = ET.Element("allowed-os-versions")
    ET.SubElement(allowed, "os-version", min=PKG_MINIMUM_MACOS)
    root.append(allowed)
    tree.write(input_file.name)

macos_pkg_builder.distribution_pkg.DistributionPackage._prepare_distribution_file = _patched_prepare_distribution_file

from bridgepatcher import constants

from .package_scripts import GenerateScripts


class GeneratePackage:
    """
    Generate BridgePatcher.pkg

    The pre-rename installer name (OpenCore-Patcher-T2.pkg) is no longer built:
    the updater does not accept it either, so a package under that name on a
    release can't be used for a downgrade attack.
    """

    def __init__(self, nightly: bool = False) -> None:
        """
        Initialize

        nightly: GitHub Actions build of a push, never published on a release. The
        installer then warns that it's an untested, unverified nightly build instead of
        looking for a published checksum it can't have (see package_scripts.py).
        """
        self._nightly = nightly
        self._files = {
            f"./dist/{constants.APP_BUNDLE_NAME}": f"{constants.APP_INSTALL_DIRECTORY}/{constants.APP_BUNDLE_NAME}",
            "./ci_tooling/privileged_helper_tool/com.bridgepatcher.privileged-helper": "/Library/PrivilegedHelperTools/com.bridgepatcher.privileged-helper",
            # Background update check, see support/arguments.py _check_updates_handler()
            "./payloads/Launch Services/com.bridgepatcher.bridgepatcher.update-check.plist": "/Library/LaunchAgents/com.bridgepatcher.bridgepatcher.update-check.plist",
        }
        self._autopkg_files = {
            "./payloads/Launch Services/com.bridgepatcher.bridgepatcher.auto-patch.plist": "/Library/LaunchAgents/com.bridgepatcher.bridgepatcher.auto-patch.plist",
        }
        self._autopkg_files.update(self._files)

        # Every generated script lands in a NamedTemporaryFile(delete=False); track
        # them so generate() can clean up instead of leaving five files in /tmp per build.
        self._temp_files = []


    def _write_temp_script(self, contents: str) -> str:
        """
        Write a generated installation script to a temporary file and register it for cleanup
        """
        _file = tempfile.NamedTemporaryFile(delete=False)
        self._temp_files.append(_file.name)
        with open(_file.name, "w") as f:
            f.write(contents)
        return _file.name


    @property
    def uninstaller_package(self) -> str:
        """
        Uninstaller package generate() builds (file name in ./dist)
        """
        return constants.UNINSTALLER_PKG_NAME


    @property
    def installer_packages(self) -> list:
        """
        Installer packages generate() builds, in build order (file names in ./dist)
        """
        return [constants.INSTALLER_PKG_NAME]


    def _generate_installer_welcome(self) -> str:
        """
        Generate Welcome message for installer PKG
        """
        _welcome = ""

        _welcome += "# Overview\n"
        _welcome += f"This package will install the BridgePatcher application (v{constants.Constants().patcher_version}) on your system."

        _welcome += "\n\nAdditionally, a shortcut for BridgePatcher will be added in the '/Applications' folder."
        _welcome += "\n\nThis package will not 'Install OpenCore' or install any 'Root Patches' on your machine. If required, you can run BridgePatcher to install any patches you may need."
        if self._nightly:
            _welcome += "\n\n**This is a nightly build.** GitHub Actions built it automatically from the latest code in the repository, not for a release. It is not tested and not verified yet: no checksum is published for it and it has no build attestation. If an attacker got access to the BridgePatcher repository, a nightly build could contain malware. When you click Install, a warning appears and you can cancel the installation. Unless you need a change that isn't released yet, install the latest release instead."
        else:
            _welcome += "\n\nWhen you click Install, this package checks its own SHA256 checksum against the ones published on the official release. If a Wi-Fi login page answers instead, the installer offers to open it in your browser and checks again once you're signed in. If the checksum doesn't match, or can't be checked, a warning appears and you can cancel the installation. You can also check it yourself in Terminal with `shasum -a 256` and compare it with SHA256SUMS on the release page."
        _welcome += f"\n\nFor more information on BridgePatcher usage, see our [documentation]({constants.Constants().guide_link}) and [GitHub repository]({constants.Constants().repo_link})."
        _welcome += "\n\nA copy of LICENSE.txt, including the upstream BSD 4-Clause terms and the additional terms for this fork, is included in the application and can be found in the Settings Tab."
        _welcome += "\n\n"

        _welcome += "## Files Installed"
        _welcome += "\n\nInstallation of this package will add the following files to your system:"
        for value in self._files.values():
            _welcome += f"\n\n- `{value}`"

        return _welcome


    def _generate_uninstaller_welcome(self) -> str:
        """
        Generate Welcome message for uninstaller PKG
        """
        _welcome = ""

        _welcome += "# Application Uninstaller\n"
        _welcome += "This package will uninstall the BridgePatcher application and its Privileged Helper Tool from your system."
        _welcome += "\n\n"
        _welcome += "This will not remove any root patches or OpenCore configurations that you may have installed using BridgePatcher."
        _welcome += "\n\n"
        _welcome += f"For more information on BridgePatcher, see our [documentation]({constants.Constants().guide_link}) and [GitHub repository]({constants.Constants().repo_link})."

        return _welcome


    def _generate_autopkg_welcome(self) -> str:
        """
        Generate Welcome message for AutoPkg-Assets PKG
        """
        _welcome = ""

        _welcome += "# PLEASE DO NOT RUN AUTOPKG-ASSETS MANUALLY!\n\n"
        _welcome += "## THIS WILL CORRUPT THE OPERATING SYSTEM!\n\n"
        _welcome += f"This package is intented to be used only by the Patcher application itself, not run manually by a user. Download {constants.INSTALLER_PKG_NAME} on the Github Repository.\n\n"
        _welcome += f"[BridgePatcher GitHub Release]({constants.Constants().repo_link})"

        return _welcome


    def generate(self) -> None:
        """
        Generate the uninstaller, installer(s) and AutoPkg-Assets packages
        """
        try:
            self._generate_packages()
        finally:
            for _file in self._temp_files:
                Path(_file).unlink(missing_ok=True)
            self._temp_files = []


    def _build_package(self, name: str, **kwargs) -> None:
        """
        Build a single package and fail loudly if it did not succeed

        macos_pkg_builder returns False rather than raising, and the previous
        "assert Packages(...).build() is True" both vanished under 'python -O' -
        turning a failed build into a silent success - and gave no indication of
        which of the three packages actually failed when it did fire.
        """
        rich.print(f"Generating {name}")
        if macos_pkg_builder.Packages(**kwargs).build() is not True:
            raise RuntimeError(f"Failed to build {name}")


    def _generate_packages(self) -> None:
        """
        Generate the uninstaller, installer and AutoPkg-Assets packages
        """
        # An uninstaller under its former name, left over from a build before the rename,
        # could otherwise end up on a release by accident.
        Path("./dist", constants.LEGACY_UNINSTALLER_PKG_NAME).unlink(missing_ok=True)

        self._build_package(
            constants.UNINSTALLER_PKG_NAME,
            pkg_output=f"./dist/{constants.UNINSTALLER_PKG_NAME}",
            pkg_bundle_id="com.bridgepatcher.bridgepatcher-uninstaller",
            pkg_version=constants.Constants().patcher_version,
            pkg_background="./ci_tooling/pkg_assets/PkgBackground-Uninstaller.png",
            pkg_preinstall_script=self._write_temp_script(GenerateScripts(nightly=self._nightly).uninstall()),
            pkg_as_distribution=True,
            pkg_title="BridgePatcher Uninstaller",
            pkg_welcome=self._generate_uninstaller_welcome(),
        )

        # A pre-rename installer left over from an earlier build (OpenCore-Patcher-T2.pkg,
        # formerly built with --legacy-installer) could otherwise end up on a release
        # by accident.
        Path("./dist", f"{constants.LEGACY_APP_NAME}.pkg").unlink(missing_ok=True)

        for _package in self.installer_packages:
            self._build_package(
                _package,
                pkg_output=f"./dist/{_package}",
                pkg_bundle_id="com.bridgepatcher.bridgepatcher-installer",
                pkg_version=constants.Constants().patcher_version,
                pkg_allow_relocation=False,
                pkg_as_distribution=True,
                pkg_background="./ci_tooling/pkg_assets/PkgBackground-Installer.png",
                pkg_preinstall_script=self._write_temp_script(GenerateScripts(nightly=self._nightly).preinstall_pkg()),
                pkg_postinstall_script=self._write_temp_script(GenerateScripts(nightly=self._nightly).postinstall_pkg()),
                pkg_file_structure=self._files,
                pkg_title=constants.APP_NAME,
                pkg_welcome=self._generate_installer_welcome(),
            )

        self._build_package(
            "AutoPkg-Assets.pkg",
            pkg_output="./dist/AutoPkg-Assets.pkg",
            pkg_bundle_id="com.bridgepatcher.bridgepatcher-AutoPkg-Assets",
            pkg_version=constants.Constants().patcher_version,
            pkg_allow_relocation=False,
            pkg_as_distribution=True,
            pkg_background="./ci_tooling/pkg_assets/PkgBackground-AutoPkg.png",
            pkg_preinstall_script=self._write_temp_script(GenerateScripts(nightly=self._nightly).preinstall_autopkg()),
            pkg_postinstall_script=self._write_temp_script(GenerateScripts(nightly=self._nightly).postinstall_autopkg()),
            pkg_file_structure=self._autopkg_files,
            pkg_title="AutoPkg Assets",
            pkg_welcome=self._generate_autopkg_welcome(),
        )
