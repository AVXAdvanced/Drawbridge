"""
package_scripts.py: Generate pre/postinstall scripts for PKG and AutoPkg
"""


import os

from bridgepatcher import constants
from bridgepatcher.support import global_settings, network_handler

# Apple's captive network check page. Plain HTTP, so a Wi-Fi login page can take it over
# and show itself when the installer opens it for the user to sign in.
SIGN_IN_URL = "http://captive.apple.com/hotspot-detect.html"

# Identifiers of legacy installs, only used to find and clean them up
DORTANIA_DOMAIN = "com.dortania.opencore-legacy-patcher"
LEGACY_DOMAIN   = "com.albert-mueller.opencore-legacy-patcher"
NEW_DOMAIN      = "com.bridgepatcher.bridgepatcher"

# Install locations, relative to the target volume
_INSTALL_DIRECTORY   = constants.APP_INSTALL_DIRECTORY.lstrip("/")
MAIN_APP_PATH        = f"{_INSTALL_DIRECTORY}/{constants.APP_BUNDLE_NAME}"
SHIM_APP_PATH        = f"Applications/{constants.APP_BUNDLE_NAME}"
EXECUTABLE_PATH      = f"{MAIN_APP_PATH}/Contents/MacOS/{constants.APP_EXECUTABLE_NAME}"

# Same locations under the bundle name used before the rename to BridgePatcher
LEGACY_MAIN_APP_PATH   = f"{_INSTALL_DIRECTORY}/{constants.LEGACY_APP_BUNDLE_NAME}"
LEGACY_SHIM_APP_PATH   = f"Applications/{constants.LEGACY_APP_BUNDLE_NAME}"
LEGACY_EXECUTABLE_PATH = f"{LEGACY_MAIN_APP_PATH}/Contents/MacOS/{constants.LEGACY_APP_EXECUTABLE_NAME}"

# Install directory before it was renamed to BridgePatcher (legacy installs only)
LEGACY_INSTALL_DIRECTORY = constants.LEGACY_APP_INSTALL_DIRECTORY.lstrip("/")
# Links left in LEGACY_INSTALL_DIRECTORY point here; relative, so they also
# resolve when installing to another volume
LEGACY_DIRECTORY_LINK_TARGET = os.path.relpath(
    f"/{MAIN_APP_PATH}", start=constants.LEGACY_APP_INSTALL_DIRECTORY
)

# Every executable path launch services of legacy installs may still point at
LEGACY_EXECUTABLE_PATHS = [
    f"{LEGACY_INSTALL_DIRECTORY}/{constants.APP_BUNDLE_NAME}/Contents/MacOS/{constants.APP_EXECUTABLE_NAME}",
    f"{LEGACY_INSTALL_DIRECTORY}/{constants.LEGACY_APP_BUNDLE_NAME}/Contents/MacOS/{constants.LEGACY_APP_EXECUTABLE_NAME}",
    LEGACY_EXECUTABLE_PATH,
]


# @USER_AGENT@: the app's user agent (network_handler.USER_AGENT), so the checksum
# download looks the same to GitHub as the app's own requests.
_VERIFY_BODY ='    local packageHash=""\n    if [[ -f $pathToPackage ]]; then\n        packageHash=$(/usr/bin/shasum -a 256 "$pathToPackage" | /usr/bin/awk \'{print $1}\')\n        echo "Package SHA256: $packageHash"\n    else\n        echo "Package file not found ($pathToPackage), can\'t compute its checksum"\n    fi\n\n    local url list reached unrecognized\n    while true; do\n        reached=0 unrecognized=0\n        for url in $checksumUrls; do\n            list=$(/usr/bin/curl --fail --silent --location --max-time 20 --retry 1 --retry-delay 2 --user-agent "@USER_AGENT@" "$url" 2>/dev/null) || continue\n            # A captive portal or filtering proxy answers with its own page and HTTP 200.\n            # That is not a checksum file: count it as a failed download, not as a mismatch,\n            # or a genuine package gets a false tampering warning.\n            if ! print -r -- "$list" | /usr/bin/grep -qE \'^[0-9a-fA-F]{64}[[:space:]]+[*]?[^[:space:]]\'; then\n                echo "Ignoring $url: the response contains no SHA256 checksums (captive portal or filtering proxy?)"\n                unrecognized=1\n                continue\n            fi\n            reached=1\n            if [[ -n $packageHash ]] && print -r -- "$list" | /usr/bin/grep -qiE -- "^${packageHash}[[:space:]]"; then\n                echo "Verified: checksum matches $url"\n                return 0\n            fi\n        done\n\n        # Only pages instead of checksums, as from a Wi-Fi login page: let the user sign\n        # in and check again, instead of warning and making them start over.\n        if (( ! unrecognized || reached )) || [[ -z $packageHash ]]; then\n            break\n        fi\n        _signInToNetwork || break\n    done\n\n    local reason\n    if [[ -z $packageHash ]]; then\n        reason="The installer couldn\'t compute this package\'s checksum."\n    elif (( reached )); then\n        reason="Its SHA256 checksum doesn\'t match any checksum published for version @VERSION@."\n    elif (( unrecognized )); then\n        reason="The published checksums for version @VERSION@ couldn\'t be downloaded: the network answered with its own page instead (a Wi-Fi login page or a filter). Sign in to the network or use another one, then run the installer again."\n    else\n        reason="The published checksums for version @VERSION@ couldn\'t be downloaded (no internet connection, or this version was never released)."\n    fi\n    _confirmUnverifiedPackage "Unverified BridgePatcher build" \\\n        "This build of BridgePatcher @VERSION@ has not been verified and could include malware." \\\n        "$reason" \\\n        "Official builds are only published on @SOURCES@. Only continue if you built this package yourself or fully trust where you downloaded it." \\\n        "$packageHash"\n'

# Nightly builds (GitHub Actions builds of a push, Build-Project.command --nightly-build)
# have no published checksum, so only the nightly warning is shown.
_VERIFY_NIGHTLY_BODY = '    local packageHash=""\n    if [[ -f $pathToPackage ]]; then\n        packageHash=$(/usr/bin/shasum -a 256 "$pathToPackage" | /usr/bin/awk \'{print $1}\')\n        echo "Package SHA256: $packageHash"\n    else\n        echo "Package file not found ($pathToPackage), can\'t compute its checksum"\n    fi\n\n    # A nightly build is made by GitHub Actions for a push, not for a release, so no\n    # checksum is ever published for it: looking one up could only fail and show the\n    # warning for a tampered release build.\n    echo "Nightly build: no published checksum to check it against"\n    _confirmUnverifiedPackage "Nightly BridgePatcher build" \\\n        "This is a nightly build of BridgePatcher @VERSION@. GitHub Actions built it automatically from the latest code in the repository, not for a release." \\\n        "Nightly builds are not tested and not verified yet: no checksum is published for them and they have no build attestation. If an attacker got access to the BridgePatcher repository, a nightly build could contain malware." \\\n        "Nightly builds are only made on @SOURCES@ (Actions tab). Only continue if you need a change that isn\'t released yet and you trust where you downloaded this package. Otherwise, install the latest release instead." \\\n        "$packageHash"\n'

# Asks the logged-in user whether to install a package that couldn't be verified.
# Arguments: dialog title, headline, reason, advice, the package's SHA256.
_CONFIRM_UNVERIFIED_BODY = '    local title=$1 headline=$2 reason=$3 advice=$4 packageHash=$5\n    echo "WARNING: this package is not verified. $headline $reason"\n\n    # \'installer\' on the command line (the app\'s own updater, MDM): nobody to ask\n    if [[ -n $COMMAND_LINE_INSTALL ]]; then\n        echo "Command line install, continuing without asking"\n        return 0\n    fi\n\n    local consoleUser\n    if ! consoleUser=$(_consoleUser); then\n        echo "No logged-in user to confirm installing an unverified package, cancelling"\n        return 1\n    fi\n\n    local answer\n    answer=$(_runAsConsoleUser $consoleUser /usr/bin/osascript - "$title" "$headline" "$reason" "$advice" "${packageHash:-unknown}" 2>/dev/null <<\'APPLESCRIPT\'\non run argv\n    set msg to (item 2 of argv) & return & return & (item 3 of argv) & return & return & (item 4 of argv) & return & return & "SHA256: " & (item 5 of argv)\n    try\n        set r to display dialog msg with title (item 1 of argv) buttons {"Cancel Installation", "Install Anyway"} default button "Cancel Installation" cancel button "Cancel Installation" with icon caution giving up after 600\n        if gave up of r then return "cancel"\n        return button returned of r\n    on error\n        return "cancel"\n    end try\nend run\nAPPLESCRIPT\n)\n    if [[ $answer == "Install Anyway" ]]; then\n        echo "User chose to install the unverified package"\n        return 0\n    fi\n    echo "Installation of the unverified package cancelled"\n    return 1\n'

# Find the logged-in user and run a command as them (dialogs, opening a browser).
_CONSOLE_USER_FUNCTIONS = 'function _consoleUser() {\n    local consoleUser=$(/usr/bin/stat -f%Su /dev/console)\n    if [[ -z $consoleUser || $consoleUser == root || $consoleUser == loginwindow ]]; then\n        return 1\n    fi\n    echo $consoleUser\n}\n\nfunction _runAsConsoleUser() {\n    local consoleUser=$1\n    shift\n    /bin/launchctl asuser $(/usr/bin/id -u $consoleUser) /usr/bin/sudo -u $consoleUser "$@"\n}\n'

# Lets the user sign in to a network whose login page answered instead of the
# published checksums. Returns 0 to check again, 1 to give up (the warning follows).
# @SIGN_IN_URL@: an unencrypted page the login page can take over.
_SIGN_IN_TO_NETWORK_BODY = '    # \'installer\' on the command line (the app\'s own updater, MDM): nobody to sign in\n    if [[ -n $COMMAND_LINE_INSTALL ]]; then\n        return 1\n    fi\n\n    local consoleUser\n    if ! consoleUser=$(_consoleUser); then\n        echo "No logged-in user to sign in to the network"\n        return 1\n    fi\n\n    local answer opened=0\n    while true; do\n        answer=$(_runAsConsoleUser $consoleUser /usr/bin/osascript - "$opened" 2>/dev/null <<\'APPLESCRIPT\'\non run argv\n    set msg to "The installer couldn\'t check this BridgePatcher package yet: the network answered with its own page instead of the published checksums. This usually means you have to sign in to the Wi-Fi first, for example in a hotel or an office." & return & return & "Click Open Login Page and sign in in the browser window that opens. Then come back here and click Check Again, and the installation continues."\n    set defaultButton to "Open Login Page"\n    if (item 1 of argv) is "1" then set defaultButton to "Check Again"\n    try\n        set r to display dialog msg with title "Sign in to the network" buttons {"Skip Check", "Open Login Page", "Check Again"} default button defaultButton cancel button "Skip Check" with icon caution giving up after 600\n        if gave up of r then return "skip"\n        return button returned of r\n    on error\n        return "skip"\n    end try\nend run\nAPPLESCRIPT\n)\n        case $answer in\n            "Open Login Page")\n                # Plain HTTP on purpose: a login page can only take over an unencrypted\n                # request. Opened in the user\'s own browser, as the user, never as root.\n                echo "Opening the network\'s login page"\n                _runAsConsoleUser $consoleUser /usr/bin/open "@SIGN_IN_URL@"\n                opened=1\n                ;;\n            "Check Again")\n                echo "Checking the published checksums again"\n                return 0\n                ;;\n            *)\n                echo "Signing in to the network skipped"\n                return 1\n                ;;\n        esac\n    done\n'


class ZSHFunctions:

    def __init__(self) -> None:
        pass


    def generate_standard_pkg_parameters(self) -> str:
        """
        ZSH variables for standard PackageKit parameters
        """

        _script = ""

        _script += "# MARK: PackageKit Parameters\n"
        _script += "# " + "-" * 27 + "\n\n"

        _script += "pathToScript=$0          # ex. /tmp/PKInstallSandbox.*/Scripts/*/preinstall\n"
        _script += "pathToPackage=$1         # ex. ~/Downloads/Installer.pkg\n"
        _script += "pathToTargetLocation=$2  # ex. '/', '/Applications', etc (depends on pkgbuild's '--install-location' argument)\n"
        _script += "pathToTargetVolume=$3    # ex. '/', '/Volumes/MyVolume', etc\n"
        _script += "pathToStartupDisk=$4     # ex. '/'\n"

        return _script


    def generate_script_remove_file(self) -> str:
        """
        ZSH function to remove files
        """

        _script = ""

        _script += "function _removeFile() {\n"
        _script += "    local file=$1\n\n"

        _script += "    if [[ ! -e $file ]]; then\n"
        _script += "        # Check if file is a symbolic link\n"
        _script += "        if [[ -L $file ]]; then\n"
        _script += "            echo \"Removing symbolic link: $file\"\n"
        _script += "            /bin/rm -f $file\n"
        _script += "        fi\n"
        _script += "        return\n"
        _script += "    fi\n\n"

        _script += "    echo \"Removing file: $file\"\n\n"

        _script += "    # Check if file is a directory\n"
        _script += "    if [[ -d $file ]]; then\n"
        _script += "        /bin/rm -rf $file\n"
        _script += "    else\n"
        _script += "        /bin/rm -f $file\n"
        _script += "    fi\n"
        _script += "}\n"

        return _script


    def generate_script_create_parent_directory(self) -> str:
        """
        ZSH function to create parent directory
        """

        _script = ""

        _script += "function _createParentDirectory() {\n"
        _script += "    local file=$1\n\n"

        _script += "    local parentDirectory=\"$(/usr/bin/dirname $file)\"\n\n"

        _script += "    # Check if parent directory exists\n"
        _script += "    if [[ ! -d $parentDirectory ]]; then\n"
        _script += "        echo \"Creating parent directory: $parentDirectory\"\n"
        _script += "        /bin/mkdir -p $parentDirectory\n"
        _script += "    fi\n"
        _script += "}\n"

        return _script


    def generate_set_suid_bit(self) -> str:
        """
        ZSH function to set SUID bit
        """

        _script = ""

        _script += "function _setSUIDBit() {\n"
        _script += "    local binaryPath=$1\n\n"

        _script += "    echo \"Setting SUID bit on: $binaryPath\"\n\n"

        _script += "    # Check if path is a directory\n"
        _script += "    if [[ -d $binaryPath ]]; then\n"
        _script += "        /bin/chmod -R 4755 $binaryPath\n"
        _script += "    else\n"
        _script += "        /bin/chmod 4755 $binaryPath\n"
        _script += "    fi\n"
        _script += "}\n"

        return _script


    def generate_create_alias(self) -> str:
        """
        ZSH function to create alias
        """

        _script = ""

        _script += "function _createAlias() {\n"
        _script += "    local mainPath=$1\n"
        _script += "    local aliasPath=$2\n\n"

        _script += "    # Check if alias path exists\n"
        _script += "    if [[ -e $aliasPath ]]; then\n"
        _script += "        # Check if alias path is a symbolic link\n"
        _script += "        if [[ -L $aliasPath ]]; then\n"
        _script += "            echo \"Removing old symbolic link: $aliasPath\"\n"
        _script += "            /bin/rm -f $aliasPath\n"
        _script += "        else\n"
        _script += "            echo \"Removing old file: $aliasPath\"\n"
        _script += "            /bin/rm -rf $aliasPath\n"
        _script += "        fi\n"
        _script += "    fi\n\n"

        _script += "    # Create symbolic link\n"
        _script += "    echo \"Creating symbolic link: $aliasPath\"\n"
        _script += "    /bin/ln -s $mainPath $aliasPath\n"
        _script += "}\n"

        return _script


    def generate_start_patching(self) -> str:
        """
        ZSH function to start patching
        """

        _script = ""

        _script += "function _startPatching() {\n"
        _script += "    local executable=$1\n"
        _script += "    local logPath=$(_logFile)\n\n"

        _script += "    # Start patching\n"
        _script += "    \"$executable\" \"--patch_sys_vol\" &> $logPath\n"
        _script += "}\n"

        return _script


    def generate_log_file(self) -> str:
        """
        ZSH function to generate log file
        """

        _script = ""

        _script += "function _logFile() {\n"
        _script += "    echo \"/Users/Shared/.BridgePatcher-AutoPatcher-Log-$(/bin/date +\"%Y_%m_%d_%I_%M_%p\").txt\"\n"
        _script += "}\n"

        return _script


    def generate_fix_settings_file_permission(self) -> str:
        """
        ZSH function to fix settings file permission
        """

        _script = ""

        _script += "function _fixSettingsFilePermission() {\n"
        _script += f"    local settingsPath=\"$pathToTargetVolume/Users/Shared/{global_settings.SETTINGS_FILE_NAME}\"\n\n"

        _script += "    if [[ -e $settingsPath ]]; then\n"
        _script += "        echo \"Fixing settings file permissions: $settingsPath\"\n"
        _script += "        /bin/chmod 666 $settingsPath\n"
        _script += "    fi\n"

        _script += "}\n"

        return _script


    def generate_reboot(self) -> str:
        """
        ZSH function to reboot
        """

        _script = ""

        _script += "function _reboot() {\n"
        _script += "    /sbin/reboot\n"
        _script += "}\n"

        return _script


    def generate_prewarm_gatekeeper(self) -> str:
        """
        ZSH function to prewarm Gatekeeper
        """

        _script = ""

        _script += "function _prewarmGatekeeper() {\n"
        _script += "    local appPath=$1\n\n"

        _script += "    # Check if /usr/bin/gktool exists\n"
        _script += "    if [[ ! -e /usr/bin/gktool ]]; then\n"
        _script += "        echo \"Host doesn't support Gatekeeper prewarming, skipping...\"\n"
        _script += "        return\n"
        _script += "    fi\n\n"

        _script += "    echo \"Prewarming Gatekeeper for application: $appPath\"\n"
        _script += "    /usr/bin/gktool scan $appPath\n"
        _script += "}\n"

        return _script


    def generate_clean_launch_service(self) -> str:
        """
        ZSH function to clean Launch Service
        """

        _script = ""

        _script += "function _cleanLaunchService() {\n"
        _script += f"    local domain=\"{NEW_DOMAIN}\"\n"
        _script += f"    local legacyDomain=\"{LEGACY_DOMAIN}\"\n"
        _script += f"    local dortaniaDomain=\"{DORTANIA_DOMAIN}\"\n"
        _script += f"    local ourApp=\"{constants.APP_BUNDLE_NAME}\"\n"
        _script += f"    local ourLegacyApp=\"{constants.LEGACY_APP_BUNDLE_NAME}\"\n\n"

        _script += "    # Iterate over launch agents and daemons\n"
        _script += "    for launchServiceVariant in \"$pathToTargetVolume/Library/LaunchAgents\" \"$pathToTargetVolume/Library/LaunchDaemons\"; do\n"
        _script += "        # Check if directory exists\n"
        _script += "        if [[ ! -d $launchServiceVariant ]]; then\n"
        _script += "            continue\n"
        _script += "        fi\n\n"

        _script += "        # Our own launch services. Globbed rather than parsed out of\n"
        _script += "        # `ls` output, so filenames cannot be split on whitespace.\n"
        _script += "        for launchServicePath in \"$launchServiceVariant\"/$domain*.plist(N); do\n"
        _script += "            _removeFile \"$launchServicePath\"\n"
        _script += "        done\n\n"

        _script += "        # Installs from before the rename used Dortania's filenames for\n"
        _script += "        # our services. Only remove the ones whose ProgramArguments point\n"
        _script += "        # at our app, so a side-by-side Dortania install keeps its own.\n"
        _script += "        for launchServicePath in \"$launchServiceVariant\"/$dortaniaDomain*.plist(N); do\n"
        _script += "            local program=$(/usr/libexec/PlistBuddy -c \"Print :ProgramArguments:0\" \"$launchServicePath\" 2>/dev/null)\n"
        _script += "            if [[ $program == *$ourApp* || $program == *$ourLegacyApp* ]]; then\n"
        _script += "                echo \"Removing legacy launch service: $launchServicePath\"\n"
        _script += "                _removeFile \"$launchServicePath\"\n"
        _script += "            fi\n"
        _script += "        done\n"
        _script += "    done\n"
        _script += "}\n"

        return _script


    def generate_migrate_launch_services(self) -> str:
        """
        ZSH function to point existing launch services at the renamed app

        The auto-patch, macos-update and os-caching services are written by the
        app itself (sys_patch/auto_patcher/install.py), not by this package, so
        installs from before the rename still have them pointing at
        OpenCore-Patcher-T2.app/Contents/MacOS/OpenCore-Patcher-T2. That bundle is
        removed by the preinstall script, which would leave launchd with nothing to
        exec until root patches were installed again. Only services whose program
        is exactly one of the old executables are touched.

        The same goes for services of installs from before the install directory
        was renamed to BridgePatcher: their program is still the executable under
        the old directory, which the preinstall script removes as well.
        """

        _script = ""

        _script += "function _migrateLaunchServices() {\n"
        _script += f"    local domain=\"{NEW_DOMAIN}\"\n"
        _script += "    local -a legacyBinaries=(\n"
        for _path in LEGACY_EXECUTABLE_PATHS:
            _script += f"        \"/{_path}\"\n"
        _script += "    )\n"
        _script += f"    local newBinary=\"/{EXECUTABLE_PATH}\"\n\n"
        _script += "    for launchServiceVariant in \"$pathToTargetVolume/Library/LaunchAgents\" \"$pathToTargetVolume/Library/LaunchDaemons\"; do\n"
        _script += "        if [[ ! -d $launchServiceVariant ]]; then\n"
        _script += "            continue\n"
        _script += "        fi\n\n"

        _script += "        for launchServicePath in \"$launchServiceVariant\"/$domain*.plist(N); do\n"
        _script += "            # Never write through a symlink as root\n"
        _script += "            if [[ -L $launchServicePath ]]; then\n"
        _script += "                continue\n"
        _script += "            fi\n"
        _script += "            local program=$(/usr/libexec/PlistBuddy -c \"Print :ProgramArguments:0\" \"$launchServicePath\" 2>/dev/null)\n"
        _script += "            if (( ! ${legacyBinaries[(Ie)$program]} )); then\n"
        _script += "                continue\n"
        _script += "            fi\n"
        _script += "            echo \"Pointing launch service at the renamed app: $launchServicePath\"\n"
        _script += "            /usr/bin/plutil -replace ProgramArguments.0 -string \"$newBinary\" \"$launchServicePath\"\n"
        _script += "            /usr/sbin/chown root:wheel \"$launchServicePath\"\n"
        _script += "            /bin/chmod 644 \"$launchServicePath\"\n"
        _script += "        done\n"
        _script += "    done\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_migrate_legacy_install_directory(self) -> str:
        """
        ZSH function (preinstall) moving installs out of the install directory
        used before the rename to BridgePatcher (LEGACY_INSTALL_DIRECTORY)

        The package installs into the new directory; the copy in the old one is
        removed here. If the old directory still held a real app, this install is
        the update that moves it: the directory is kept for now, so the postinstall
        script can leave a link to the new location in it (see
        generate_link_legacy_install_directory()). If it only holds such links, they
        are from that earlier move and are removed together with the directory.
        """

        _script = ""

        _script += "function _migrateLegacyInstallDirectory() {\n"
        _script += f"    local legacyDirectory=\"$pathToTargetVolume/{LEGACY_INSTALL_DIRECTORY}\"\n\n"

        _script += "    if [[ -L $legacyDirectory || ! -d $legacyDirectory ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    local bundle moving=0\n"
        _script += f"    for bundle in \"$legacyDirectory/{constants.APP_BUNDLE_NAME}\" \"$legacyDirectory/{constants.LEGACY_APP_BUNDLE_NAME}\"; do\n"
        _script += "        if [[ -d $bundle && ! -L $bundle ]]; then\n"
        _script += "            moving=1\n"
        _script += "        fi\n"
        _script += "        _removeFile \"$bundle\"\n"
        _script += "    done\n\n"

        _script += "    if (( moving )); then\n"
        _script += f"        echo \"Moving the app to /{_INSTALL_DIRECTORY}\"\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    # rmdir refuses non-empty directories, so nothing else in it is touched\n"
        _script += "    /bin/rmdir \"$legacyDirectory\" 2>/dev/null && echo \"Removed legacy install directory: $legacyDirectory\"\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_link_legacy_install_directory(self) -> str:
        """
        ZSH function (postinstall) linking the app in the old install directory to
        the new one, only while generate_migrate_legacy_install_directory() kept that
        directory (i.e. during the update that moves the app)

        The built-in updater of the build being replaced checks for
        <its install directory>/BridgePatcher.app to decide whether the update
        succeeded, and launches the new version from there. Without this link it
        would report a failed update. The next update removes the link and the
        old directory.
        """

        _script = ""

        _script += "function _linkLegacyInstallDirectory() {\n"
        _script += f"    local legacyDirectory=\"$pathToTargetVolume/{LEGACY_INSTALL_DIRECTORY}\"\n"
        _script += f"    local linkPath=\"$legacyDirectory/{constants.APP_BUNDLE_NAME}\"\n\n"

        _script += "    if [[ -L $legacyDirectory || ! -d $legacyDirectory || -e $linkPath ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n"
        _script += "    echo \"Creating link for the previous version's updater: $linkPath\"\n"
        _script += f"    /bin/ln -sfh \"{LEGACY_DIRECTORY_LINK_TARGET}\" \"$linkPath\"\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_clean_legacy_helper(self) -> str:
        """
        ZSH function to clean up the pre-rename Privileged Helper Tool.

        The helper moved to its own path in 8c11f87, but installs from before that
        leave the old one behind as an orphaned setuid-root binary. It cannot simply
        be deleted: Dortania's patcher installs the same file at the same location,
        so remove it only when their app is absent.
        """

        _script = ""

        _script += "function _cleanLegacyHelper() {\n"
        _script += f"    local legacyHelper=\"$pathToTargetVolume/Library/PrivilegedHelperTools/{LEGACY_DOMAIN}.privileged-helper\"\n"
        _script += "    local dortaniaApp=\"$pathToTargetVolume/Library/Application Support/Dortania/OpenCore-Patcher.app\"\n"
        _script += "    local oldPht=\"$pathToTargetVolume/Library/PrivilegedHelperTools/io.github.bridgepatcher.privileged-helper\"\n\n"
        _script += "    if [[ ! -e $legacyHelper ]]; then\n"
        _script += "        return\n"
        _script += "    fi\n\n"
        _script += "    # remove the old pre-release helper tool\n"
        _script += "    if [[ -e $oldPht ]]; then\n"
        _script += "        _removeFile \"$oldPht\"\n"
        _script += "    fi\n\n"
        _script += "    if [[ -e $dortaniaApp ]]; then\n"
        _script += "        echo \"Leaving legacy helper in place, Dortania's patcher is installed\"\n"
        _script += "        return\n"
        _script += "    fi\n\n"

        _script += "    echo \"Removing legacy helper: $legacyHelper\"\n"
        _script += "    _removeFile \"$legacyHelper\"\n"
        _script += "}\n"

        return _script


    def generate_clean_legacy_install_location(self) -> str:
        """
        ZSH function to clean up the pre-move install location.

        The app used to install to /Library/Application Support/Dortania, the same
        directory Dortania's patcher uses, and the helper used the
        com.albert-mueller.opencore-legacy-patcher identifier. Both moved; remove
        our copies from the old locations. Every path in legacyFilesToRemove is
        one only this fork ever writes, so nothing of Dortania's is touched, and
        the Dortania directory itself is only removed once it is empty.
        """

        _script = ""

        _script += "function _cleanLegacyInstallLocation() {\n"
        _script += "    for file in $legacyFilesToRemove; do\n"
        _script += "        _removeFile \"$pathToTargetVolume/$file\"\n"
        _script += "    done\n\n"

        _script += "    # rmdir refuses non-empty directories, so a Dortania install stays intact\n"
        _script += "    /bin/rmdir \"$pathToTargetVolume/Library/Application Support/Dortania\" 2>/dev/null\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_preinstall_main(self) -> str:
        """
        ZSH function for preinstall's main
        """

        _script = ""

        _script += "function _main() {\n"
        _script += "    _cleanLegacyHelper\n"
        _script += "    _cleanLegacyInstallLocation\n"
        _script += "    _migrateLegacyInstallDirectory\n"
        _script += "    for file in $filesToRemove; do\n"
        _script += "        _removeFile $pathToTargetVolume/$file\n"
        _script += "        _createParentDirectory $pathToTargetVolume/$file\n"
        _script += "    done\n"
        _script += "}\n"

        return _script


    def generate_verify_package(self, nightly: bool = False) -> str:
        """
        ZSH function that checks the installer's SHA256 against the checksums published on
        the release of this version (SHA256SUMS) in every update channel's
        repository. If it matches none, the user has to confirm the install in a warning
        dialog; cancelling makes the preinstall script, and so the installation, fail.

        A nightly build is never published on a release, so it has no checksum to match:
        it warns that it's an untested, unverified nightly build instead.
        """
        version = constants.Constants().patcher_version
        repos = [channel["repo"].rstrip("/") for channel in constants.Constants().update_channels.values()]
        sources = " or ".join(repo.replace("https://", "") for repo in repos)

        _script = ""
        _script += "function _verifyPackage() {\n"
        if nightly:
            _script += _VERIFY_NIGHTLY_BODY.replace("@VERSION@", version).replace("@SOURCES@", sources)
        else:
            _script += "    local -a checksumUrls=(\n"
            for repo in repos:
                _script += f"        \"{repo}/releases/download/{version}/SHA256SUMS\"\n"
            _script += "    )\n"
            _script += _VERIFY_BODY.replace("@VERSION@", version).replace("@SOURCES@", sources).replace("@USER_AGENT@", network_handler.USER_AGENT)
        _script += "}\n"

        return _script


    def generate_console_user_functions(self) -> str:
        """
        ZSH functions to find the logged-in user and run a command as them
        """
        return _CONSOLE_USER_FUNCTIONS


    def generate_sign_in_to_network(self) -> str:
        """
        ZSH function that lets the user sign in to the network when a Wi-Fi login page
        answered instead of the published checksums: it opens the login page in the
        user's browser and checks again once they're signed in, so the installation
        continues instead of failing the check.
        """
        _script = ""
        _script += "function _signInToNetwork() {\n"
        _script += _SIGN_IN_TO_NETWORK_BODY.replace("@SIGN_IN_URL@", SIGN_IN_URL)
        _script += "}\n"

        return _script


    def generate_confirm_unverified_package(self) -> str:
        """
        ZSH function that asks the logged-in user whether to install a package that
        couldn't be verified. Returns 1 (cancel) unless they choose "Install Anyway".
        """
        _script = ""
        _script += "function _confirmUnverifiedPackage() {\n"
        _script += _CONFIRM_UNVERIFIED_BODY
        _script += "}\n"

        return _script


    def generate_load_update_check_agent(self) -> str:
        """
        ZSH function to load the background update check for the logged-in user

        LaunchAgents in /Library/LaunchAgents are only picked up at the next login,
        so without this the first background check would wait until then. Only
        done when installing to the running system with a user logged in, and only
        if it isn't loaded yet: an update installed by the background check runs
        inside this job, and reloading it would kill the installing process.
        """

        _script = ""

        _script += "function _loadUpdateCheckAgent() {\n"
        _script += f"    local label=\"{NEW_DOMAIN}.update-check\"\n"
        _script += "    local agentPath=\"$pathToTargetVolume/Library/LaunchAgents/$label.plist\"\n\n"

        _script += "    if [[ $pathToTargetVolume != \"/\" || ! -f $agentPath ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    /usr/sbin/chown root:wheel \"$agentPath\"\n"
        _script += "    /bin/chmod 644 \"$agentPath\"\n\n"

        _script += "    local consoleUID=$(/usr/bin/stat -f %u /dev/console 2>/dev/null)\n"
        _script += "    if [[ -z $consoleUID || $consoleUID == 0 ]]; then\n"
        _script += "        echo \"No user logged in, update check starts at the next login\"\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        # Already loaded: leave it alone. It runs the binary at the same path, so it
        # already runs the version being installed. A bootout here also killed the
        # update check's own process when it was the one installing this package
        # (an update found in the background), before it could finish and relaunch.
        _script += "    if /bin/launchctl print \"gui/$consoleUID/$label\" >/dev/null 2>&1; then\n"
        _script += "        echo \"Update check already loaded for UID $consoleUID\"\n"
        _script += "        return 0\n"
        _script += "    fi\n\n"

        _script += "    echo \"Loading update check for UID $consoleUID\"\n"
        _script += "    /bin/launchctl bootstrap \"gui/$consoleUID\" \"$agentPath\" 2>/dev/null || echo \"Failed to load the update check, it starts at the next login\"\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_unload_update_check_agent(self) -> str:
        """
        ZSH function to stop the background update check before uninstalling,
        so launchd doesn't keep a job for a binary that is about to be removed
        """

        _script = ""

        _script += "function _unloadUpdateCheckAgent() {\n"
        _script += f"    local label=\"{NEW_DOMAIN}.update-check\"\n"
        _script += "    if [[ $pathToTargetVolume != \"/\" ]]; then\n"
        _script += "        return 0\n"
        _script += "    fi\n"
        _script += "    local consoleUID=$(/usr/bin/stat -f %u /dev/console 2>/dev/null)\n"
        _script += "    if [[ -n $consoleUID && $consoleUID != 0 ]]; then\n"
        _script += "        /bin/launchctl bootout \"gui/$consoleUID/$label\" 2>/dev/null\n"
        _script += "    fi\n"
        _script += "    return 0\n"
        _script += "}\n"

        return _script


    def generate_postinstall_main(self, is_autopkg: bool = False) -> str:
        """
        ZSH function for postinstall's main
        """

        _script = ""

        _script += "function _main() {\n"
        _script += "    _setSUIDBit \"$pathToTargetVolume/$helperPath\"\n"
        _script += "    _createAlias \"$pathToTargetVolume/$mainAppPath\" \"$pathToTargetVolume/$shimAppPath\"\n"
        _script += "    _linkLegacyInstallDirectory\n"
        _script += "    _migrateLaunchServices\n"
        _script += "    _prewarmGatekeeper \"$pathToTargetVolume/$mainAppPath\"\n"
        _script += "    _loadUpdateCheckAgent\n"
        if is_autopkg:
            _script += "    _startPatching \"$pathToTargetVolume/$executablePath\"\n"
            _script += "    _fixSettingsFilePermission\n"
            _script += "    _reboot\n"
        _script += "}\n"

        return _script


    def generate_uninstall_main(self) -> str:
        """
        ZSH function for uninstall's main
        """

        _script = ""

        _script += "function _main() {\n"
        _script += "    _unloadUpdateCheckAgent\n"
        _script += "    _cleanLaunchService\n"
        _script += "    _cleanLegacyHelper\n"
        _script += "    _cleanLegacyInstallLocation\n"
        _script += "    for file in $filesToRemove; do\n"
        _script += "        _removeFile $pathToTargetVolume/$file\n"
        _script += "    done\n"
        _script += "    # Both passes: the first removes a real app, the second the directory\n"
        _script += "    _migrateLegacyInstallDirectory\n"
        _script += "    _migrateLegacyInstallDirectory\n"
        _script += "}\n"

        return _script


class GenerateScripts:

    def __init__(self, nightly: bool = False):
        self.zsh_functions = ZSHFunctions()
        # Nightly build (Build-Project.command --nightly-build): see generate_verify_package()
        self.nightly = nightly

        self.files = [
            SHIM_APP_PATH,
            MAIN_APP_PATH,
            "Library/PrivilegedHelperTools/io.github.bridgepatcher.privileged-helper",
            f"Library/LaunchAgents/{NEW_DOMAIN}.update-check.plist",
        ]

        # Locations used before the app moved out of Dortania's directory and the
        # helper was renamed. Removed on install and uninstall, never recreated.
        self.legacy_files = [
            f"Library/LaunchAgents/{LEGACY_DOMAIN}.update-check.plist",
            "Library/Application Support/Dortania/Update.plist",
            "Library/Application Support/Dortania/OpenCore-Patcher-T2.app",
            "Library/PrivilegedHelperTools/com.albert-mueller.opencore-legacy-patcher.privileged-helper",
            # Helper path before the rename to BridgePatcher (only this fork ever wrote it)
            "Library/PrivilegedHelperTools/com.albert-mueller.opencore-patcher-t2.privileged-helper",
            # App bundle and /Applications link before the rename to BridgePatcher
            # (also removes the compatibility link the former OpenCore-Patcher-T2.pkg left)
            LEGACY_SHIM_APP_PATH,
            LEGACY_MAIN_APP_PATH,
        ]

        self.additional_auto_pkg_files = [
            "Library/LaunchAgents/com.bridgepatcher.bridgepatcher.auto-patch.plist"
        ]

        # Only removed by the uninstaller: state of an automatic root patch update
        # (sys_patch/auto_patcher/auto_update.py). Its one-shot LaunchDaemon is
        # covered by _cleanLaunchService. An update must not remove it - the
        # update in progress reports itself at the next login.
        self.uninstall_only_files = [
            "var/db/com.bridgepatcher.bridgepatcher",
        ]


    def __generate_shebang(self) -> str:
        """
        Standard shebang for ZSH
        """
        return "#!/bin/zsh --no-rcs\n"


    def _generate_header_bar(self) -> str:
        """
        # ------------------------------------------------------
        """
        return "# " + "-" * 54 + "\n"


    def _generate_label_bar(self) -> str:
        """
        # ------------------------------
        """
        return "# " + "-" * 27 + "\n"


    def _generate_preinstall_script(self, is_autopkg: bool = False) -> str:
        """
        Generate preinstall script for PKG
        """

        _script = ""

        _script += self.__generate_shebang()

        _script += self._generate_header_bar()
        _script += f"# {'AutoPkg Assets' if is_autopkg else 'BrigePatcher'} Preinstall Script\n"
        _script += self._generate_header_bar()
        _script += "# Remove old files, and prepare directories.\n"
        _script += self._generate_header_bar()
        _script += "\n\n"

        _script += self.zsh_functions.generate_standard_pkg_parameters()
        _script += "\n\n"

        _script += "# MARK: Variables\n"
        _script += self._generate_label_bar()
        _script += "\n"

        # list() copy, not an alias: "_files = self.files" followed by "+=" mutates
        # self.files in place, so generating the AutoPkg preinstall script left the
        # LaunchAgent entry stuck on the instance and every later script - including
        # the uninstaller - acted on a file list it never asked for.
        _files = list(self.files)
        if is_autopkg:
            _files += self.additional_auto_pkg_files

        _script += "filesToRemove=(\n"
        for _file in _files:
            _script += f"    \"{_file}\"\n"

        _script += ")\n"

        _script += "legacyFilesToRemove=(\n"
        for _file in self.legacy_files:
            _script += f"    \"{_file}\"\n"

        _script += ")\n"

        _script += "\n\n"

        _script += "# MARK: Functions\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += self.zsh_functions.generate_script_remove_file()
        _script += "\n"
        _script += self.zsh_functions.generate_script_create_parent_directory()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_legacy_helper()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_legacy_install_location()
        _script += "\n"
        _script += self.zsh_functions.generate_migrate_legacy_install_directory()
        _script += "\n"
        _script += self.zsh_functions.generate_preinstall_main()
        if not is_autopkg:
            _script += "\n"
            _script += self.zsh_functions.generate_console_user_functions()
            _script += "\n"
            _script += self.zsh_functions.generate_sign_in_to_network()
            _script += "\n"
            _script += self.zsh_functions.generate_confirm_unverified_package()
            _script += "\n"
            _script += self.zsh_functions.generate_verify_package(nightly=self.nightly)
        _script += "\n\n"

        _script += "# MARK: Main\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += "echo \"Starting preinstall script...\"\n"
        if not is_autopkg:
            _script += "_verifyPackage || exit 1\n"
        _script += "_main\n"

        return _script


    def _generate_postinstall_script(self, is_autopkg: bool = False) -> str:
        """
        """

        _script = ""

        _script += self.__generate_shebang()

        _script += self._generate_header_bar()
        _script += f"# {'AutoPkg Assets' if is_autopkg else 'BridgePatcher'} Post Install Script\n"
        _script += self._generate_header_bar()
        if is_autopkg:
            _script += "# Set UID, create alias, start patching, and reboot.\n"
        else:
            _script += "# Set SUID bit on helper tool, and create app alias.\n"
        _script += self._generate_header_bar()
        _script += "\n\n"

        _script += self.zsh_functions.generate_standard_pkg_parameters()
        _script += "\n\n"

        _script += "# MARK: Variables\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += "helperPath=\"Library/PrivilegedHelperTools/com.bridgepatcher.privileged-helper\"\n"
        _script += f"mainAppPath=\"{MAIN_APP_PATH}\"\n"
        _script += f"shimAppPath=\"{SHIM_APP_PATH}\"\n"
        if is_autopkg:
            _script += f"executablePath=\"{EXECUTABLE_PATH}\"\n"

        _script += "\n\n"

        _script += "# MARK: Functions\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += self.zsh_functions.generate_set_suid_bit()
        _script += "\n"
        _script += self.zsh_functions.generate_create_alias()
        _script += "\n"
        _script += self.zsh_functions.generate_prewarm_gatekeeper()
        _script += "\n"
        _script += self.zsh_functions.generate_load_update_check_agent()
        _script += "\n"
        _script += self.zsh_functions.generate_migrate_launch_services()
        _script += "\n"
        _script += self.zsh_functions.generate_link_legacy_install_directory()
        _script += "\n"
        if is_autopkg:
            _script += self.zsh_functions.generate_start_patching()
            _script += "\n"
            _script += self.zsh_functions.generate_log_file()
            _script += "\n"
            _script += self.zsh_functions.generate_fix_settings_file_permission()
            _script += "\n"
            _script += self.zsh_functions.generate_reboot()
            _script += "\n"

        _script += self.zsh_functions.generate_postinstall_main(is_autopkg)
        _script += "\n\n"

        _script += "# MARK: Main\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += "echo \"Starting postinstall script...\"\n"
        _script += "_main\n"

        return _script


    def _generate_uninstall_script(self) -> str:
        """
        """
        _script = ""

        _script += self.__generate_shebang()

        _script += self._generate_header_bar()
        _script += "# BridgePatcher Uninstall Script\n"
        _script += self._generate_header_bar()
        _script += "# Remove BridgePatcher files and directories.\n"
        _script += self._generate_header_bar()
        _script += "\n\n"

        _script += self.zsh_functions.generate_standard_pkg_parameters()
        _script += "\n\n"

        _script += "# MARK: Variables\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _files = self.files + self.uninstall_only_files

        _script += "filesToRemove=(\n"
        for _file in _files:
            _script += f"    \"{_file}\"\n"

        _script += ")\n"

        _script += "legacyFilesToRemove=(\n"
        for _file in self.legacy_files:
            _script += f"    \"{_file}\"\n"

        _script += ")\n"

        _script += "\n\n"

        _script += "# MARK: Functions\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += self.zsh_functions.generate_script_remove_file()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_launch_service()
        _script += "\n"
        _script += self.zsh_functions.generate_unload_update_check_agent()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_legacy_helper()
        _script += "\n"
        _script += self.zsh_functions.generate_clean_legacy_install_location()
        _script += "\n"
        _script += self.zsh_functions.generate_migrate_legacy_install_directory()
        _script += "\n"
        _script += self.zsh_functions.generate_uninstall_main()
        _script += "\n\n"

        _script += "# MARK: Main\n"
        _script += self._generate_label_bar()
        _script += "\n"

        _script += "echo \"Starting uninstall script...\"\n"
        _script += "_main\n"

        return _script


    def preinstall_pkg(self) -> str:
        """
        Generate preinstall script for PKG
        """
        return self._generate_preinstall_script()


    def preinstall_autopkg(self) -> str:
        """
        Generate preinstall script for AutoPkg
        """
        return self._generate_preinstall_script(is_autopkg=True)


    def postinstall_pkg(self) -> str:
        """
        Generate postinstall script for PKG
        """
        return self._generate_postinstall_script()


    def postinstall_autopkg(self) -> str:
        """
        Generate postinstall script for AutoPkg
        """
        return self._generate_postinstall_script(is_autopkg=True)


    def uninstall(self) -> str:
        """
        Generate uninstall script
        """
        return self._generate_uninstall_script()
