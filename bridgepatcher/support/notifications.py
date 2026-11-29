"""
notifications.py: Notifications in Notification Center, posted as BridgePatcher

'display notification' through osascript is attributed to Script Editor, not to
BridgePatcher: it shows up (and has to be allowed) under Script Editor in System
Settings > Notifications, so most users never see it. Notifications posted through
UNUserNotificationCenter belong to BridgePatcher.app instead, and macOS asks the user
to allow them for BridgePatcher the first time.

post() never blocks the caller: the permission prompt can stay open for a while, so
the work happens on a worker thread. If BridgePatcher may not post notifications (not
running from the app bundle, permission denied, no answer in time), it falls back to
the osascript notification used before.

If the user turned notifications off for BridgePatcher, they're asked once whether to
open the Notifications settings, instead of every notification silently going nowhere.
"""

import logging
import os
import subprocess
import threading

from .. import constants
from ..datasets import os_data
from . import global_settings, subprocess_wrapper

# Set once the user was asked to allow notifications after turning them off
PERMISSION_ASKED_KEY = "Notifications_Permission_Asked"

# How long to wait for the user to answer the permission prompt
_AUTHORIZATION_TIMEOUT = 120
# How long to wait for UNUserNotificationCenter's other completion handlers
_CALLBACK_TIMEOUT = 10

# One notification at a time: the permission prompt and the "allow notifications"
# question must not show up twice when two notifications are posted together
_lock = threading.Lock()


def post(global_constants: constants.Constants, title: str, message: str) -> None:
    """
    Show a notification in Notification Center, without blocking the caller

    Parameters:
        title:   Notification title
        message: Notification text
    """
    # Not a daemon thread: the auto patcher may be done before the user answered the
    # permission prompt, and the notification must not be dropped when it exits
    threading.Thread(target=_post, args=(global_constants, title, message)).start()


def _post(global_constants: constants.Constants, title: str, message: str) -> None:
    with _lock:
        try:
            if _post_user_notification(global_constants, title, message) is True:
                return
        except Exception as e:
            logging.error(f"- Failed to post notification through UNUserNotificationCenter: {e}")
            logging.exception("Stack Trace:")
        _post_applescript(title, message)


def _post_applescript(title: str, message: str) -> None:
    """
    Fallback: 'display notification' (shown as Script Editor's notification)
    """
    title = subprocess_wrapper.applescript_quote(title)
    message = subprocess_wrapper.applescript_quote(message)
    try:
        subprocess.run(
            ["/usr/bin/osascript", "-e", f'display notification "{message}" with title "{title}"'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False
        )
    except Exception as e:
        logging.error(f"- Failed to show notification: {e}")


def _running_from_app_bundle() -> bool:
    """
    UNUserNotificationCenter needs a bundle identifier: called from a plain Python
    process (running from source), currentNotificationCenter() raises
    """
    from Foundation import NSBundle  # type: ignore # pylint: disable=no-name-in-module

    bundle = NSBundle.mainBundle()
    return bool(bundle.bundleIdentifier()) and str(bundle.bundlePath()).endswith(".app")


def _wait(event: threading.Event, timeout: int, what: str) -> bool:
    if event.wait(timeout) is False:
        logging.info(f"- No answer from UNUserNotificationCenter ({what}) within {timeout} seconds")
        return False
    return True


def _authorization_status(center) -> int:
    from UserNotifications import (
        UNAuthorizationStatusNotDetermined,  # type: ignore # pylint: disable=no-name-in-module
    )

    result = {"status": UNAuthorizationStatusNotDetermined}
    done = threading.Event()

    def handler(settings) -> None:
        result["status"] = settings.authorizationStatus()
        done.set()

    center.getNotificationSettingsWithCompletionHandler_(handler)
    if not _wait(done, _CALLBACK_TIMEOUT, "notification settings"):
        return None
    return result["status"]


def _request_authorization(center) -> bool:
    """
    Shows macOS' own "BridgePatcher would like to send you notifications" prompt
    """
    from UserNotifications import (  # type: ignore # pylint: disable=no-name-in-module
        UNAuthorizationOptionAlert,
        UNAuthorizationOptionSound,
    )

    result = {"granted": False}
    done = threading.Event()

    def handler(granted, error) -> None:
        result["granted"] = bool(granted)
        if error is not None:
            logging.error(f"- Notification permission request failed: {error}")
        done.set()

    logging.info("- Asking for permission to show notifications")
    center.requestAuthorizationWithOptions_completionHandler_(UNAuthorizationOptionAlert | UNAuthorizationOptionSound, handler)
    if not _wait(done, _AUTHORIZATION_TIMEOUT, "permission request"):
        return False
    logging.info(f"- Notifications {'allowed' if result['granted'] else 'not allowed'} by the user")
    return result["granted"]


def _ask_to_allow_notifications(global_constants: constants.Constants) -> None:
    """
    Notifications were turned off for BridgePatcher: offer to open the settings, once
    """
    settings = global_settings.GlobalEnviromentSettings()
    if settings.read_property(PERMISSION_ASKED_KEY) is True:
        return
    settings.write_property(PERMISSION_ASKED_KEY, True)

    patcher_name = subprocess_wrapper.applescript_quote(global_constants.patcher_name)
    args = [
        "/usr/bin/osascript",
        "-e",
        (f'display dialog "Notifications are turned off for {patcher_name}.\n\n'
        f'{patcher_name} uses them to tell you when OpenCore was updated, when an update failed and when a new version is available.\n\n'
        f'To allow them, turn on Allow Notifications for {patcher_name} in the Notifications settings." '
        f'buttons {{"Not Now", "Open Settings"}} default button "Open Settings" cancel button "Not Now" '
        f'with icon POSIX file "{global_constants.app_icon_path}"'),
    ]
    try:
        if subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False).returncode != 0:
            return
    except Exception as e:
        logging.error(f"- Failed to show dialog: {e}")
        return

    # The pane identifier changed with Ventura's System Settings rewrite
    pane = "x-apple.systempreferences:com.apple.preference.notifications"
    if global_constants.detected_os >= os_data.os_data.ventura:
        pane = "x-apple.systempreferences:com.apple.Notifications-Settings.extension"
    logging.info("- Opening Notifications settings")
    subprocess.run(["/usr/bin/open", pane], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def _post_user_notification(global_constants: constants.Constants, title: str, message: str) -> bool:
    """
    Returns:
        bool: True if the notification was handed to Notification Center
    """
    if os.geteuid() == 0:
        # A root process has no user session to show a notification in
        logging.info("- Running as root, not posting a notification")
        return True
    if not _running_from_app_bundle():
        return False

    from Foundation import NSUUID  # type: ignore # pylint: disable=no-name-in-module
    from UserNotifications import (  # type: ignore # pylint: disable=no-name-in-module
        UNAuthorizationStatusDenied,
        UNAuthorizationStatusNotDetermined,
        UNMutableNotificationContent,
        UNNotificationRequest,
        UNNotificationSound,
        UNUserNotificationCenter,
    )

    center = UNUserNotificationCenter.currentNotificationCenter()

    status = _authorization_status(center)
    if status is None:
        return False
    if status == UNAuthorizationStatusDenied:
        logging.info("- Notifications are turned off for this app")
        _ask_to_allow_notifications(global_constants)
        return False
    if status == UNAuthorizationStatusNotDetermined and _request_authorization(center) is False:
        return False

    content = UNMutableNotificationContent.alloc().init()
    content.setTitle_(title)
    content.setBody_(message)
    content.setSound_(UNNotificationSound.defaultSound())
    request = UNNotificationRequest.requestWithIdentifier_content_trigger_(NSUUID.UUID().UUIDString(), content, None)

    result = {"error": None}
    done = threading.Event()

    def handler(error) -> None:
        result["error"] = error
        done.set()

    center.addNotificationRequest_withCompletionHandler_(request, handler)
    if not _wait(done, _CALLBACK_TIMEOUT, "posting the notification"):
        return False
    if result["error"] is not None:
        logging.error(f"- Failed to post notification: {result['error']}")
        return False

    logging.info(f"- Notification posted: {title}")
    return True
