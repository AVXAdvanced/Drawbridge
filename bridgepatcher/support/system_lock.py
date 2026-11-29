"""
system_lock.py: Only one BridgePatcher process changes the system at a time

Root patching, reverting root patches and installing OpenCore can run from the GUI,
the command line, the auto patcher (automatic updates) and the boot daemon of the
automatic root patch update. Two of them at once (ex. the GUI root patcher while the
automatic update reverts, or while the boot daemon patches before login) mount the
same system volume and run kmutil and bless on it together, which can seal a
snapshot whose Kernel Collections don't match its kexts.

The lock is an flock() on a root-owned file in a root-only directory. flock() needs
no write access, so processes running as the user (GUI, auto patcher) and as root
(boot daemon) share it, and nobody but root can replace the file. The kernel drops
the lock when its process ends, also on a crash, so a dead process never keeps it.

Usage:
>>> with system_lock.hold("Root patching") as locked:
...     if not locked:
...         return
...     ...
"""

import contextlib
import fcntl
import logging
import os
import subprocess
import threading
from pathlib import Path

from . import subprocess_wrapper

# Root-only, also holds the state of the automatic root patch update (auto_update.py)
STATE_DIRECTORY: str = "/var/db/com.bridgepatcher.bridgepatcher"
LOCK_FILE:       str = f"{STATE_DIRECTORY}/system-change.lock"

# Re-entrant within one thread: the automatic update holds the lock and reverts
# through PatchSysVolume.start_unpatch(), which takes it again. Another thread of
# the same process (ex. the GUI) does not get it.
_thread_lock = threading.RLock()
_depth: int = 0
_fd: int = None


def path_is_root_only(path: Path) -> bool:
    """
    Whether 'path' is no symlink, owned by root and not writable by group or others
    """
    try:
        info = path.lstat()
    except OSError:
        return False
    if path.is_symlink():
        return False
    return info.st_uid == 0 and (info.st_mode & 0o022) == 0


def _create_lock_file() -> bool:
    """
    Create the lock file as root:wheel 0644 in a root:wheel 0755 directory
    """
    logging.info(f"- Creating {LOCK_FILE}")
    for args in (
        ["/bin/mkdir", "-p", STATE_DIRECTORY],
        ["/usr/sbin/chown", "root:wheel", STATE_DIRECTORY],
        ["/bin/chmod", "755", STATE_DIRECTORY],
        ["/usr/bin/touch", LOCK_FILE],
        ["/usr/sbin/chown", "root:wheel", LOCK_FILE],
        ["/bin/chmod", "644", LOCK_FILE],
    ):
        result = subprocess_wrapper.run_as_root(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.returncode != 0:
            logging.error(f"- Failed to create {LOCK_FILE}")
            subprocess_wrapper.log(result)
            return False
    return True


def _acquire(what: str):
    """
    Returns:
        int: file descriptor holding the lock, or None
    """
    if not (path_is_root_only(Path(STATE_DIRECTORY)) and path_is_root_only(Path(LOCK_FILE))):
        directory_exists = Path(STATE_DIRECTORY).exists() or Path(STATE_DIRECTORY).is_symlink()
        if Path(LOCK_FILE).exists() or Path(LOCK_FILE).is_symlink() or (directory_exists and not path_is_root_only(Path(STATE_DIRECTORY))):
            # Someone other than root could have replaced it. Never repaired: in a
            # directory others can write to, a symlink planted between the checks and
            # touch/chown (which follow symlinks, as root) would hit another file.
            logging.error(f"- {what}: {LOCK_FILE} or its directory is not root-only, not continuing")
            return None
        if not _create_lock_file():
            logging.error(f"- {what}: could not create the lock against parallel system changes, not continuing")
            return None
        if not (path_is_root_only(Path(STATE_DIRECTORY)) and path_is_root_only(Path(LOCK_FILE))):
            logging.error(f"- {what}: {LOCK_FILE} or its directory is not root-only, not continuing")
            return None

    try:
        fd = os.open(LOCK_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        logging.error(f"- {what}: could not open {LOCK_FILE}: {e}")
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        logging.error(f"- {what}: another BridgePatcher process is changing the system right now "
                      "(root patching, an automatic root patch update or an OpenCore install). Try again once it's done.")
        return None
    except OSError as e:
        os.close(fd)
        logging.error(f"- {what}: could not lock {LOCK_FILE}: {e}")
        return None
    return fd


@contextlib.contextmanager
def hold(what: str):
    """
    Hold the system change lock, without waiting for it

    Parameters:
        what: What wants to change the system, for the log

    Yields:
        bool: True if the lock is held. False if another process (or another thread
              of this one) holds it, or it couldn't be taken: the caller must not
              change the system then.
    """
    global _depth, _fd

    if not _thread_lock.acquire(blocking=False):
        logging.error(f"- {what}: another part of BridgePatcher is changing the system right now. Try again once it's done.")
        yield False
        return

    try:
        if _depth == 0:
            fd = _acquire(what)
            if fd is None:
                yield False
                return
            _fd = fd
        _depth += 1
        try:
            yield True
        finally:
            _depth -= 1
            if _depth == 0:
                os.close(_fd)
                _fd = None
    finally:
        _thread_lock.release()
