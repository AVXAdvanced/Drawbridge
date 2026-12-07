"""
user_agent.py: The User-Agent the CI scripts send

The same browser user agent the app sends to download servers (see
bridgepatcher/support/network_handler.py), ending in BridgePatcher/<version> with the version
from bridgepatcher/constants.py. update_user_agents.py keeps its browser versions current.
"""

import re

from pathlib import Path


DEFAULT_ROOT: Path = Path(__file__).resolve().parents[2]

VERSION_RE: re.Pattern = re.compile(r'patcher_version:\s*str\s*=\s*"([^"]+)"')


def patcher_version(root: Path = DEFAULT_ROOT) -> str:
    """patcher_version from <root>/bridgepatcher/constants.py"""
    constants_file = Path(root) / "bridgepatcher" / "constants.py"
    match = VERSION_RE.search(constants_file.read_text(encoding="utf-8"))
    if match is None:
        raise RuntimeError(f"no patcher_version found in {constants_file}")
    return match.group(1)


def user_agent(root: Path = DEFAULT_ROOT) -> str:
    return f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0/BridgePatcherActions/{patcher_version(root)}"
