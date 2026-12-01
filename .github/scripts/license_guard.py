#!/usr/bin/env python3
"""
License Guard
Scans a git diff (and, for known copyrighted artwork, the whole tree) for changes that would strip or replace ANY upstream copyright
notice (Dortania, Dhinak G / Mykola Grymalyuk, ASentientBot, dosdude1, Apple, ...)
or the license text itself, e.g.
    - Copyright (c) 2020-2026 Dortania
    + Copyright (c) 2020-2026 Albert
Year bumps are ignored. Adding your own copyright *next to* an existing one is fine
and only reported as info.

Usage: license_guard.py <git-diff-range>     e.g. "abc123...pr-head"
Env:   UPSTREAM_HOLDER (default "Dortania"), REPORT_PATH (default license-report.md),
       BLAME_LIST (optional: JSON file with the details and the commits that introduced each violation)
"""
import fnmatch
import hashlib
import io
import json
import os
import re
import subprocess
import sys
from collections import Counter

HOLDER = os.environ.get("UPSTREAM_HOLDER", "Dortania")
REPORT = os.environ.get("REPORT_PATH", "license-report.md")
MARKER = "<!-- license-guard -->"
DIFF_RANGE = sys.argv[1]

# A copyright *notice*: "©", "(c) 2020", or the word "Copyright" followed by a year or a name
# ("Copyright 2020 ...", "Copyright (c) Apple", "Copyright © Dortania"). Prose like "copyright label",
# comments like "Text: Copyright" and identifiers like AuthorizationCopyRights don't count.
COPYRIGHT_RE = re.compile(
    r"©|\([cC]\)\s*\d|(?<![A-Za-z_])(?i:copyright)(?![A-Za-z_])\s*(?:\([cC]\)|©)?\s*(?:\d{4}|[A-Z][A-Za-z])")
SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*(.+?)\s*(?:\*/|-->|$)", re.I)
LICENSE_FILE_RE = re.compile(r"(^|/)(LICEN[CS]E|COPYING|NOTICE)(\.(txt|md|rst))?$", re.I)
# The guards' own files (this script and the workflows, incl. attribution-guard.yml) quote
# copyright notices in their patterns and docs - don't scan them.
def is_self(path):
    return (path in (".github/scripts/license_guard.py", RELOCATED_FILE)
            or path.startswith(".github/workflows/"))


# Reviewed deletions: paths (glob patterns) listed here don't raise the "file with an upstream
# copyright notice was deleted" warning. Only that warning - violations are never suppressed.
# Read from the checked-out base branch, so a PR can't allowlist its own changes.
ALLOW_FILE = ".github/license-guard-allow.txt"


def load_allow():
    try:
        with open(ALLOW_FILE, encoding="utf-8") as fh:
            return [l.split("#", 1)[0].strip() for l in fh if l.split("#", 1)[0].strip()]
    except FileNotFoundError:
        return []
# Relocated notices: files deleted here because they (and their notices) now live elsewhere,
# e.g. the website that moved to its own repo. "<glob> -> <destination>" per line. Only full
# deletions of matching files are accepted; edits to notices are still checked as usual.
RELOCATED_FILE = ".github/relocated-notices.txt"


def load_relocated():
    entries = []
    try:
        with open(RELOCATED_FILE, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].strip()
                if "->" not in line:
                    continue
                pattern, dest = (part.strip() for part in line.split("->", 1))
                if pattern and dest:
                    entries.append((pattern, dest))
    except FileNotFoundError:
        pass
    return entries


# Known copyrighted artwork. Unlike the checks above, this scans EVERY file in the audited
# tree (not just the diff), so an old copy anywhere in the fork is found too.
# Only fingerprints are stored here, never the images themselves.
# Fingerprint = 256-bit dHash (16x16) of the image composited on grey, white and black,
# so resized, recompressed or flattened copies still match.
KNOWN_ART = {
    "dortania-oclp-icon": {
        "name": "Dortania's OpenCore Legacy Patcher icon",
        "holder": "Dortania",
        "hashes": [
            "2002461d90f6233b0e0f18a718f71967196718e71ae70f8f271b90f6469c2002",
            "2002469d90fe233b0e0f18a718f7196719671ce71be70d8f233b10f60c0c0000",
            "2002471d88ce33332e0b0a271cf7186719671ce71aa70fcf231b90f60e8c0000",
            "20284e8030f063384e0cd8a498f6996699669ce4dbe4cd8ce33870f1bc02417c",
            "20304e1c90f6233b0e0f18a718f61966196618e61ae54f8d271bd0f26e840030",
            "3002471c88ce33332e0b1a271cf7186799669ce6daa4cfcce31870f13e820024",
            "4004371068c9d334ee08da24dcf4d864d964dce4daa4cfccc31c70f13e800000",
            "40043e8070f1e338ce0cd8a4d8f4d964d964d8e4dae4cf8ce71870f13e804004",
            "4004be8270f1e338ce0cd8a4d8f4d964d964dce4dbe4cd8ce33870f1bc024004",
        ],
    },
    "apple-system-settings-icon": {
        "name": "Apple's System Settings icon",
        "holder": "Apple",
        "hashes": [
            "200243bd8cce30f3231b2b4b09af1c8f1c8f09af2b4b231b30f38cc6001c2002",
            "300243bc9cce30f3231b2b4b09af5c8d5c8d49adcb49e319f0f17cc038000040",
            "40043b607cc1e0f0e31ccb4cc9acdc8cdc8cc9accb4cc31cc0f87cc138004004",
        ],
    },
}
# Compiled asset catalogs (Assets.car, a BOMStore file). The images inside are LZFSE-compressed,
# so the image checks above can't see them. Dortania's published catalogs are matched by the
# SHA-256 of the whole file - any path or extension, so a renamed copy is found too - and any other
# catalog by the names compiled into it: Dortania's icon stack is called "oclp" ("oclp.iconstack",
# "oclp/Group", "oclp1024x1024_...png"), so a catalog rebuilt from their icon still carries it.
# Only fingerprints are stored here, never the files themselves.
KNOWN_CAR = {
    "41e01f0c3e91ea003bb561d99449054711891acefd0729a8fb15c31ef98051bc":
        ("Dortania's preliminary macOS 26 app icon",
         "dortania/OpenCore-Legacy-Patcher@5c8d0d967ddb905c70aaf5f40bcb7f80d37797cd"),
    "be2f5ce06cb90a767fa8c1e42d708ed4dde5d93f584edff4e8a65d5769e7d2c4":
        ("Dortania's Liquid Glass app icon",
         "dortania/OpenCore-Legacy-Patcher@9f35856b392f5fb347c9c4092a2fecead868caaa"),
    "7d1ab71b2bd8c911840774081df57443e1a5593919b0f32301f0965f09311d8d":
        ("Dortania's updated Liquid Glass app icon",
         "dortania/OpenCore-Legacy-Patcher@1d0dc5c989db07b1caa8dfe99af42f8161c6d7ba"),
}
KNOWN_CAR_SIZES = (1_139_544, 1_147_704, 2_795_560)  # cheap pre-filter for renamed copies
CAR_MAGIC = b"BOMStore"
CAR_EXT = (".car",)
# The icon stack's name, not followed by a letter (so "oclpx" doesn't count)
CAR_UPSTREAM_NAME_RE = re.compile(rb"(?<![A-Za-z0-9])oclp(?![A-Za-z])[\w./-]{0,24}", re.IGNORECASE)
# Hamming distance (of 256 bits). Measured on this repo: copies 0-17, icons that embed
# the logo 39-51, unrelated icons 59+.
ART_COPY_MAX = 30      # -> violation
ART_DERIVED_MAX = 52   # -> warning (probably contains the artwork, check by hand)
ART_MAX_BYTES = 20_000_000
# Results per image blob, so the second scan of a PR (base branch) doesn't redo every image.
ART_CACHE = os.environ.get("ART_CACHE", ".license-guard-art-cache.json")
# Known artwork EMBEDDED in a larger picture - a logo put into a box, dropped into a trash can,
# half covered by a badge, or shown small in a mockup. The whole-image fingerprint above can't
# see those, so the ring core of the logo is searched for at every size and in 12 rotations
# (template matching on a copy scaled to EMB_MAX_SIDE). The reference is read from the upstream
# tree at run time, so no copy of the artwork is stored in this repository.
EMBEDDED_ART = {
    "dortania-oclp-icon": "payloads/Icon/AppIcons/OC-Patcher.icns",
}
EMB_VERSION = 1            # bump to invalidate cached results after changing the settings below
EMB_T = 48                 # template diameter (px)
EMB_ANGLES = range(0, 360, 30)
EMB_MAX_SIDE = 600
# (warning, violation) thresholds for the whole ring core and for a partial template (its upper
# left part, for logos half hidden by a badge). Measured on this repo and on upstream: logos
# 0.73-0.99 / 0.84-0.99, own artwork at most 0.59 / 0.77, small logos in screenshots ~0.66.
EMB_FULL = (0.65, 0.75)
EMB_PART = (0.80, 0.85)
# Dortania's volume icons (the OpenCore logo with a drive in front of it), which Dortania's app copies
# onto the EFI partition: they show up in boot picker screenshots ("EFI Boot"), in Finder and on the
# Desktop. The logo is drawn differently than in the app icon, so the ring search above misses them
# (0.29 on the boot picker screenshot). Each is searched for as a whole icon with OpenCV template
# matching instead: masked by its own transparency (so the background doesn't matter), greyscale
# with normalised correlation (so dimming doesn't matter), at every size from DRIVE_MIN_PX up.
# References are read from the upstream tree at run time - no copy of the artwork is stored here.
DRIVE_ICONS = {
    "dortania-external-drive-icon": ("payloads/Icon/DriveIcons/External/.VolumeIcon.icns",
                                     "Dortania's external drive icon (OpenCore logo with a gold drive)"),
    "dortania-internal-drive-icon": ("payloads/Icon/DriveIcons/Internal/.VolumeIcon.icns",
                                     "Dortania's internal drive icon (OpenCore logo with a hard disk)"),
    "dortania-sd-card-drive-icon": ("payloads/Icon/DriveIcons/SD-Card/.VolumeIcon.icns",
                                    "Dortania's SD card drive icon (OpenCore logo with an SD card)"),
    "dortania-ssd-drive-icon": ("payloads/Icon/DriveIcons/SSD/.VolumeIcon.icns",
                                "Dortania's SSD drive icon (OpenCore logo with an NVMe SSD)"),
}
DRIVE_VERSION = 1      # bump to invalidate cached results after changing the settings below
DRIVE_T = 48           # template size (px)
DRIVE_MIN_PX = 40      # smallest icon searched for, in the image's own pixels
DRIVE_STEP = 1.12      # size step between searches
DRIVE_MAX_WORK = 2400  # longest side of a scaled copy; tinier icons in huge images are skipped (speed)
# (warning, violation). Measured: boot picker screenshot with the external drive icon 0.97,
# synthetic copies 96px+ 0.79-0.98; BridgePatcher's own icons and the website's screenshots at most
# 0.65 - except for the SSD icon, whose plain dark card shape scores up to 0.77 on unrelated images.
DRIVE_THRESHOLDS = {"dortania-ssd-drive-icon": (0.80, 0.88)}
DRIVE_DEFAULT = (0.72, 0.76)
# Design/source files that keep images inside them (previews, placed images): every PNG and JPEG
# stored in them is checked like a normal image.
CONTAINER_EXT = (".afdesign", ".afphoto", ".afpub", ".psd", ".psb", ".ai", ".pdf", ".sketch", ".xcf", ".fig")
IMAGE_EXT = (".png", ".icns", ".jpg", ".jpeg", ".gif", ".webp", ".tif", ".tiff", ".bmp", ".ico")
TEXT_EXT = (".md", ".markdown", ".html", ".htm", ".js", ".jsx", ".ts", ".tsx", ".vue", ".css",
            ".scss", ".py", ".plist", ".json", ".yml", ".yaml", ".txt", ".rst")
# Dortania's images used directly from their repo or website (e.g. the old README logo).
# Names: the project's former name ("OpenCore Legacy Patcher T2" / "OCLP-T2", now a typosquat),
# Dortania's app name ("OpenCore Legacy Patcher") and the abbreviation "OCLP" used for THIS
# project. The rules live in branding_check.py, which the Branding check workflow runs too.
import branding_check  # noqa: E402  (same directory as this script)

NAME_CHECK_DIRS = branding_check.CHECK_DIRS


def scan_names(head, add):
    """Former project name, Dortania's app name and "OCLP" in the whole audited tree (not just the
    diff): app code and strings, scripts, docs, issue forms, and bot replies / AI prompts in
    .github/workflows and .github/scripts. Files that detect these names are skipped."""
    for row in git("ls-tree", "-r", "-l", head).splitlines():
        meta, path = row.split("\t", 1)
        _, kind, sha, size = meta.split()
        if kind != "blob" or size == "-" or int(size) > ART_MAX_BYTES or not branding_check.applies(path):
            continue
        for rule, hits in branding_check.scan_text(git("cat-file", "blob", sha)).items():
            title, hint = branding_check.RULES[rule]
            add("violation", path, title,
                [f"  line {n}: {show(l)}" for n, l in hits[:5]] + (["  …"] if len(hits) > 5 else []) +
                [f"  {hint}"])


# Invite links to Dortania's Discord server (OpenCore Patcher Paradise, the server upstream's app
# and docs send users to). Sending BridgePatcher users there - from the app's Help menu, the docs,
# issue forms or bot replies - implies the upstream project endorses or supports the fork.
# Invite codes are case-sensitive, so the code is matched exactly; the domain is not.
UPSTREAM_DISCORD_CODES = ("rqdPgH8xSN",)
UPSTREAM_DISCORD_RE = re.compile(
    r"(?i:(?:https?://)?(?:www\.)?(?:discord\.gg/|discord(?:app)?\.com/invite/))(?:"
    + "|".join(map(re.escape, UPSTREAM_DISCORD_CODES)) + r")(?![A-Za-z0-9])")
DISCORD_CHECK_EXT = branding_check.CHECK_EXT


def scan_discord(head, add):
    """Links to Dortania's Discord server anywhere in the audited tree: code, app strings, docs,
    issue forms, bot replies in workflows and the changelog. Only this script is skipped."""
    for row in git("ls-tree", "-r", "-l", head).splitlines():
        meta, path = row.split("\t", 1)
        _, kind, sha, size = meta.split()
        if (kind != "blob" or size == "-" or int(size) > ART_MAX_BYTES
                or path == ".github/scripts/license_guard.py"
                or not (path.lower().endswith(DISCORD_CHECK_EXT) or path.startswith(NAME_CHECK_DIRS))):
            continue
        hits = [(n, l) for n, l in enumerate(git("cat-file", "blob", sha).splitlines(), 1)
                if UPSTREAM_DISCORD_RE.search(l)]
        if hits:
            add("violation", path, "Link to Dortania's Discord server (OpenCore Patcher Paradise)",
                [f"  line {n}: {show(l)}" for n, l in hits[:5]] + (["  …"] if len(hits) > 5 else []) +
                ["  Don't send BridgePatcher users to the upstream project's Discord for support.",
                 "  Link this project's GitHub Discussions or Issues instead."])


# Mykola Grymalyuk's (Dortania) YouTube video of a Mac booting into the macOS installer with Dortania's
# OpenCore Legacy Patcher - the website's BOOT.md used to embed it as "an example of how the boot process
# looks". Shown without a credit it passes his Mac and Dortania's app off as BridgePatcher's (licence
# condition 4), so any file that links or embeds it must disclose it within VIDEO_DISCLOSURE_LINES lines
# below, e.g. "*Video: Mykola Grymalyuk's (Dortania) boot of OpenCore Legacy Patcher, not BridgePatcher.*".
# BridgePatcher's own video is https://youtu.be/Hn9q1yESdyU. Same rule as the website's License Guard.
# Video IDs are case-sensitive, so the ID is matched exactly; the domain is not.
UPSTREAM_VIDEO_IDS = ("AN3zsbQV_n4",)
UPSTREAM_VIDEO_RE = re.compile(
    r"(?i:(?:https?://)?(?:www\.|m\.)?(?:youtu\.be/|youtube(?:-nocookie)?\.com/"
    r"(?:embed/|shorts/|live/|v/|watch\?(?:[^\s\"'<>]*?&)?v=)))(?:"
    + "|".join(map(re.escape, UPSTREAM_VIDEO_IDS)) + r")(?![\w-])")
VIDEO_DISCLOSURE_RE = re.compile(
    r"(?i)\bvideo\s*:.{0,160}(?:dortania|mykola|grymalyuk)|(?:dortania|mykola|grymalyuk).{0,160}\bvideo")
VIDEO_DISCLOSURE_LINES = 4


def scan_upstream_video(head, add):
    """Links/embeds of Mykola Grymalyuk's video anywhere in the audited tree (same files as scan_discord)
    without a disclosure next to them. Only this script is skipped."""
    for row in git("ls-tree", "-r", "-l", head).splitlines():
        meta, path = row.split("\t", 1)
        _, kind, sha, size = meta.split()
        if (kind != "blob" or size == "-" or int(size) > ART_MAX_BYTES
                or path == ".github/scripts/license_guard.py"
                or not (path.lower().endswith(DISCORD_CHECK_EXT) or path.startswith(NAME_CHECK_DIRS))):
            continue
        lines = git("cat-file", "blob", sha).splitlines()
        videos = [(n, l, any(VIDEO_DISCLOSURE_RE.search(x) for x in lines[n - 1:n + VIDEO_DISCLOSURE_LINES]))
                  for n, l in enumerate(lines, 1) if UPSTREAM_VIDEO_RE.search(l)]
        hidden = [(n, l) for n, l, ok in videos if not ok]
        if hidden:
            add("violation", path, "Mykola Grymalyuk's video shown without disclosure",
                [f"  line {n}: {show(l)}" for n, l in hidden[:5]] + (["  …"] if len(hidden) > 5 else []) +
                ["  This YouTube video is Mykola Grymalyuk's (Dortania) and shows Dortania's OpenCore Legacy",
                 "  Patcher, not BridgePatcher. Use BridgePatcher's own video (https://youtu.be/Hn9q1yESdyU),",
                 "  or credit it below the link, e.g. \"*Video: Mykola Grymalyuk's (Dortania) OpenCore Legacy Patcher boot.*\""])
        elif videos:
            add("info", path, "Mykola Grymalyuk's video, disclosed", [f"  line {n}" for n, _, _ in videos[:5]])


# Statements made in Dortania's name: Dortania as the one who condones, recommends, supports or
# guarantees something in BridgePatcher's app, docs, issue forms or bot replies ("Dortania does not condone
# piracy", "Dortania empfiehlt ..."). Copied from Dortania's docs, such a line makes this project speak for
# Dortania, as if Dortania stood behind it (licence condition 4). Facts about Dortania's releases ("Dortania's
# OpenCore Legacy Patcher 2.0.0 supports Sequoia", "the Dortania support folder") don't match: the verb must
# follow Dortania (or "Dortania's team") directly. Same rule as the website's License Guard.
_VOICE_VERBS = (r"condone|endorse|recommend|approve|guarantee|vouch|stand\s+behind|take\s+responsibility|warrant"
                r"|permit|forbid|prohibit|duldet|billigt|empfiehlt|unterstützt|garantiert|übernimmt|haftet"
                r"|erlaubt|verbietet|befürwortet|rät")
DORTANIA_VOICE_RE = re.compile(
    r"(?i)\bDortania(?:'s|s)?(?:\s+(?:team|maintainers|developers|devs|Team|Entwickler))?\s+"
    r"(?:(?:(?:does|do|will|would|can|is|are)(?:\s+not|n't)|never|cannot)\s+(?:" + _VOICE_VERBS + r"|support)"
    r"|(?:" + _VOICE_VERBS + r")|supports\b)\w*")
# "Our community", "unsere Community", "join us": Dortania's docs and app say this about Dortania's community
# and Discord (the website's homepage card and docs/README.md had it word for word). Fine when the same line
# or the next COMMUNITY_LINK_LINES lines link BridgePatcher's own channels.
COMMUNITY_RE = re.compile(
    r"(?i)\b(?:our|unserer?[nmrs]?)\b(?:\s+[\w-]+){0,3}?\s+(?:community|discord|forum|support\s+(?:server|channel)"
    r"|chat|subreddit|telegram|server)\b|\bjoin\s+us\b|\b(?:ask|contact|reach\s+out\s+to)\s+us\b")
OWN_CHANNEL_RE = re.compile(
    r"(?i)github\.com/bridgepatcher/|(?:^|[\s(\"':])/(?:de/)?(?:discussions|issues|announcements)/")
COMMUNITY_LINK_LINES = 3
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+|\]\([^)\s]*\)")


def scan_dortania_voice(head, add):
    """Lines that speak in Dortania's name, and "our community" claims, anywhere in the audited tree.
    The release history (CHANGELOG.md), licence files and the scripts that hold these patterns are skipped."""
    for row in git("ls-tree", "-r", "-l", head).splitlines():
        meta, path = row.split("\t", 1)
        _, kind, sha, size = meta.split()
        if (kind != "blob" or size == "-" or int(size) > ART_MAX_BYTES or path == "CHANGELOG.md"
                or path in (".github/scripts/license_guard.py", ".github/scripts/branding_check.py")
                or LICENSE_FILE_RE.search(path)
                or not (path.lower().endswith(DISCORD_CHECK_EXT) or path.startswith(NAME_CHECK_DIRS))):
            continue
        lines = git("cat-file", "blob", sha).splitlines()
        voice, community = [], []
        for n, l in enumerate(lines, 1):
            bare = URL_RE.sub(" ", l)
            if DORTANIA_VOICE_RE.search(bare):
                voice.append((n, l))
            if COMMUNITY_RE.search(bare) and not any(
                    OWN_CHANNEL_RE.search(x) for x in lines[n - 1:n + COMMUNITY_LINK_LINES]):
                community.append((n, l))
        if voice:
            add("violation", path, "Statement made in Dortania's name",
                [f"  line {n}: {show(l)}" for n, l in voice[:5]] + (["  …"] if len(voice) > 5 else []) +
                ["  Copied from Dortania's docs, this makes BridgePatcher speak for Dortania (licence condition 4).",
                 "  Say what BridgePatcher's position is, e.g. \"BridgePatcher does not condone piracy\"."])
        if community:
            add("warning", path, "\"Our community\" without a link to BridgePatcher's own channels",
                [f"  line {n}: {show(l)}" for n, l in community[:5]] + (["  …"] if len(community) > 5 else []) +
                ["  Dortania's docs say this about Dortania's community and Discord. Link this project's",
                 "  GitHub Discussions (https://github.com/bridgepatcher/BridgePatcher/discussions) on the same",
                 f"  line or within {COMMUNITY_LINK_LINES} lines below, or reword it."])


HOTLINK_RE = re.compile(
    r"(?:raw\.githubusercontent\.com/dortania/|github\.com/dortania/[^\s\"'()<>]*/(?:raw|blob)/"
    r"|dortania\.github\.io/)[^\s\"'()<>]*\.(?:png|icns|svg|jpe?g|gif|webp)", re.I)


def dhash256(data, bg):
    from PIL import Image
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        im = im.convert("RGBA")
    base = Image.new("RGBA", im.size, bg + (255,))
    base.alpha_composite(im)
    g = base.convert("L").resize((17, 16), Image.LANCZOS).tobytes()
    bits = 0
    for r in range(16):
        for c in range(16):
            bits = (bits << 1) | (g[r * 17 + c] > g[r * 17 + c + 1])
    return bits


def _emb_rgba(data):
    from PIL import Image
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        return im.convert("RGBA")


def _emb_grey(im):
    import numpy as np
    from PIL import Image
    base = Image.new("RGBA", im.size, (128, 128, 128, 255))
    base.alpha_composite(im)
    return np.ascontiguousarray(np.array(base.convert("RGB")))


def emb_templates(ref_data):
    """Rotated templates of the logo's ring core: [whole core, upper-left part of the core]."""
    from PIL import Image
    import numpy as np
    ref = _emb_rgba(ref_data).resize((1024, 1024), Image.LANCZOS)
    a = np.array(ref)[..., 3]
    ys, xs = np.where(a > 10)
    cx, cy, r = (xs.min() + xs.max()) / 2, (ys.min() + ys.max()) / 2, (xs.max() - xs.min()) * 0.3
    crops = [ref.crop((int(cx - r), int(cy - r), int(cx + r), int(cy + r))),
             ref.crop((int(cx - r), int(cy - r), int(cx + 0.25 * r), int(cy + 0.25 * r)))]
    return [[_emb_grey(c.rotate(ang, resample=Image.BICUBIC).resize((EMB_T, EMB_T), Image.LANCZOS))
             for ang in EMB_ANGLES] for c in crops]


def emb_scores(data, templates):
    """Best match of each template set anywhere in the image, at any size from EMB_T px up."""
    import cv2
    import numpy as np
    from PIL import Image
    im = _emb_rgba(data)
    side = max(im.size)
    if side > EMB_MAX_SIDE:
        im = im.resize((round(im.width * EMB_MAX_SIDE / side), round(im.height * EMB_MAX_SIDE / side)), Image.LANCZOS)
    img = _emb_grey(im)
    h, w = img.shape[:2]
    best = []
    for tpls in templates:
        top, d = -1.0, EMB_T
        while d <= min(h, w):
            f = EMB_T / d
            small = cv2.resize(img, (max(EMB_T, round(w * f)), max(EMB_T, round(h * f))), interpolation=cv2.INTER_AREA)
            for t in tpls:
                r = cv2.matchTemplate(small, t, cv2.TM_CCOEFF_NORMED)
                r[~np.isfinite(r)] = -1
                top = max(top, float(r.max()))
            d = round(d * 1.2 + 0.5)
        best.append(round(top, 3))
    return best


def embedded_images(data, limit=20):
    """PNG and JPEG images stored inside a design/source file (previews, placed images)."""
    found = []
    for m in re.finditer(rb"\x89PNG\r\n\x1a\n", data):
        end = data.find(b"IEND", m.start())
        if end > 0:
            found.append(data[m.start():end + 8])
    for m in re.finditer(rb"\xff\xd8\xff[\xc0-\xfe]", data):
        end = data.find(b"\xff\xd9", m.start())
        if end > 0:
            found.append(data[m.start():end + 2])
    return [f for f in found if len(f) > 2000][:limit]


def drive_template(data):
    """Greyscale template of an icon, cropped to its visible part, plus a mask of its opaque pixels."""
    import numpy as np
    from PIL import Image
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        im = im.convert("RGBA")
    ys, xs = np.where(np.array(im)[..., 3] > 10)
    im = im.crop((xs.min(), ys.min(), xs.max() + 1, ys.max() + 1))
    f = DRIVE_T / max(im.size)
    im = im.resize((max(8, round(im.width * f)), max(8, round(im.height * f))), Image.LANCZOS)
    arr = np.array(im).astype(np.float32)
    grey = arr[..., :3] @ np.array([0.299, 0.587, 0.114], np.float32)
    return grey, (arr[..., 3] > 200).astype(np.float32)


def drive_scores(data, templates):
    """Best match of each icon anywhere in the image: {key: [score, size_px, x, y]}."""
    import cv2
    import numpy as np
    from PIL import Image
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        im = im.convert("RGBA")
    base = Image.new("RGBA", im.size, (128, 128, 128, 255))
    base.alpha_composite(im)
    grey = np.array(base.convert("L")).astype(np.float32)
    H, W = grey.shape
    out = {}
    for key, (tpl, mask) in templates.items():
        best, d = [-1.0, 0, 0, 0], float(DRIVE_MIN_PX)
        while d <= min(H, W):
            f = DRIVE_T / d
            if max(W, H) * f <= DRIVE_MAX_WORK:
                small = cv2.resize(grey, (max(tpl.shape[1], round(W * f)), max(tpl.shape[0], round(H * f))),
                                   interpolation=cv2.INTER_AREA if f < 1 else cv2.INTER_LINEAR)
                r = cv2.matchTemplate(small, tpl, cv2.TM_CCOEFF_NORMED, mask=mask)
                r[~np.isfinite(r)] = -1
                _, v, _, loc = cv2.minMaxLoc(r)
                if v > best[0]:
                    best = [round(float(v), 3), round(d), round(loc[0] / f), round(loc[1] / f)]
            d *= DRIVE_STEP
        out[key] = best
    return out


# The upstream app's NAME shown inside an image (screenshots of Dortania's app, banners):
# "OpenCore Legacy Patcher" (also "... T2" / "...-T2"). Found with OCR (tesseract), so it only runs
# where tesseract is installed. Lines with a copyright notice are skipped on purpose - the upstream
# notice ("Copyright © 2020-2026 Dortania and OpenCore Legacy Patcher contributors") must stay.
# Technical identifiers written without spaces (OCLP-Version, Dortania's URLs) are not matched here;
# folder/volume names such as "OpenCore-Legacy-Patcher" are covered by IMG_FOLDER_RE below.
IMG_NAME_RE = re.compile(r"(?i)\bOpen\s?Core\s+Legacy\s+Patcher\b")
IMG_NAME_WRAP = (re.compile(r"(?i)\bOpen\s?Core(\s+Legacy)?\s*$"), re.compile(r"(?i)^\s*(Legacy\s+)?Patcher\b"))
IMG_COPYRIGHT_RE = re.compile(r"(?i)(©|\(c\))\s*\d|copyright|contributors")
OCR_VERSION = 2   # bump to invalidate cached OCR results after changing the OCR settings


def ocr_lines(data):
    """Text lines in an image (normal + inverted pass, so light-on-dark text is read too, plus a
    binarized pass for dim text such as a dark-mode window title: grey ~80 on ~33 is too faint
    for tesseract otherwise)."""
    from PIL import Image, ImageOps
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        im = im.convert("RGBA")
    base = Image.new("RGBA", im.size, (255, 255, 255, 255))
    base.alpha_composite(im)   # translucent dialogs: read them as shown on a light page
    g = base.convert("L")
    s = 3 if max(g.size) <= 1200 else 2 if max(g.size) <= 1800 else 1   # small UI text needs upscaling
    if s > 1:
        g = g.resize((g.width * s, g.height * s), Image.LANCZOS)
    images = [g, ImageOps.invert(g)]
    hist = g.histogram()
    half, acc, median = sum(hist) / 2, 0, 0
    for median, n in enumerate(hist):
        acc += n
        if acc >= half:
            break
    if median < 100:     # dark UI: anything clearly brighter than the background is text
        images.append(g.point(lambda v: 0 if v > median + 25 else 255))
    elif median > 160:   # light UI: anything clearly darker than the background is text
        images.append(g.point(lambda v: 0 if v < median - 40 else 255))
    passes = []
    for img in images:
        buf = io.BytesIO()
        img.save(buf, "PNG")
        r = subprocess.run(["tesseract", "stdin", "stdout", "--psm", "11", "tsv"], input=buf.getvalue(),
                           capture_output=True, env={**os.environ, "OMP_THREAD_LIMIT": "1"})
        lines = {}
        for row in r.stdout.decode("utf-8", "replace").splitlines()[1:]:
            c = row.split("\t")
            if len(c) == 12 and c[0] == "5" and c[11].strip() and float(c[10]) > 0:
                lines.setdefault((int(c[2]), int(c[3]), int(c[4])), []).append(c[11].strip())
        passes.append([" ".join(v) for _, v in sorted(lines.items())])
    return passes


def find_old_name_in_image(passes):
    hits = []
    for lines in passes:
        for i, line in enumerate(lines):
            if IMG_COPYRIGHT_RE.search(line):
                continue
            nxt = lines[i + 1] if i + 1 < len(lines) else ""
            if IMG_NAME_RE.search(line) or (IMG_NAME_WRAP[0].search(line) and IMG_NAME_WRAP[1].search(nxt)
                                            and not IMG_COPYRIGHT_RE.search(nxt)):
                if line not in hits:
                    hits.append(line)
    return hits


# Dortania's project name used as a FOLDER or VOLUME name in a screenshot: the Finder sidebar
# ("Opencore-Legacy-Pat..."), path bars and Terminal ("~/Developer/OpenCore-Legacy-Patcher"),
# "Apple-Binaries-OCLP". BridgePatcher is cloned into a "BridgePatcher" folder, so these are
# Dortania's screenshots. Not matched: URLs (github.com/dortania/OpenCore-Legacy-Patcher), file names
# (OpenCore-Legacy-Patcher.plist) and the OCLP-* identifiers BridgePatcher itself still uses
# (NVRAM keys OCLP-Version/-Settings/..., the OCLP-Installer volume) - a screenshot showing those is accurate.
IMG_FOLDER_RE = re.compile(r"(?i)(?<![\w/.-])Open\s?Core[-_]Legacy(?:[-_][A-Za-z]*)?(?![\w-])(?!\.[A-Za-z])")
IMG_OCLP_TOKEN_RE = re.compile(r"(?<![\w/.-])((?:[A-Za-z0-9]+[-_\u2013\u2014])*OCLP(?:[-_\u2013\u2014][A-Za-z0-9]+)*)(?![\w/-])")
IMG_OCLP_OK_RE = re.compile(r"^OCLP-(?:Version|Settings|Model|Spoofed-\w+|Installer|Helper|MOD)$")


def find_upstream_folder_in_image(passes):
    hits = []
    for lines in passes:
        for line in lines:
            if IMG_COPYRIGHT_RE.search(line) or line in hits:
                continue
            tokens = [re.sub("[\u2013\u2014_]", "-", m.group(1)) for m in IMG_OCLP_TOKEN_RE.finditer(line)]
            if IMG_FOLDER_RE.search(line) or any(t != "OCLP" and not IMG_OCLP_OK_RE.match(t) for t in tokens):
                hits.append(line)
    return hits


# Mykola Grymalyuk (Dortania's co-author) named inside an image. Dortania's screenshots were taken
# on his Mac, so they show his macOS user ("mykolagrymalyuk" in Finder, Terminal titles and prompts),
# "Mykola's MacBook Pro" / "Mykola's iMac" in Finder and Displays, or "Mykola Monterey" in password
# prompts. Such an image is Dortania's screenshot, and clause 4 of the licence forbids using his name
# to promote a derived product. Tolerates common OCR misreads (Nykola, Mykole, a truncated
# "mykolagryma..."). Copyright/licence lines are skipped: that notice must stay, see the attribution guard.
IMG_AUTHOR_RE = re.compile(r"(?i)[mn][yv]k[o0][l1][aeo]|gr[yi]ma[l1]|gyumurluk")


def find_author_in_image(passes):
    hits = []
    for lines in passes:
        for line in lines:
            if IMG_AUTHOR_RE.search(line) and not IMG_COPYRIGHT_RE.search(line) and line not in hits:
                hits.append(line)
    return hits


def tesseract_available():
    try:
        return subprocess.run(["tesseract", "--version"], capture_output=True).returncode == 0
    except FileNotFoundError:
        return False


def _load_cache():
    import json
    try:
        with open(ART_CACHE, encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, ValueError):
        return {}


def _save_cache(cache):
    import json
    try:
        with open(ART_CACHE, "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
    except OSError:
        pass


def scan_artwork(head, add):
    try:
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = 50_000_000
    except ImportError:
        add("warning", "-", "Artwork check skipped: Pillow is not installed")
        return
    known = {k: [int(h, 16) for h in v["hashes"]] for k, v in KNOWN_ART.items()}
    cache = _load_cache()
    # Both the embedded artwork and the drive icon checks need OpenCV; check for it once
    try:
        import cv2  # noqa: F401
        have_cv2 = True
    except ImportError:
        have_cv2 = False
        add("warning", "-", "Embedded artwork check skipped: opencv-python-headless is not installed")
    emb = {}
    if have_cv2:
        upstream = re.split(r"\.\.\.?", DIFF_RANGE)[0]
        for key, ref_path in EMBEDDED_ART.items():
            ref = subprocess.run(["git", "show", f"{upstream}:{ref_path}"], capture_output=True)
            if ref.returncode == 0:
                emb[key] = emb_templates(ref.stdout)
            else:
                add("warning", "-", f"Embedded artwork check skipped for {KNOWN_ART[key]['name']}: "
                    f"{ref_path} not found in {upstream}")
    drives = {}
    if have_cv2:
        upstream = re.split(r"\.\.\.?", DIFF_RANGE)[0]
        missing = []
        for key, (ref_path, _) in DRIVE_ICONS.items():
            ref = subprocess.run(["git", "show", f"{upstream}:{ref_path}"], capture_output=True)
            try:
                drives[key] = drive_template(ref.stdout) if ref.returncode == 0 else None
            except Exception:
                drives[key] = None
            if drives[key] is None:
                del drives[key]
                missing.append(ref_path)
        if missing:
            add("warning", "-", f"Drive icon check incomplete: not found in {upstream}", [f"  {p}" for p in missing])
    drive_ck = f"drv{DRIVE_VERSION}:{','.join(sorted(drives))}:"

    def check_drive_icons(path, sha, data, where=""):
        if not drives:
            return
        if drive_ck + sha not in cache:
            try:
                cache[drive_ck + sha] = drive_scores(data, drives)
            except Exception:
                cache[drive_ck + sha] = {}
        # Best match first; the drive icons share the logo, so matches at the same spot are one finding.
        reported = []
        for key, (score, size_px, x, y) in sorted(cache[drive_ck + sha].items(), key=lambda kv: -kv[1][0]):
            warn_at, violation_at = DRIVE_THRESHOLDS.get(key, DRIVE_DEFAULT)
            if score < warn_at or any(abs(x - rx) < rs / 2 and abs(y - ry) < rs / 2 for rx, ry, rs in reported):
                continue
            reported.append((x, y, size_px))
            name = DRIVE_ICONS[key][1]
            loc = f"  Found at x={x}, y={y}, about {size_px}px (match {score:.2f})."
            if score >= violation_at:
                add("violation", path, f"Contains {name}{where}",
                    [loc, "  Dortania's drive icon is part of this image (e.g. \"EFI Boot\" in the boot picker).",
                     "  Use BridgePatcher's own icon (payloads/Resources/DriveIcons) or retake the screenshot."])
            else:
                add("warning", path, f"Might contain {name}{where}",
                    [loc, "  Check by hand; if it shows the icon, replace it."])

    def check_embedded(path, sha, data, where=""):
        for key, templates in emb.items():
            ck = f"emb{EMB_VERSION}:{key}:{sha}"
            if ck not in cache:
                try:
                    cache[ck] = emb_scores(data, templates)
                except Exception:
                    cache[ck] = [0, 0]
            full, part = cache[ck]
            art = KNOWN_ART[key]
            score = f"(match {full:.2f} whole logo, {part:.2f} partly covered)"
            if full >= EMB_FULL[1] or part >= EMB_PART[1]:
                add("violation", path, f"Contains {art['name']}{where}",
                    [f"  {art['holder']}'s artwork was found inside this image {score}, e.g. scaled, rotated,",
                     "  placed in a box or partly covered.", "  Replace it with your own artwork."])
            elif full >= EMB_FULL[0] or part >= EMB_PART[0]:
                add("warning", path, f"Might contain {art['name']}{where}",
                    [f"  Parts of this image look like {art['holder']}'s artwork {score}.",
                     "  Check by hand; if it shows the artwork, replace it."])

    def check_asset_catalog(path, data):
        known = KNOWN_CAR.get(hashlib.sha256(data).hexdigest())
        if known:
            name, source = known
            add("violation", path, f"Copyrighted artwork: {name} (compiled asset catalog)",
                [f"  This file is Dortania's own Assets.car from {source}.",
                 "  Rebuild Assets.car from BridgePatcher's own icon (Icon Composer / actool)."])
            return
        if not data.startswith(CAR_MAGIC):
            return
        names = sorted({m.group(0).decode("ascii", "replace") for m in CAR_UPSTREAM_NAME_RE.finditer(data)})
        if names:
            add("violation", path, "Asset catalog built from Dortania's app icon (icon stack \"oclp\")",
                [f"  Names compiled into this catalog: {', '.join(names[:5])}",
                 "  Dortania's Liquid Glass icon is named \"oclp\"; a catalog that carries the name was built",
                 "  from their icon. Rebuild Assets.car from BridgePatcher's own icon (Icon Composer / actool)."])

    rows = git("ls-tree", "-r", "-l", head).splitlines()
    ocr_on = tesseract_available()
    if not ocr_on:
        add("warning", "-", "Image text check skipped: tesseract is not installed")
    else:
        # OCR is slow, so run all uncached images in parallel up front (tesseract is a subprocess).
        from concurrent.futures import ThreadPoolExecutor
        todo = {}
        for row in rows:
            meta, path = row.split("\t", 1)
            _, kind, sha, size = meta.split()
            if (kind == "blob" and not is_self(path) and size != "-" and int(size) <= ART_MAX_BYTES
                    and path.lower().endswith(IMAGE_EXT) and f"ocr{OCR_VERSION}:{sha}" not in cache):
                todo[sha] = path

        def run(sha):
            data = subprocess.run(["git", "cat-file", "blob", sha], capture_output=True, check=True).stdout
            try:
                return sha, ocr_lines(data)
            except Exception:
                return sha, [[], []]

        with ThreadPoolExecutor(max_workers=os.cpu_count() or 2) as ex:
            for sha, passes in ex.map(run, todo):
                cache[f"ocr{OCR_VERSION}:{sha}"] = passes
    for row in rows:
        meta, path = row.split("\t", 1)
        _, kind, sha, size = meta.split()
        if kind != "blob" or is_self(path) or size == "-" or int(size) > ART_MAX_BYTES:
            continue
        low = path.lower()
        if low.endswith(CAR_EXT) or int(size) in KNOWN_CAR_SIZES:
            check_asset_catalog(path, subprocess.run(["git", "cat-file", "blob", sha],
                                                     capture_output=True, check=True).stdout)
        if low.endswith(IMAGE_EXT):
            data = subprocess.run(["git", "cat-file", "blob", sha], capture_output=True, check=True).stdout
            try:
                h = dhash256(data, (128, 128, 128))
            except Exception:
                continue  # not a decodable image
            copied = False
            for key, hashes in known.items():
                d = min(bin(h ^ x).count("1") for x in hashes)
                art = KNOWN_ART[key]
                if d <= ART_COPY_MAX:
                    copied = True
                    add("violation", path, f"Copyrighted artwork: {art['name']}",
                        [f"  Matches {art['holder']}'s artwork (distance {d}/256).",
                         "  Replace it with your own artwork."])
                elif d <= ART_DERIVED_MAX:
                    add("warning", path, f"Probably contains {art['name']}",
                        [f"  Similar to {art['holder']}'s artwork (distance {d}/256).",
                         "  Check by hand; if it embeds the artwork, replace it."])
            if not copied:
                check_embedded(path, sha, data)
            check_drive_icons(path, sha, data)
            if ocr_on:
                names = find_old_name_in_image(cache.get(f"ocr{OCR_VERSION}:{sha}", [[], []]))
                if names:
                    add("violation", path, "Upstream app name in image (OpenCore Legacy Patcher)",
                        [f"  Text read in the image: {show(n)}" for n in names[:3]] +
                        ["  Screenshots/banners must show BridgePatcher, not Dortania's app name.",
                         "  Retake the screenshot or edit the text. Copyright lines are not affected."])
                folders = find_upstream_folder_in_image(cache.get(f"ocr{OCR_VERSION}:{sha}", [[], []]))
                if folders:
                    add("violation", path, "Upstream project name as a folder/volume name in image (OpenCore-Legacy-Patcher / OCLP)",
                        [f"  Text read in the image: {show(n)}" for n in folders[:3]] +
                        ["  A folder or volume in this screenshot is named after Dortania's project",
                         "  (e.g. \"Opencore-Legacy-Pat...\" in the Finder sidebar, \"Apple-Binaries-OCLP\").",
                         "  Rename it (BridgePatcher, PatcherSupportPkg, ...) and retake the screenshot, or edit the name."])
                authors = find_author_in_image(cache.get(f"ocr{OCR_VERSION}:{sha}", [[], []]))
                if authors:
                    add("violation", path, "Upstream author's name in image (Mykola Grymalyuk)",
                        [f"  Text read in the image: {show(n)}" for n in authors[:3]] +
                        ["  This is a screenshot from Mykola Grymalyuk's Mac (his user name, Mac or account name).",
                         "  The licence forbids using his name to promote BridgePatcher: retake the",
                         "  screenshot on your own Mac or edit the name out. Copyright lines are not affected."])
        elif low.endswith(CONTAINER_EXT) and emb:
            data = subprocess.run(["git", "cat-file", "blob", sha], capture_output=True, check=True).stdout
            for i, inner in enumerate(embedded_images(data)):
                check_embedded(path, f"{sha}#{i}", inner, f" (image {i + 1} stored inside this file)")
                check_drive_icons(path, f"{sha}#{i}", inner, f" (image {i + 1} stored inside this file)")
        elif low.endswith(TEXT_EXT):
            text = git("cat-file", "blob", sha)
            urls = sorted(set(m.group(0) for m in HOTLINK_RE.finditer(text)))
            if urls:
                add("violation", path, "Dortania artwork used from Dortania's servers",
                    [f"- {u}" for u in urls[:10]])
    _save_cache(cache)


YEAR_RE = re.compile(r"\b(19|20)\d{2}\b")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True,
                          encoding="utf-8", errors="replace").stdout


# "  line 275: ..." in a finding's details: the line in the audited tree it was found on.
DETAIL_LINE_RE = re.compile(r"^\s*line (\d+)\b")


def blame(path, details, removed=()):
    """Commits that introduced a violation, so the workflow can @mention their authors.
    Only commits in the fork count (base..head): lines that came unchanged from upstream are
    boundary commits and skipped, so Dortania's authors are never blamed for the fork's findings."""
    base, head = re.split(r"\.\.\.?", DIFF_RANGE)
    rev, shas = f"{base}..{head}", []
    lines = [m.group(1) for d in details if (m := DETAIL_LINE_RE.match(d))]
    removed = [line for line in removed[:5] if line.strip()]
    try:
        for n in lines:
            out = git("blame", "--porcelain", "-L", f"{n},{n}", rev, "--", path)
            if "\nboundary\n" not in out:
                shas.append(out.split(" ", 1)[0])
        # Removed notices / license text: the newest fork commit that dropped that text.
        for line in removed:
            shas += git("log", "-1", "--format=%H", f"-S{line}", rev, "--", path).split()
        if not lines and not removed:
            # No line to blame (artwork, deleted files, ...): the last fork commit that touched the path.
            shas = git("log", "-1", "--format=%H", rev, "--", path).split()
    except subprocess.CalledProcessError as e:
        print(f"::warning::Could not find the commit that introduced the finding in {path}: "
              f"{e.stderr.strip()}", file=sys.stderr)
    return list(dict.fromkeys(shas))


def norm(line):
    """Normalise whitespace and years so a pure year bump isn't reported."""
    return YEAR_RE.sub("YYYY", " ".join(line.split())).lower()


def core(line):
    """The notice itself, from where it starts up to the end of the string/tag it sits in,
    so `str = "Copyright © 2020 X"` and `<string>Copyright © X</string>` reduce to the notice."""
    m = COPYRIGHT_RE.search(line)
    return norm(re.split(r"[\"'<]", line[m.start():] if m else line)[0])


def show(line):
    line = line.strip().replace("`", "'")
    return line if len(line) <= 200 else line[:200] + "…"


def parse_diff(text):
    files, cur, in_hunk = [], None, False
    for line in text.splitlines():
        if line.startswith("diff --git "):
            cur = {"old": None, "new": None, "add": [], "rem": [], "deleted": False}
            files.append(cur)
            in_hunk = False
        elif cur is None:
            continue
        elif line.startswith("@@"):
            in_hunk = True
        elif not in_hunk:
            if line.startswith("deleted file mode"):
                cur["deleted"] = True
            elif line.startswith("--- "):
                cur["old"] = None if line[4:] == "/dev/null" else line[6:]
            elif line.startswith("+++ "):
                cur["new"] = None if line[4:] == "/dev/null" else line[6:]
        elif line.startswith("+"):
            cur["add"].append(line[1:])
        elif line.startswith("-"):
            cur["rem"].append(line[1:])
    return files


def main():
    diff = git("diff", "-M", "-U0", "--no-color", "--no-ext-diff", DIFF_RANGE)
    findings = []  # (severity, path, title, [detail lines])
    removed = {}   # (path, title) -> raw removed lines, to find the commit that removed them
    allow = load_allow()
    relocated = load_relocated()

    def add(sev, path, title, details=(), lost=()):
        findings.append((sev, path, title, list(details)))
        if lost:
            removed[(path, title)] = list(lost)

    for f in parse_diff(diff):
        path = f["new"] or f["old"]
        if not path or is_self(path):
            continue
        is_license = bool(LICENSE_FILE_RE.search(path))
        rem_cr = [l for l in f["rem"] if COPYRIGHT_RE.search(l)]
        add_cr = [l for l in f["add"] if COPYRIGHT_RE.search(l)]

        if f["deleted"]:
            dest = next((d for p, d in relocated if fnmatch.fnmatch(path, p)), None)
            if dest:
                if is_license or rem_cr:
                    add("info", path, "Deleted here, notices relocated", [f"  Now at: {dest}"])
                continue
            if is_license:
                add("violation", path, "License file deleted")
            elif rem_cr and not any(fnmatch.fnmatch(path, a) for a in allow):
                add("warning", path, "File with an upstream copyright notice was deleted",
                    ["  Fine if the code is really gone. Not fine if it was moved",
                     "  or re-added elsewhere without the notice.",
                     f"  If the deletion is intentional, add the path to {ALLOW_FILE}."])
            continue

        # 1) Upstream copyright notice removed or replaced (any holder; year bumps ignored)
        # A notice counts as kept if its text still appears in some added line, so
        # "© 2020 Dortania" -> "© 2020 Dortania · fork © 2026 Albert" is fine.
        added_n = [norm(l) for l in f["add"]]
        removed_n = [norm(l) for l in f["rem"]]
        lost = [l for l in rem_cr if not any(core(l) in a for a in added_n)]
        new = [l for l in add_cr if not any(core(l) in r for r in removed_n)]
        if lost:
            add("violation", path,
                f"Upstream copyright notice {'replaced' if new else 'removed'}",
                [f"- {show(l)}" for l in lost] + [f"+ {show(l)}" for l in new], lost=lost)
        elif new:
            add("info", path, "Additional copyright added (upstream notice kept)",
                [f"+ {show(l)}" for l in new])

        # 2) SPDX identifier changed or removed
        rem_ids = Counter(m.group(1) for l in f["rem"] if (m := SPDX_RE.search(l)))
        add_ids = Counter(m.group(1) for l in f["add"] if (m := SPDX_RE.search(l)))
        if rem_ids - add_ids:
            add("violation", path, "SPDX license identifier changed or removed",
                [f"- {i}" for i in rem_ids - add_ids] + [f"+ {i}" for i in add_ids - rem_ids])

        # 3) License text itself changed (year bumps are ignored)
        if is_license:
            body = lambda ls: [l for l in ls if l.strip() and not COPYRIGHT_RE.search(l)]
            rem_n = Counter(norm(l) for l in body(f["rem"]))
            add_n = Counter(norm(l) for l in body(f["add"]))
            gone = [l for l in body(f["rem"]) if (rem_n - add_n)[norm(l)]]
            if gone:
                add("violation", path, "License text removed or altered",
                    [f"- {show(l)}" for l in gone[:15]] + (["  …"] if len(gone) > 15 else []), lost=gone)
            elif add_n - rem_n:
                add("info", path, "Lines added to license file",
                    [f"+ {show(l)}" for l in f["add"] if l.strip()][:15])


    # 4) Known copyrighted artwork anywhere in the audited tree
    scan_artwork(re.split(r"\.\.\.?", DIFF_RANGE)[-1], add)

    # 5) Former project name / Dortania's app name anywhere in the audited tree
    scan_names(re.split(r"\.\.\.?", DIFF_RANGE)[-1], add)

    # 6) Links to Dortania's Discord server and Mykola Grymalyuk's video anywhere in the audited tree
    scan_discord(re.split(r"\.\.\.?", DIFF_RANGE)[-1], add)
    scan_upstream_video(re.split(r"\.\.\.?", DIFF_RANGE)[-1], add)

    # 7) Statements in Dortania's name and "our community" claims anywhere in the audited tree
    scan_dortania_voice(re.split(r"\.\.\.?", DIFF_RANGE)[-1], add)

    v = [x for x in findings if x[0] == "violation"]
    w = [x for x in findings if x[0] == "warning"]
    i = [x for x in findings if x[0] == "info"]

    # One line per violation, so the workflow can tell which ones a PR adds vs. which are
    # already on the base branch (only PR-added violations may auto-close a fork PR).
    if os.environ.get("VIOLATIONS_LIST"):
        with open(os.environ["VIOLATIONS_LIST"], "w", encoding="utf-8") as fh:
            fh.write("".join(f"{title} — {path}\n" for _, path, title, _ in v))
    # Same keys as VIOLATIONS_LIST, plus the commits that introduced each violation, so the
    # workflow can @mention the people who made the change, and the details (lines, how to fix),
    # so the comment that closes a PR can say exactly what is wrong and where.
    if os.environ.get("BLAME_LIST"):
        with open(os.environ["BLAME_LIST"], "w", encoding="utf-8") as fh:
            json.dump([{"key": f"{title} — {path}", "path": path, "title": title, "details": details,
                        "commits": blame(path, details, removed.get((path, title), ()))}
                       for _, path, title, details in v], fh, ensure_ascii=False, indent=1)

    out = [MARKER, "## 🛡️ License Guard", ""]
    if not v and not w:
        out.append(f"✅ No changes found that would affect upstream copyright notices or license text (`{DIFF_RANGE}`), and no known copyrighted artwork.")
    else:
        out.append(f"Checked `{DIFF_RANGE}`: **{len(v)} violation(s)**, {len(w)} warning(s), {len(i)} info.")
    def section(items):
        res = []
        for _, path, title, details in items:
            res.append(f"**{title}** — `{path}`")
            if details:
                res += ["```diff", *details, "```"]
        return res

    for sev, emoji, items in (("Violations", "❌", v), ("Warnings", "⚠️", w)):
        if items:
            out += ["", f"### {emoji} {sev}", *section(items)]
    if i:
        # Info is your own additions next to kept notices and relocated files - collapsed, nothing to fix.
        out += ["", f"<details><summary>ℹ️ Info ({len(i)}): copyright lines you added next to kept "
                "upstream notices, relocated files - nothing to fix</summary>", "", *section(i), "", "</details>"]
    out += ["", "<details><summary>Why this matters</summary>", "",
            f"{HOLDER}'s code is under licenses that require keeping every existing copyright notice and "
            "the license text in redistributed source (e.g. BSD 3-Clause, clause 1). Adding your own "
            "copyright line *alongside* the existing ones is fine; replacing or removing them is not. "
            "Year bumps like `2020-2024` → `2020-2026` are ignored.", "",
            "Artwork such as Dortania's OpenCore Legacy Patcher icon or Apple's System Settings icon is "
            "not covered by the code license and must not be shipped or hotlinked; use your own artwork.", "",
            "The licence also forbids using the upstream name to endorse or promote the fork, so the app and "
            "its docs must not send users to Dortania's Discord server (OpenCore Patcher Paradise) for help "
            "with BridgePatcher; link this project's GitHub Discussions or Issues instead.",
            "", ("Nor may it speak in Dortania's name (\"Dortania does not condone piracy\", copied from Dortania's "
                 "docs) or call Dortania's community its own (\"our amazing community\" without a link to this "
                 "project's Discussions)."),
            "", "</details>"]

    report = "\n".join(out) + "\n"
    with open(REPORT, "w", encoding="utf-8") as fh:
        fh.write(report)
    print(report)
    for var, text in (("GITHUB_OUTPUT", f"violations={len(v)}\nwarnings={len(w)}\n"),
                      ("GITHUB_STEP_SUMMARY", report)):
        if os.environ.get(var):
            with open(os.environ[var], "a", encoding="utf-8") as fh:
                fh.write(text)


if __name__ == "__main__":
    main()
