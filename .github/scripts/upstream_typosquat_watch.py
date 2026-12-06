#!/usr/bin/env python3
"""Find websites and GitHub repositories that imitate an upstream project
(Dortania's OpenCore Legacy Patcher) and keep ONE public warning issue in this
repository up to date, so users know which ones to avoid.

Nothing is posted anywhere except this repository: neither the upstream
maintainers nor the owners of the listed sites or repositories are contacted.
Closing the warning issue pauses the workflow; reopening it resumes it. A warning issue that lists
nothing right now is closed by the workflow itself and reopened when something is listed again (see
lookalike_triage.write_tracker()); that doesn't pause it.
Forks are listed for their name only when they use BridgePatcher's former name; otherwise only when
they're malicious or deceptive: malware, a misleading README (malicious_forks.py) or a fake 404
(scan_fork_sites()), or with a warning when a release calls itself an official version that wasn't
out yet. Their own release numbering doesn't count otherwise (see scan_forks()). Those forks and
their websites are listed in a second issue (FORK_LABEL), since they aren't typosquats.
"""

import base64
import concurrent.futures as cf
import datetime
import functools
import html
import json
import os
import re
import sys
import time
import urllib.parse

UPSTREAM = os.environ["UPSTREAM_REPO"]
ISSUE_REPO = os.environ["ISSUE_REPO"]
# The shared helpers compare against ORIGINAL_REPO, which here is the upstream project.
os.environ["ORIGINAL_REPO"] = UPSTREAM

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lookalike_malware  # noqa: E402
import lookalike_triage as triage  # noqa: E402
import malicious_forks  # noqa: E402
import typosquat_sites as ts  # noqa: E402
from bridgepatcher_tracker import status_of  # noqa: E402
from typosquat_watch import (assess, cell_text, contains_name, fake_release, fake_version, get, looks_like,  # noqa: E402
                             non_affiliation_notice, paginate, post, readme_text, release_version, releases, request,
                             says_unofficial, shipped_version, summary, variants, version_jump, version_key)

DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"
# Triage run (lookalike_triage.py): apply maintainers' dismissals and regenerate the issues, no scan
TRIAGE_ONLY = os.environ.get("TRIAGE_ONLY", "false").lower() == "true"
REPO_NAMES = os.environ.get("REPO_NAMES", UPSTREAM.split("/")[1]).split()
ALLOW_OWNERS = {s.lower() for s in os.environ.get("ALLOWLIST_OWNERS", "").split()}
ALLOW_REPOS = {s.lower() for s in os.environ.get("ALLOWLIST_REPOS", "").split()}
# Former names of the project in ISSUE_REPO (e.g. OpenCore-Legacy-Patcher-T2). Repos that still
# carry one in their name are listed as lookalikes of upstream too, GitHub forks included.
FORMER_NAMES = os.environ.get("FORMER_NAMES", "").split()
# Repos named like upstream plus extra words (OpenCore-Legacy-Patcher-Download) are listed when
# their README sends people to downloads outside GitHub, they show impersonation signals, or
# the extra words pretend to be the real release (and they publish their own downloads).
# Plainly named derivatives with their own releases (OpenCore-Legacy-Patcher-NOSWAP) are not.
IMPERSONATION_WORDS = {w.lower() for w in os.environ.get(
    "IMPERSONATION_WORDS", "download downloads official latest release releases installer setup free "
    "crack cracked pkg dmg stable").split()}
# How long a newly registered lookalike domain without content keeps being re-checked
WATCH_DAYS = int(os.environ.get("WATCH_DAYS", "60"))
# Entries not seen for this long are dropped from the list entirely
FORGET_DAYS = int(os.environ.get("FORGET_DAYS", "365"))
# Entries that stay taken down (🔴: deleted, made private, blocked, domain gone, unreachable) for
# this many days in a row move to the "no longer imitating or reachable" section, and are listed
# again if they come back. The delay keeps a short outage from moving an entry.
TAKEDOWN_DAYS = int(os.environ.get("TAKEDOWN_DAYS", "1"))
# A branch whose last commit is at most this many days older than a release counts as what the release
# may have been built from (see built_from())
BUILD_DAYS = int(os.environ.get("BUILD_DAYS", "2"))
OFFICIAL_SOURCES = os.environ.get("OFFICIAL_SOURCES", "").strip()
PROJECT = os.environ.get("PROJECT_NAME", "OpenCore Legacy Patcher")
# GitHub users mentioned once, in a comment when the warning issue is first created
MENTIONS = [m if m.startswith("@") else "@" + m for m in os.environ.get("MENTIONS", "").split()]

# Spam repositories named after the project's abbreviation (oclp, oclpu, oclpy, ...) that are
# filled with unrelated gambling ads to rank in searches. A repo counts as spam when at least
# SPAM_MIN_FILES of its top-level file names contain one of SPAM_TERMS. The terms are specific
# Chinese gambling vocabulary on purpose: a plain "lottery" would also match honest projects.
SPAM_NAMES = [n.lower() for n in os.environ.get("SPAM_NAMES", "").split()]
SPAM_TERMS = [t for t in os.environ.get("SPAM_TERMS", "").split("|") if t.strip()]
SPAM_MIN_FILES = int(os.environ.get("SPAM_MIN_FILES", "10"))
SPAM_MAX_AGE_DAYS = int(os.environ.get("SPAM_MAX_AGE_DAYS", "365"))
# Sites the maintainers checked by hand that harm visitors without imitating the name (misleading
# articles, malicious ads). One per line: host | what it does | where it's documented
OTHER_SITES = [[c.strip() for c in line.split("|")] for line in os.environ.get("OTHER_SITES", "").splitlines()
               if line.strip() and not line.strip().startswith("#")]

LABEL = "upstream-typosquat"
MARKER = "<!-- upstream-typosquat-tracker -->"
STATE_RE = re.compile(r"<!-- state:([A-Za-z0-9+/=]*) -->")
TITLE = f"⚠️ Typosquatting: fake {PROJECT} websites and repositories"
# Forks (found in upstream's fork network, not by their name) get an issue of their own: a fork isn't
# a typosquat, it just has the name every fork gets, and only the malicious or misleading ones are listed.
# Both issues are rendered from the one state kept in the typosquatting issue.
FORK_LABEL = "upstream-lookalike-forks"
FORK_MARKER = "<!-- upstream-lookalike-tracker -->"
FORK_TITLE = f"⚠️ Lookalike forks of {PROJECT}: malicious or misleading copies"
TODAY = datetime.date.today()
# Download links in a README that lead here are fine (Apple and the official project)
README_OK_HOSTS = ("apple.com", "dortania.github.io")
# Abuse report forms for providers that prefer them over e-mail
ABUSE_FORMS = {"cloudflare": "https://abuse.cloudflare.com/",
               "github": "https://github.com/contact/report-abuse"}


def cell(text, limit=80):
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    return text.replace("|", "\\|").replace("`", "'") or "—"


# ------------------------------------------------------------- GitHub repos --

def readme_download_links(full):
    """Where the README's download links and buttons point, apart from the repo itself,
    the upstream project, this project and Apple (see typosquat_sites.readme_download_links())."""
    data = get(f"/repos/{full}/readme") or {}
    try:
        text = base64.b64decode(data.get("content", "")).decode("utf-8", "replace")
    except Exception:
        return []
    return ts.readme_download_links(text, full, {UPSTREAM, ISSUE_REPO}, README_OK_HOSTS)


@functools.cache
def original_readmes():
    """README texts a lookalike's README may be copied from: upstream's and this project's."""
    return tuple(readme_text(r) or "" for r in (UPSTREAM, ISSUE_REPO))


def disclaims(full, names):
    """The non-affiliation notice a repository's README has added (see non_affiliation_notice()), or ""."""
    return non_affiliation_notice(readme_text(full) or "", names, original_readmes())


# What a notice has to name to count: upstream (or BridgePatcher, for repos using its former name)
UPSTREAM_NAMES = ("dortania", "opencore legacy patcher", "opencore-legacy-patcher", "oclp")
FORMER_NAME_NAMES = ("bridgepatcher", "bridge patcher")


def impersonation_words(name):
    """Words in a repo name, beyond upstream's own name, that pretend to be the real release."""
    own = {w for n in REPO_NAMES for w in re.split(r"[-_. ]+", n.lower())}
    return sorted(set(re.split(r"[-_. ]+", name.lower())) & (IMPERSONATION_WORDS - own))


@functools.cache
def official_versions(repo):
    """Every version a project has published: (version key, how it's named, date) for each release
    and each tag without one (release candidates are sometimes only tagged), so a lookalike's
    release can be compared with what was officially out on the day it was published."""
    out = []
    for rel in paginate(f"/repos/{repo}/releases?per_page=100"):
        if isinstance(rel, dict) and not rel.get("draft"):
            key, text = release_version(rel)
            if key:
                out.append((key, text, (rel.get("published_at") or rel.get("created_at") or "")[:10]))
    known = {k for k, _, _ in out}
    for tag in paginate(f"/repos/{repo}/tags?per_page=100"):
        key = version_key(tag.get("name") or "")
        if not key or key in known:
            continue
        commit = get(f"/repos/{repo}/commits/{(tag.get('commit') or {}).get('sha', '')}") or {}
        date = (((commit.get("commit") or {}).get("committer") or {}).get("date") or "")[:10]
        if date:
            out.append((key, cell_text(tag["name"]), date))
            known.add(key)
    return tuple(out)


def built_from(full, rel, when):
    """The commits a lookalike's release may have been built from: its tag, the branch or commit it
    targets, and the last commit of each branch updated shortly before it was published (BUILD_DAYS).
    The branches matter because a workflow may build one branch and tag another, e.g. a build of a
    patch branch whose tag GitHub put on the default branch."""
    refs = [rel["tag_name"], rel.get("target_commitish") or ""]
    since = (datetime.date.fromisoformat(when) - datetime.timedelta(days=BUILD_DAYS)).isoformat()
    for branch in (get(f"/repos/{full}/branches?per_page=30") or [])[:30]:
        name = urllib.parse.quote(branch.get("name") or "", safe="")
        head = get(f"/repos/{full}/commits?sha={name}&since={since}T00:00:00Z&until={when}T23:59:59Z&per_page=1")
        if head:
            refs.append(head[0]["sha"])
    return list(dict.fromkeys(r for r in refs if r))


@functools.cache
def upstream_branches():
    """Upstream's branches, its default branch first. Upstream develops some versions on a branch of its
    own before they reach the default branch (macos-next, for example, said "3.0.0" too), so a fork's
    history is compared with all of them, not only with the default branch."""
    default = (get(f"/repos/{UPSTREAM}") or {}).get("default_branch") or "main"
    names = [b.get("name") for b in paginate(f"/repos/{UPSTREAM}/branches?per_page=100") if b.get("name")]
    return tuple(dict.fromkeys([default] + names))


def upstream_bases(full, ref):
    """Where a lookalike's history at ref meets upstream's: [(upstream branch, newest common commit)],
    one entry for each upstream branch the history shares commits with (see upstream_branches()). Forks
    share upstream's commits, so GitHub's compare finds them; for copies outside the fork network, the
    lookalike's newest commits are looked up in upstream one by one ([] when none is found)."""
    sha = (get(f"/repos/{full}/commits/{urllib.parse.quote(ref, safe='')}") or {}).get("sha")
    if not sha:
        return []
    out = []
    for branch in upstream_branches():
        cmp = get(f"/repos/{UPSTREAM}/compare/{urllib.parse.quote(branch, safe='')}...{sha}")
        base = ((cmp or {}).get("merge_base_commit") or {}).get("sha")
        if base and base not in {b for _, b in out}:
            out.append((branch, base))
    if out:
        return out
    for c in get(f"/repos/{full}/commits?sha={sha}&per_page=30") or []:
        if get(f"/repos/{UPSTREAM}/commits/{c['sha']}"):
            return [("", c["sha"])]
    return []


def upstream_development_version(full, rel, claim, when):
    """Does a lookalike's release only carry the version upstream's own code already had? Upstream sets
    the next version in constants.py long before releasing it (main and macos-next said "3.0.0" months
    before the first 3.0.0 release candidate), so a fork that builds upstream's code gets that version
    without claiming anything. That's the case when the code the release was built from (built_from())
    says the claimed version and so does upstream's code where the lookalike's history meets the history
    of one of upstream's branches (upstream_bases()): the version comes from upstream's commits, not
    from the version string alone. Returns (upstream branch, upstream commit), or ("", "")."""
    for ref in built_from(full, rel, when):
        if version_key(shipped_version(full, ref) or "") != claim:
            continue
        for branch, base in upstream_bases(full, ref):
            if version_key(shipped_version(UPSTREAM, base) or "") == claim:
                return branch, base
    return "", ""


def unreleased_version(full, limit=5, honest_ok=False):
    """Does one of a lookalike's latest releases claim a version that wasn't officially out on the day
    it was published, e.g. "3.0.0" from a development snapshot months before upstream's first 3.0.0
    release candidate? That passes an unfinished build off as an official release. Versions are
    compared with upstream's and this project's releases and tags (copies of BridgePatcher's own
    versions are the BridgePatcher watch's business). honest_ok: releases that say themselves they
    aren't official (says_unofficial()) don't count, nor releases that only carry the version upstream's
    own code already had (upstream_development_version()). Returns the reason or ""."""
    official, ours = official_versions(UPSTREAM), official_versions(ISSUE_REPO)
    if not official:
        return ""  # couldn't read the official versions: don't judge
    for rel in releases(full, limit):
        if honest_ok and says_unofficial(rel):
            continue  # e.g. "Release 3.0.0 - Experimental Fork": a fork's early build, labelled as one
        claim, text = release_version(rel)
        when = (rel.get("published_at") or rel.get("created_at") or "")[:10]
        if not claim or not when or any(k >= claim and d <= when for k, _, d in official):
            continue
        if any(k[:3] == claim[:3] and k >= claim and d <= when for k, _, d in ours):
            continue  # a version of BridgePatcher's own (a copy of it, see typosquat_watch.py)
        branch, base = upstream_development_version(full, rel, claim, when)
        if base:
            where = f" ({branch})" if branch else ""
            print(f"{full}: release {rel['tag_name']} carries the version of {UPSTREAM}@{base[:12]}{where}, not judged")
            continue
        before = [(k, t) for k, t, d in official if d <= when]
        latest = f"; the latest official version then was {max(before)[1]}" if before else ""
        same = sorted((d, k, t) for k, t, d in official if k[:3] == claim[:3])
        final = [(d, t) for d, k, t in same if k >= claim]
        if final:
            out = f"; {final[0][1]} only came out on {final[0][0]}"
        elif same:
            out = (f"; its first pre-release ({same[0][2]}) only came out on {same[0][0]}, and "
                   f"{text} still isn't released")
        else:
            out = f"; {UPSTREAM} hasn't released it to this day"
        return (f"its release `{cell_text(rel['tag_name'])}` ({when}) presents itself as version {text}, "
                f"which wasn't officially released then{latest}{out}")
    return ""


# Fields of a repository entry that make it malicious while they hold a reason (the last two only
# for forks: see scan_forks() and scan_fork_sites())
RELEASE_FIELDS = ("unreleased_version", "fake_version", "version_jump", "fake_release")
MALICIOUS_FIELDS = ("malware",) + RELEASE_FIELDS + ("misleading_readme", "fake_404")
# Fields of a fork's entry that list it with a warning (⚠️), not as malicious: what each is called
WARNINGS = {"unofficial_version": "calls a release an official version that wasn't out yet"}
WARNING_FIELDS = tuple(WARNINGS)


def is_malicious(entry):
    return any(entry.get(k) for k in MALICIOUS_FIELDS)


def is_warned(entry):
    return any(entry.get(k) for k in WARNING_FIELDS)


def entry_status(entry):
    """A repository's Status column: 🐛 malicious (status_of()), else ⚠️ for a fork's warning, else
    what the watch reports."""
    status = status_of(entry) or ""
    why = [label for field, label in WARNINGS.items() if entry.get(field)]
    if not why or is_malicious(entry) or status.startswith(("🔴", "✅")):
        return status
    rest = "" if status.startswith("🟢") or not status else f" · {status}"
    return f"⚠️ {'; '.join(why)}{rest}"


def malicious_releases(full, prior):
    """The reasons a lookalike's releases count as malicious (see bridgepatcher_tracker.MALICIOUS):
    an unreleased version passed off as official, another version than its code, a sudden version
    change, or an app that isn't the one the release shows. Empty strings clear an earlier reason."""
    faked, assets = ("", {}) if DRY_RUN else fake_release(full, (prior or {}).get("release_assets"))
    return {"unreleased_version": unreleased_version(full), "fake_version": fake_version(full),
            "version_jump": version_jump(full), "fake_release": faked, "release_assets": assets}


def malware(full, prior):
    """Malware scan of a listed repository's code and latest release (see lookalike_malware.py)."""
    if DRY_RUN:
        return {}
    reason, record = lookalike_malware.scan(full, releases(full, lookalike_malware.RELEASES),
                                            (prior or {}).get("malware_scan"))
    return {"malware": reason, "malware_scan": record}


def evaluate_repo(full, owner_sq, root, up_owner, extended=False, prior=None):
    """extended: the name only contains upstream's name (with extra words) instead of being
    upstream's name or a typo of it, so it takes stronger evidence to be listed.
    prior: the repository's entry from earlier runs (results of release checks are reused)."""
    repo = get(f"/repos/{full}")
    if not repo:
        return None
    source = (repo.get("source") or {}).get("full_name", "") if repo.get("fork") else ""
    # BridgePatcher's former name is never official any more, so a repo still using it is listed
    # whether it's a fork (of upstream or of anything else) or not. BridgePatcher's own forks aren't:
    # forks made before the rename keep the old name, and its watch lists the malicious ones.
    former = contains_name(repo.get("name", ""), FORMER_NAMES)
    if not former and source.lower() == root:
        return None  # a normal fork inside the upstream fork network (see scan_forks())
    if source.lower() == ISSUE_REPO.lower():
        return None  # a fork of this project (see typosquat_watch.py)
    reasons = []
    if former:
        reasons.append("uses BridgePatcher's former name (" + ", ".join(FORMER_NAMES) + ")"
                       + (f", fork of {source}" if source else ""))
    assets, asset_urls = set(), []
    for rel in get(f"/repos/{full}/releases?per_page=10") or []:
        for a in rel.get("assets", []):
            if ts.BIN_EXT.search(a["name"]):
                assets.add(a["name"])
                asset_urls.append(a.get("browser_download_url"))
    if assets:
        shown = ", ".join(sorted(assets)[:3]) + (" …" if len(assets) > 3 else "")
        reasons.append(f"publishes its own downloads ({shown})")
    ext = readme_download_links(full)
    if ext:
        reasons.append("README links to downloads on " + ", ".join(ext[:3]))
    suspicious, signals = assess(repo, owner_sq, up_owner)
    if not reasons and not suspicious:
        return None  # a harmless copy without its own downloads
    if extended and not (ext or suspicious or (assets and impersonation_words(repo["name"]))):
        return None  # a derivative under its own name (OpenCore-Legacy-Patcher-NOSWAP), not a fake
    if extended and assets and impersonation_words(repo["name"]):
        reasons.append("name presents it as the real release (" + ", ".join(impersonation_words(repo["name"])) + ")")
    if public_offline(full, asset_urls):
        return None  # hidden from the public: listed under "no longer reachable" until it's pruned
    bad = malicious_releases(full, prior) if assets else dict.fromkeys(MALICIOUS_FIELDS, "")
    bad.update(malware(full, prior))
    why = [bad[k] for k in MALICIOUS_FIELDS if bad.get(k)]
    # A README that now says clearly it isn't affiliated takes a repository off the list (like
    # renaming it does), unless it's malicious: it then moves to "No longer imitating or reachable"
    if not why and disclaims(full, FORMER_NAME_NAMES if former else UPSTREAM_NAMES):
        return None
    return {**bad,
            "reasons": cell("; ".join(why + reasons + signals), 400 if why else 160),
            "owner": gh_account(repo["owner"]["login"]),
            # Mentioned in the repository table (see to_mention()); organizations aren't,
            # since an organization's name doesn't notify anyone
            "login": repo["owner"]["login"] if repo["owner"].get("type") == "User" else "",
            "status": repo_status(repo)}


def fork_entry(full, why):
    """A repository entry for a malicious fork (why: its malicious fields and parent), or None if it's
    gone or hidden from the public."""
    repo = get(f"/repos/{full}")
    if not repo or public_offline(full):
        return None
    reasons = [why[k] for k in MALICIOUS_FIELDS + WARNING_FIELDS if why.get(k)]
    parent = why.get("parent") or (repo.get("parent") or {}).get("full_name") or UPSTREAM
    # Every field is set, so a reason from an earlier run (e.g. a release check forks no longer get)
    # doesn't stay in the issue's state when merge() updates the entry
    return {**dict.fromkeys(MALICIOUS_FIELDS + WARNING_FIELDS, ""), **why, "fork": True, "parent": parent,
            "reasons": cell("; ".join(reasons + [f"fork of {parent}"]), 400),
            "owner": gh_account(repo["owner"]["login"]),
            "login": repo["owner"]["login"] if repo["owner"].get("type") == "User" else "",
            "status": repo_status(repo)}


def fork_release_checks(full, _prior):
    """The one release check forks of upstream get (see scan_forks()): a release that calls itself an
    official version that wasn't out yet, without saying it's an experimental or unofficial build
    (a fork's labelled early build of the next version is fine). It lists the fork with a warning,
    not as malicious."""
    warning = unreleased_version(full, honest_ok=True)
    if warning and disclaims(full, UPSTREAM_NAMES):
        warning = ""  # its README says clearly that it's unofficial
    return {"unofficial_version": warning}


def scan_forks(known, found):
    """Malicious forks inside upstream's fork network (forks of forks too, see malicious_forks.py):
    malware, or a README that misleads; with a warning (WARNINGS) when a release calls itself an
    official version that wasn't out yet. known: the repository entries from earlier runs; found: what
    scan_repos() found (those aren't checked again). BridgePatcher's own forks are left to its watch
    (typosquat_watch.py).
    The other release checks (malicious_releases()) aren't used here: a fork publishing builds under its
    own version numbers ("3.0.0-rc.3+m.3", a tag for a side tool, an app version that differs from the
    tag) is what forks of upstream normally do, and GitHub shows every fork as "forked from" upstream.
    Those checks are for lookalikes found by name (evaluate_repo()). Calling a build an official version
    that doesn't exist yet (a plain "3.0.0" before upstream's first 3.0.0 release candidate) does
    mislead people, so that one is kept, as a warning, unless the release itself says it's an
    experimental, unofficial or pre-release build (says_unofficial())."""
    forks, complete = malicious_forks.scan(
        UPSTREAM, fork_release_checks, WARNING_FIELDS, official=(ISSUE_REPO,), ok_hosts=README_OK_HOSTS,
        skip={ISSUE_REPO.lower()}, prior=known.get, dry_run=DRY_RUN, recheck=WARNING_FIELDS)
    out = {}
    for full, why in sorted(forks.items()):
        if full in found or full.split("/")[0].lower() in ALLOW_OWNERS or full.lower() in ALLOW_REPOS:
            continue
        entry = fork_entry(full, why)
        if entry:
            out[full] = entry
    if not complete:  # forks the walk didn't reach stay listed as they were, without release reasons
        for r, e in known.items():
            # nor files that were only too big to scan (see lookalike_malware.reason_of())
            kept = {**e, **dict.fromkeys(RELEASE_FIELDS, ""),
                    "malware": lookalike_malware.reason_of({"reason": e.get("malware")})}
            if e.get("fork") and r not in out and r not in found and kept.get("unofficial_version"):
                kept.update(fork_release_checks(r, e))  # a warning is re-checked, so a false one goes
            if e.get("fork") and r not in out and r not in found and (is_malicious(kept) or is_warned(kept)):
                kept["reasons"] = cell("; ".join([kept[k] for k in MALICIOUS_FIELDS + WARNING_FIELDS if kept.get(k)]
                                                 + [f"fork of {kept.get('parent') or UPSTREAM}"]), 400)
                out[r] = kept
    return out


# ------------------------------------------------------- owner and status --

_accounts, _networks = {}, {}


def gh_account(login):
    """Who a repository / github.io site belongs to, e.g. 'GitHub user Gvnnar (Name), account since 2024-03'."""
    if login.lower() not in _accounts:
        u = get(f"/users/{login}")
        if not u:
            text = f"no GitHub account {login} exists any more (the name is free, anyone can register it)"
        else:
            kind = "organization" if u.get("type") == "Organization" else "user"
            name = (u.get("name") or "").strip()
            text = f"GitHub {kind} {u['login']}"
            if u.get("created_at"):
                text += f", account since {u['created_at'][:7]}"
            if name and name.lower() != u["login"].lower():
                text += f" (name: {cell(name, 50)})"
        _accounts[login.lower()] = cell(text, 140)
    return _accounts[login.lower()]


def repo_status(repo):
    if repo.get("disabled"):
        return "🔴 disabled by GitHub"
    if repo.get("archived"):
        return "🗄️ archived (read-only)"
    pushed = (repo.get("pushed_at") or "")[:10]
    return "🟢 active" + (f", last push {pushed}" if pushed else "")


_public = {}


def public_offline(full, asset_urls=()):
    """Why the repo is offline for visitors who aren't signed in, or "" if it isn't (or that
    couldn't be checked). The workflow's token still gets repositories that GitHub has hidden
    from the public (flagged or suspended owner, blocked repo) from the API, releases included,
    so the API alone would keep listing them as active."""
    if full.lower() not in _public:
        status, _, _ = ts.fetch(f"https://github.com/{full}", limit=0)
        if status == 404:
            reason = "🔴 offline (GitHub shows visitors \"not found\": owner flagged or suspended, or repo hidden)"
        elif status == 451:
            reason = "🔴 taken down (blocked by GitHub, e.g. DMCA)"
        elif status == 200 and asset_urls and all(
                ts.fetch(u, limit=0)[0] in (404, 410, 451) for u in [u for u in asset_urls if u][:3]):
            reason = "🔴 offline (its downloads can't be downloaded any more)"
        else:
            reason = ""  # reachable, or no clear answer (rate limit, network error): leave as is
        _public[full.lower()] = reason
    return _public[full.lower()]


def gone_repo_status(full):
    """Status of a repository this run didn't list, or None for a fork that's still online: a fork this
    run didn't list for its name or as malicious (e.g. one of BridgePatcher's forks, listed for its old
    name before) leaves the list."""
    status, data, _ = request("GET", f"/repos/{full}")
    if status == 451:
        return "🔴 taken down (blocked by GitHub, e.g. DMCA)"
    if status == 404:
        return "🔴 deleted (or made private)"
    if status < 300 and data:
        offline = public_offline(full)
        if data.get("fork") and not offline:
            return None
        return offline or (repo_status(data) + " · no longer matches (renamed, downloads removed, or its README "
                           "now says it isn't affiliated)")
    return "status unknown"


def _abuse_email(entities):
    """First e-mail of an entity with the abuse role, searching nested entities too."""
    for ent in entities or []:
        if "abuse" in ent.get("roles", []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "email" and item[3]:
                    return str(item[3]).strip()
        found = _abuse_email(ent.get("entities"))
        if found:
            return found
    return ""


def network_info(ip):
    """Hosting provider / network that an IP address belongs to and its abuse e-mail
    (RDAP, best effort)."""
    if ip not in _networks:
        name, abuse = "", ""
        try:
            data = ts.fetch_json(f"https://rdap.org/ip/{ip}")
            for ent in data.get("entities", []):
                if {"registrant", "administrative"} & set(ent.get("roles", [])):
                    for item in (ent.get("vcardArray") or [None, []])[1]:
                        if item and item[0] == "fn" and item[3]:
                            name = str(item[3])
                            break
                if name:
                    break
            name = name or data.get("name") or ""
            abuse = _abuse_email(data.get("entities"))
        except Exception:
            pass
        _networks[ip] = {"name": name.strip(), "abuse": abuse}
    return _networks[ip]


def network_owner(ip):
    return network_info(ip)["name"]


@functools.lru_cache(maxsize=None)
def domain_rdap(host):
    return ts.rdap(host)


def abuse_contact(name, email=""):
    """'Name (abuse@…)', plus the provider's report form when it has one."""
    form = next((url for key, url in ABUSE_FORMS.items() if key in (name or "").lower()), "")
    contacts = ", ".join(c for c in (email, form) if c)
    if not name:
        return contacts or "—"
    return f"{name} ({contacts})" if contacts else name


def report_info(host, ips=None):
    """Everything needed to report a site: its IP addresses, registrar and registration date,
    DNS provider and hosting network, each with its abuse contact (public RDAP data)."""
    ips = ips if ips is not None else ts.resolve(host)
    v4 = [i for i in ips if ":" not in i]
    v6 = [i for i in ips if ":" in i]
    shown = v4[:4] + v6[:2]
    info = {"ips": ", ".join(shown) + (" …" if len(ips) > len(shown) else "") or "none (no DNS)"}
    if host.endswith(".github.io"):
        info.update(registered="—", registrar="— (GitHub Pages)",
                    dns="GitHub", hosting=abuse_contact("GitHub"))
        info["dns"] = info["hosting"]
        return {k: cell(v, 200) for k, v in info.items()}
    platform = ts.platform_of(host)
    if platform:
        # The platform takes such pages down; the registrar of its own domain has nothing to do with it
        info.update(registered="—", registrar=f"— ({platform})", dns=platform,
                    hosting=f"{platform} (report the page there, e.g. its abuse or report form)")
        return {k: cell(v, 200) for k, v in info.items()}
    reg = domain_rdap(host)
    info["registered"] = reg.get("registered") or "—"
    info["registrar"] = abuse_contact(reg.get("registrar") or "", reg.get("abuse") or "")
    dns = "—"
    nameservers = reg.get("nameservers") or []
    if nameservers:
        # The provider is whoever the nameservers' domain belongs to (e.g. cloudflare.com);
        # their IP network can be someone else (a registrar's DNS hosted on Cloudflare)
        ns_domain = ".".join(nameservers[0].split(".")[-2:])
        brand = ns_domain.split(".")[0]
        ns_ips = ts.resolve(nameservers[0])
        ns_v4 = [i for i in ns_ips if ":" not in i] or ns_ips
        net = network_info(ns_v4[0]) if ns_v4 else {"name": "", "abuse": ""}
        if brand in re.sub(r"[^a-z0-9]", "", net["name"].lower()):
            provider = abuse_contact(net["name"], net["abuse"])
        elif brand in re.sub(r"[^a-z0-9]", "", (reg.get("registrar") or "").lower()):
            provider = info["registrar"]  # the registrar runs the DNS too
        else:
            provider = abuse_contact(ns_domain)
        dns = provider + " · NS " + ", ".join(nameservers[:2])
    info["dns"] = dns
    net = network_info((v4 or ips)[0]) if ips else {"name": "", "abuse": ""}
    info["hosting"] = abuse_contact(net["name"], net["abuse"])
    return {k: cell(v, 200) for k, v in info.items()}


def domain_registered(host):
    """True / False from the registry (RDAP), None if it couldn't be asked."""
    domain = ".".join(host.split(".")[-2:])
    try:
        ts.fetch_json(f"https://rdap.org/domain/{domain}")
        return True
    except ts.urllib.error.HTTPError as e:
        return False if e.code == 404 else None
    except Exception:
        return None


def site_owner(host, ips=None):
    """Who a website belongs to: the GitHub account for *.github.io, otherwise the registrant
    (when the registry shows it - usually it's hidden behind privacy protection), the registrar,
    the registration date and the hosting network."""
    if host.endswith(".github.io"):
        return gh_account(host[: -len(".github.io")].split(".")[-1])
    platform = ts.platform_of(host)
    if platform:
        return cell(f"{platform} account {host[: -len(platform) - 1]} (anyone can sign up there)", 160)
    reg = domain_rdap(host)
    parts = [f"registrant {reg['registrant']}" if reg.get("registrant") else
             ("owner hidden (privacy protection)" if reg else "no registration data")]
    if reg.get("registrar"):
        parts.append(f"via {reg['registrar']}")
    if reg.get("registered"):
        parts.append(f"registered {reg['registered']}")
    ips = ips if ips is not None else ts.resolve(host)
    v4 = [i for i in ips if ":" not in i] or ips
    net = network_owner(v4[0]) if v4 else ""
    if net:
        parts.append(f"hosted by {net}")
    return cell(", ".join(parts), 160)


FAKE_404 = "🟠 deployed behind a fake 404 (its own \"not found\" page)"


def split_key(key):
    """("host", "/path/") for a site entry; entries for a page on a shared host (a copycat
    repo's GitHub Pages site) are keyed host/path."""
    host, _, path = key.partition("/")
    return host, f"/{path}/" if path else "/"


def site_status(key):
    """Status of a site that isn't showing an imitating page right now."""
    host, path = split_key(key)
    if host.endswith(".github.io"):
        st, _, page = ts.fetch(f"https://{host}{path}", error_body=True)
        state = ts.watched_state(host, st, page)
        if state == "down":
            return "🔴 down (nothing published)"
        return FAKE_404 if state == "fake404" else "🟢 online, page changed"
    if ts.resolve(host):
        return "🟡 registered, but no imitating page right now (parked, empty or blocked)"
    reg = domain_registered(host)
    if reg is True:
        return "🟡 registered, not online (no DNS)"
    if reg is False:
        return "🔴 gone (domain no longer registered)"
    return "🔴 down (not reachable)"


def scan_repos(known):
    """known: the repository entries from earlier runs."""
    up_owner = UPSTREAM.split("/")[0]
    root = ((get(f"/repos/{UPSTREAM}") or {}).get("full_name") or UPSTREAM).lower()
    exact = {n.lower() for n in REPO_NAMES}
    candidates = {}
    for v in sorted({v for n in REPO_NAMES for v in variants(n)}):
        path = f"/search/repositories?q={urllib.parse.quote(v + ' in:name')}&per_page=100"
        items = paginate(path) if v in exact else ((request("GET", path)[1] or {}).get("items") or [])
        time.sleep(2.2)  # the search API allows 30 requests per minute
        for item in items:
            full, owner, name = item["full_name"], item["owner"]["login"], item["name"]
            if (owner.lower() == up_owner.lower() or owner.lower() in ALLOW_OWNERS
                    or full.lower() in ALLOW_REPOS):
                continue
            if (name.lower() in exact or any(looks_like(name, n) for n in REPO_NAMES)
                    or contains_name(name, FORMER_NAMES)):
                candidates[full] = (looks_like(owner, up_owner), False)
            elif contains_name(name, REPO_NAMES):  # upstream's name plus extra words
                candidates[full] = (looks_like(owner, up_owner), True)
    # The searches above leave forks out, but a fork still called by BridgePatcher's former name
    # (OpenCore-Legacy-Patcher-T2-Fork, a fork of upstream or of anything else) is listed too.
    # BridgePatcher's own forks aren't (see evaluate_repo()).
    former_items = []
    for n in FORMER_NAMES:
        former_items += paginate(f"/search/repositories?q={urllib.parse.quote(n + ' in:name fork:true')}&per_page=100")
        time.sleep(2.2)
    for item in former_items:
        full, owner, name = item["full_name"], item["owner"]["login"], item["name"]
        if (owner.lower() == up_owner.lower() or owner.lower() in ALLOW_OWNERS
                or full.lower() in ALLOW_REPOS or full.lower() == ISSUE_REPO.lower()):
            continue
        if contains_name(name, FORMER_NAMES):
            candidates[full] = (looks_like(owner, up_owner), False)
    print(f"{len(candidates)} repository candidates")
    found = {}
    for full, (owner_sq, extended) in sorted(candidates.items()):
        info = evaluate_repo(full, owner_sq, root, up_owner, extended, known.get(full))
        if info:
            found[full] = info
    return found


def spam_files(full):
    """Top-level file names of a repo that carry gambling spam terms."""
    listing = get(f"/repos/{full}/contents") or []
    names = [item.get("name", "") for item in listing if isinstance(item, dict)]
    return [n for n in names if any(t in n for t in SPAM_TERMS)]


def scan_spam(skip):
    """Spam repositories named after the project (see SPAM_NAMES)."""
    if not SPAM_NAMES or not SPAM_TERMS:
        return {}
    since = (TODAY - datetime.timedelta(days=SPAM_MAX_AGE_DAYS)).isoformat()
    found = {}
    for n in SPAM_NAMES:
        path = f"/search/repositories?q={urllib.parse.quote(f'{n} in:name fork:false created:>{since}')}&per_page=100"
        items = paginate(path)
        time.sleep(2.2)
        for item in items:
            full = item["full_name"]
            if full in skip or n not in re.sub(r"[^a-z0-9]", "", item["name"].lower()):
                continue
            hits = spam_files(full)
            if len(hits) < SPAM_MIN_FILES:
                continue
            found[full] = {
                "reasons": cell(f"gambling / lottery ads, nothing about {PROJECT}: {len(hits)} pages like "
                                f"'{hits[0][:40]}'", 160),
                "owner": gh_account(item["owner"]["login"]),
                "status": repo_status(item),
            }
    print(f"{len(found)} spam repositories")
    return found


def scan_other_sites(previous, copycats):
    """OTHER_SITES with their current status and report details, plus misleading articles found
    automatically (see typosquat_sites.find_articles): news sites, often machine-translated ones,
    presenting T2 support as news about the project. One entry per site with all its language
    editions; an edition of a hand-checked OTHER_SITES entry is added to that entry instead.
    Articles found before are re-checked even when today's news feeds don't list them."""
    out = {}
    extra = [(e["url"], e.get("headline", "")) for e in previous.values() if e.get("auto") and e.get("url")]
    articles = (ts.find_articles("", copycats, extra, malvertising=True, false_claims=True)
                if ts.NEWS_QUERIES or ts.NEWS_SITES else [])
    manual_families = {ts.site_family((row + [""])[0].lower()): (row + [""])[0].lower() for row in OTHER_SITES}
    also = {}
    for a in articles:
        hosts = [a["host"]] + [h for h, _u, _t in a["editions"]]
        if a["family"] in manual_families:
            also[manual_families[a["family"]]] = [h for h in hosts if h != manual_families[a["family"]]]
            continue
        editions = f" Also in {len(hosts) - 1} other language edition(s): " + ", ".join(hosts[1:]) + "." \
            if len(hosts) > 1 else ""
        dl = [h for h in a["download_hosts"] if h.lower() != a["host"]]
        mal = (f" Its pages load ad networks that malicious ads (fake payment pages, phishing, browser "
               f"hijackers) often come through: {', '.join(a['malvertising'])}." if a.get("malvertising") else "")
        if a.get("kind") == "malvertising":
            lead = f"Article about {PROJECT}, “{a['title']}”, on a site with risky ads.{mal}"
        elif a.get("kind") == "false-claim":
            lead = f"Article that {a['false_claim']}: “{a['title'] or a['claim'][:140]}”.{mal}"
        else:
            lead = (f"Article that presents T2 Mac support as news about {PROJECT} (it comes from an "
                    f"unofficial fork): “{a['title']}”.{mal}")
        out[a["family"]] = {
            "what": cell(f"{lead}{editions}"
                         + (f" Links to copycat repos: {', '.join(a['copycat_links'])}." if a["copycat_links"] else "")
                         + (f" Download links point to: {', '.join(dl)}." if dl else ""), 400),
            "doc": "found automatically",
            "status": "🟢 online", "owner": site_owner(a["host"]), "report": report_info(a["host"]),
            "auto": True, "url": a["url"], "headline": a["title"],
            "first_seen": (previous.get(a["family"]) or {}).get("first_seen", TODAY.isoformat()),
        }
    for row in OTHER_SITES:
        host, what, doc = (row + ["", "", ""])[:3]
        host = host.lower()
        if not host:
            continue
        st, _, page = ts.fetch(f"https://{host}/")
        online = bool(st and st < 400) or bool(page)
        if not online:
            ts.confirm_down(host)
        if also.get(host):
            what = what.rstrip() + ("" if what.rstrip().endswith((".", "!", "?")) else ".")
            what += " The same article is also on: " + ", ".join(also[host]) + "."
        out[host] = {"what": cell(what, 400), "doc": cell(doc, 120),
                     "status": "🟢 online" if online else f"🔴 down ({st or 'no response'})",
                     "owner": site_owner(host), "report": report_info(host)}
    return out


# ----------------------------------------------------------------- websites --

def scan_sites(watch):
    targets = {h: "/" for h in ts.domain_candidates(ts.KEYWORDS)}
    for h in ts.former_name_pages():
        targets.setdefault(h, "/")
    for kw in ts.CT_KEYWORDS:
        for h in ts.ct_hosts(kw):
            targets.setdefault(h, "/")
    if ts.NRD_KEYWORDS:
        for d in ts.nrd_domains(ts.NRD_DAYS):
            if ts.nrd_match(d):
                watch.setdefault(d, TODAY.isoformat())
    cutoff = (TODAY - datetime.timedelta(days=WATCH_DAYS)).isoformat()
    for h, since in list(watch.items()):
        if since < cutoff:
            del watch[h]
        else:
            targets.setdefault(h, "/")
    targets = {h: p for h, p in targets.items() if not ts.allowed(h, "")}
    print(f"{len(targets)} hostnames to check")
    with cf.ThreadPoolExecutor(max_workers=48) as ex:
        results = [r for r in ex.map(lambda hp: ts.inspect(*hp), targets.items()) if r]
    searched = {h: u for h, u in search_candidates().items() if h not in {r["host"] for r in results}}
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        hits = ex.map(lambda hu: ts.inspect(hu[0], urllib.parse.urlsplit(hu[1]).path or "/"), searched.items())
        # A page found by search only counts if it also offers downloads (a guide doesn't)
        results += [r for r in hits if r and r["download_hosts"]]
    found = {}
    for r in results:
        found[r["host"]] = {
            "title": cell(html.unescape(r["title"])),
            "downloads": cell(", ".join(r["download_hosts"]) or "no download links", 60),
            "status": "🟢 online" + (f" (HTTP {r['status']})" if r.get("status") not in (None, 200) else ""),
            "ips": r.get("ips") or [],
        }
        watch.pop(r["host"], None)  # it has content now, so it's listed normally
    # BridgePatcher's former official addresses no longer belong to it, so they're listed as soon
    # as anything is published there again. While nothing is (404 or no response) they're left
    # out instead of being shown as a 🔴 entry.
    for h in ts.FORMER_HOSTS:
        if h not in found:
            st, _, page = ts.fetch(f"https://{h}/", error_body=True)
            state = ts.watched_state(h, st, page)
            if state == "down":
                print(f"Former address {h} is down ({st or 'no response'}); not listed")
                continue
            found[h] = {"title": "—", "downloads": "—",
                        "status": FAKE_404 if state == "fake404" else
                        "🟢 online" + (f" (HTTP {st})" if st != 200 else ""),
                        "ips": ts.resolve(h) or []}
        found[h]["title"] = cell("former BridgePatcher address, no longer official · " + found[h]["title"])
    with cf.ThreadPoolExecutor(max_workers=4) as ex:  # RDAP servers rate-limit bursts
        owners = dict(zip(found, ex.map(lambda h: site_owner(h, found[h]["ips"] or None), found)))
        status = dict(zip(found, ex.map(lambda h: found[h]["status"] or site_status(h), found)))
        reports = dict(zip(found, ex.map(lambda h: report_info(h, found[h]["ips"] or None), found)))
    for h, info in found.items():
        info.pop("ips", None)
        info["owner"], info["status"], info["report"] = owners[h], status[h], reports[h]
    return found


def scan_copycat_sites(found_repos):
    """Websites of the listed repositories (their homepage link or GitHub Pages site) and
    KNOWN_SITES, keyed host/path. Listed while they serve a page, including one hidden behind a
    fake 404 (the owner's own "not found" page); left out while nothing is published there."""
    repos = {}
    for full in found_repos:
        data = get(f"/repos/{full}")
        if data:
            repos[full.lower()] = data
    sites = {hp: v for hp, v in ts.copycat_sites(repos, "").items()}
    for address in ts.KNOWN_SITES:
        hp = ts.split_address(address)
        if hp[0] and (hp[0], hp[1].lower()) not in {(h, p.lower()) for h, p in sites}:
            sites[hp] = (None, True)
    print(f"{len(sites)} websites of listed repositories and known sites to check")
    found = {}
    for (host, path), (repo, own_pages) in sorted(sites.items()):
        if ts.allowed(host, ""):
            continue
        r = ts.inspect_watched(host, path, ts.COPYCAT_MARK, repo=repo, need_marker=not own_pages)
        if not r:
            continue
        key = f"{host}{path.rstrip('/')}"
        title = html.unescape(r["title"]) or "—"
        if r.get("fake404"):
            title = f"fake 404 page, HTTP {r['status']} ({title})"
        if repo:
            title = f"{title} · site of `{repo}`"
        found[key] = {
            "title": cell(title, 140),
            "downloads": cell(", ".join(r["download_hosts"]) or "no download links", 60),
            "status": FAKE_404 if r.get("fake404") else
            "🟢 online" + (f" (HTTP {r['status']})" if r.get("status") not in (None, 200) else ""),
            "owner": site_owner(host, r.get("ips") or None),
            "report": report_info(host, r.get("ips") or None),
        }
    return found


# The "not found" page of the documentation's own site generator (VuePress, as on the official site):
# a fork's copy of the docs built for another address shows it. That's a broken build, not a fake 404.
STOCK_DOCS_404 = re.compile(r"""<meta\s+name=["']generator["']\s+content=["']VuePress|Take me home""", re.IGNORECASE)


def scan_fork_sites(found_repos, skip):
    """Websites published from forks: of upstream, of this project and of every listed repo, and
    their forks. A fork with GitHub Pages on, or with a homepage of its own (not its parent's), is checked.
    Like forks themselves, their sites are only listed when they deceive: when their download links
    lead to someone else (file hosts, unrelated domains, other GitHub accounts; see
    typosquat_sites.fork_downloads()), or when they serve a fake 404 (the owner's own "not found"
    page, not the docs' stock one), which also lists the fork as malicious. A mere copy of the docs,
    also on the owner's own domain or offering the owner's own builds, isn't listed.
    Returns (deceptive sites keyed host/path, keys of the harmless ones, {fork: why its site is a
    fake 404})."""
    roots = [UPSTREAM, ISSUE_REPO] + sorted(found_repos)
    ignore = ALLOW_OWNERS | {m.lstrip("@").lower() for m in MENTIONS} | {UPSTREAM.split("/")[0].lower()}
    # (repository, the root its network was reached from)
    candidates, todo, walked = {}, [(r, r) for r in roots], {r.lower() for r in roots}
    while todo:
        root, top = todo.pop(0)
        parent = get(f"/repos/{root}") or {}
        parent_home = (parent.get("homepage") or "").strip().rstrip("/").lower()
        for f in paginate(f"/repos/{root}/forks?per_page=100&sort=newest"):
            owner, name = f["owner"]["login"], f["name"]
            if f.get("forks_count") and f["full_name"].lower() not in walked:
                walked.add(f["full_name"].lower())
                todo.append((f["full_name"], top))
            if owner.lower() in ignore or f["full_name"].lower() in ALLOW_REPOS:
                continue
            home = (f.get("homepage") or "").strip()
            own_home = home and home.rstrip("/").lower() != parent_home
            if own_home:
                host, path = ts.split_address(home)
                if not host or ts.allowed(host, "") or host in ("github.com", "www.github.com"):
                    own_home = False
            if own_home:
                candidates.setdefault((host, path), (f["full_name"], root, top))
            if f.get("has_pages"):
                pages = f"{owner.lower()}.github.io"
                candidates.setdefault((pages, "/" if name.lower() == pages else f"/{name}/"), (f["full_name"], root, top))
    print(f"{len(candidates)} fork websites to check")
    sites, harmless, fake = {}, set(), {}
    for (host, path), (repo, root, top) in sorted(candidates.items()):
        key = f"{host}{path.rstrip('/')}"
        if key.lower() in skip:
            continue
        r = ts.inspect_watched(host, path, ts.COPYCAT_MARK, repo=repo, need_marker=True)
        own_domain = not host.endswith(".github.io")
        if not r:
            continue  # nothing published
        ours = top.lower() == ISSUE_REPO.lower()  # BridgePatcher's forks: its own watch lists their fake 404s
        if r.get("fake404") and not own_domain and (
                ours or STOCK_DOCS_404.search(ts.fetch(r["url"], error_body=True)[2])):
            continue  # a broken build of the docs on the fork's own Pages address, or BridgePatcher's
        if r.get("fake404") and not ours:
            fake.setdefault(repo, f"its site {key} serves its own 'not found' page (HTTP {r['status']}), "
                                  "so it can switch to real content at any moment")
        others, _own = ts.fork_downloads(r, repo, host)
        if not (others or r.get("fake404")):
            harmless.add(key)  # forks are only listed when deceptive
            continue
        title = html.unescape(r["title"]) or "—"
        sites[key] = {
            "downloads": cell(", ".join(r["download_hosts"]) or "no download links", 60),
            "owner": site_owner(host, r.get("ips") or None),
            "report": report_info(host, r.get("ips") or None),
            "title": cell(f"{title} · site of `{repo}`, a fork of `{root}`"
                          + (f"; downloads point to {', '.join(others)}" if others else ""), 160),
            "status": FAKE_404 if r.get("fake404") else "🟢 online",
            "fork": True,  # listed in the lookalike forks issue
        }
    return sites, harmless, fake


def search_candidates():
    """Web search hits (Brave Search API, optional) that could imitate the project: pages on
    hosting platforms under any account name (someone.itch.io/opencore-legacy-patcher) and
    hosts with the project's name in them. News sites, blogs and download portals that only
    write about the project aren't candidates: their address doesn't imitate it."""
    if not ts.SEARCH_QUERIES:
        return {}
    if not ts.BRAVE_KEY:
        print("::notice::No Brave Search API key set; web search for lookalike pages skipped.")
        return {}
    names = {re.sub(r"[^a-z0-9]", "", v) for kw in ts.KEYWORDS for v in ts.name_forms(kw)}
    names = {n for n in names if len(n) >= 6}  # "oclp" alone is too short to judge a hostname by
    urls = {}
    for query in ts.SEARCH_QUERIES:
        for url in ts.brave_search(query):
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            flat = re.sub(r"[^a-z0-9]", "", ts.unpuny(host))
            if not host or ts.allowed(host, "") or ts.host_in(host, ts.FARM_ALLOWLIST):
                continue
            if ts.platform_of(host) or any(n in flat for n in names):
                urls.setdefault(host, url)
        time.sleep(1.2)  # free plan: about one request per second
    print(f"{len(urls)} hosts from web search to check")
    return urls


def describe_parked(watch):
    """Newly registered lookalike domains that have no website yet."""
    hosts = sorted(watch)
    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        owners = list(ex.map(site_owner, hosts))
        status = list(ex.map(site_status, hosts))
        reports = list(ex.map(report_info, hosts))
    return {h: {"since": watch[h], "owner": o, "status": s, "report": r}
            for h, o, s, r in zip(hosts, owners, status, reports)}


def refresh_gone(state, seen):
    """Status of entries that were listed before but weren't found by this run (down, deleted, ...).
    `seen` holds what this run found: comparing last_seen with today's date isn't enough, because
    an earlier run on the same day has already stamped today's date on entries that are gone now."""
    gone_sites = [h for h in state["sites"] if h not in seen["sites"]]
    gone_repos = [r for r in state["repos"] if r not in seen["repos"]]
    gone_repos += [("spam", r) for r in state["spam"] if r not in seen["spam"]]
    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        for h, s in zip(gone_sites, ex.map(site_status, gone_sites)):
            state["sites"][h]["status"] = s
    for r in gone_repos:
        kind, r = r if isinstance(r, tuple) else ("repos", r)
        status = gone_repo_status(r)
        if status is None and kind == "repos":
            del state[kind][r]  # a fork with nothing malicious any more
        else:
            state[kind][r]["status"] = status or "🟢 online · no longer matches"


def taken_down(entry):
    return str(entry.get("status") or "").startswith("🔴")


def restore_handled(state, seen):
    """Entries moved to the handled section that this run found again go back to their list.
    Returns their keys."""
    back = []
    for key, entry in list(state["handled"].items()):
        kind = entry.get("kind", "repos")
        if key in seen.get(kind, ()):
            entry = dict(state["handled"].pop(key))
            for k in ("kind", "handled_since", "down_since"):
                entry.pop(k, None)
            state[kind][key] = entry
            back.append(key)
    return back


def prune_taken_down(state, seen):
    """Move entries that have been taken down for TAKEDOWN_DAYS in a row to the handled section
    (restore_handled() lists them again if they come back). Former official addresses are removed
    as soon as nothing is published there any more; they come back (with a new-entry comment)
    once something is."""
    today = TODAY.isoformat()
    cutoff = (TODAY - datetime.timedelta(days=TAKEDOWN_DAYS)).isoformat()
    removed = []
    for key in [k for k in state["sites"] if k in ts.FORMER_HOSTS]:
        if key not in seen["sites"]:
            del state["sites"][key]
            removed.append(key)
    for kind in ("sites", "repos", "spam"):
        store = state[kind]
        for key, entry in list(store.items()):
            if key in seen[kind] or not taken_down(entry):
                entry.pop("down_since", None)  # back online, or not fully gone: start over
                continue
            if entry.setdefault("down_since", today) <= cutoff:
                state["handled"][key] = dict(store.pop(key), kind=kind, handled_since=today)
                removed.append(key)
    forget = (TODAY - datetime.timedelta(days=FORGET_DAYS)).isoformat()
    for key in [k for k, e in state["handled"].items() if e.get("last_seen", "") < forget]:
        del state["handled"][key]
    # Watched new domains whose registration has lapsed won't come back as the same site
    for host, entry in list(state["parked"].items()):
        if str(entry.get("status") or "").startswith("🔴 gone"):
            state["parked"].pop(host)
            state["watch"].pop(host, None)
            removed.append(host)
    return removed


# ------------------------------------------------------------ tracker issue --

def load_state(body):
    m = STATE_RE.search(body or "")
    if not m:
        return {"sites": {}, "repos": {}, "spam": {}, "watch": {}, "parked": {}, "handled": {}, "dismissed": {}}
    state = json.loads(base64.b64decode(m.group(1)))
    for k in ("sites", "repos", "spam", "watch", "parked", "handled", "dismissed"):
        state.setdefault(k, {})
    return state


def apply_dismissals(state, issues):
    """Entries maintainers dismissed (see lookalike_triage.py): /dismiss in one of the issues (/undismiss
    lists it again), or a false-positive / allowlisted label on an issue disputing it (removing the label
    lists it again). Dismissed entries leave the lists and are never listed again; they're shown under
    *Dismissed*. Rebuilt on every run from the comments and labels, so a dismissal made while a scan was
    running isn't lost. Returns what labels dismissed: {issue number: [names]}."""
    old = state.get("dismissed") or {}

    def find(key):
        for kind in ("sites", "repos", "spam", "other", "handled"):
            for k, e in state[kind].items():
                if k.lower() == key:
                    return (e.get("kind", "repos") if kind == "handled" else kind), k, e
        return None

    new = {}

    def dismiss(key, reason, by, on, via=""):
        hit, prev = find(key), old.get(key) or {}
        kind, name, e = hit or (prev.get("kind", "repos"), prev.get("name") or key, {})
        new[key] = {"name": name, "kind": kind, "fork": bool(e.get("fork") or prev.get("fork")),
                    "reason": cell(reason or "dismissed", 200), "by": by, "on": on, **({"via": via} if via else {})}

    for verb, key, reason, by, on in triage.commands(paginate, ISSUE_REPO, issues):
        if verb == "dismiss":
            dismiss(key, reason, by, on)
        else:
            new.pop(key, None)
    by_label = {}
    for issue, names in triage.labelled(paginate, ISSUE_REPO, (LABEL, FORK_LABEL)):
        for key in sorted(names):
            hit = find(key)
            if key in new or not (hit or old.get(key, {}).get("via")):
                continue  # dismissed already, or not one of this tracker's entries
            dismiss(key, f"false positive (#{issue['number']})", "label",
                    (issue.get("closed_at") or issue.get("updated_at") or "")[:10], f"#{issue['number']}")
            if hit:
                by_label.setdefault(issue["number"], []).append(new[key]["name"])
    state["dismissed"] = new
    for kind in ("sites", "repos", "spam", "other", "handled"):
        for k in [k for k in state.get(kind) or {} if k.lower() in new]:
            del state[kind][k]
    return by_label


def undismissed(state, found):
    """found without the entries maintainers dismissed."""
    return {k: v for k, v in found.items() if k.lower() not in state.get("dismissed", {})}


def dismissed_section(state, forks):
    gone = {d["name"]: d for d in (state.get("dismissed") or {}).values() if bool(d.get("fork")) == forks}
    if not gone:
        return []
    out = ["", f"<details><summary>Dismissed by maintainers ({len(gone)})</summary>", "",
           "| Name | Why | By | Since |", "|---|---|---|---|"]
    out += [f"| `{n}` | {d.get('reason', '—')} | {d.get('by', '—')} | {d.get('on', '—')} |" for n, d in sorted(gone.items())]
    return out + ["", "</details>"]


TRIAGE_NOTE = ("**Disputes:** if an entry is wrong, leave a comment or open an issue naming it. Maintainers comment "
               "`/dismiss <name> <reason>` here (or `/undismiss <name>`), or label the dispute issue `false-positive` "
               "or `allowlisted`: the entry leaves the list right away and isn't listed again. A repository that "
               "renames away from the name, or adds a clear notice to its README that it isn't affiliated with "
               f"{PROJECT}, leaves the list on the next scan unless it's malicious.")


def merge(store, found):
    new = []
    for key, info in found.items():
        entry = store.setdefault(key, {"first_seen": TODAY.isoformat()})
        if len(entry) == 1:
            new.append(key)
        entry.update(info, last_seen=TODAY.isoformat())
    forget = (TODAY - datetime.timedelta(days=FORGET_DAYS)).isoformat()
    for key in [k for k, e in store.items() if e.get("last_seen", "") < forget]:
        del store[key]
    return new


def mentioned(state, e):
    """" (by @login)" after a repository whose owner to_mention() picked: the mention sits in the
    table itself, like in the BridgePatcher tracker issue, instead of in a separate comment."""
    login = e.get("login") or ""
    return f" (by @{login})" if LOGIN_RE.fullmatch(login) and login.lower() in state.get("mentioned", {}) else ""


def listings(state, seen, forks):
    """(sites, repos, gone sites, gone repos) of one issue: forks and their websites (forks=True), or
    everything else. Taken down (🔴) less than TAKEDOWN_DAYS ago: still listed, with its status."""
    mine = lambda e: bool(e.get("fork")) == forks
    listed = lambda kind, k, e: k in seen[kind] or taken_down(e)
    sites = {h: e for h, e in state["sites"].items() if mine(e) and listed("sites", h, e)}
    repos = {r: e for r, e in state["repos"].items() if mine(e) and listed("repos", r, e)}
    gone_sites = {h: e for h, e in state["sites"].items() if mine(e) and h not in sites}
    gone_repos = {r: e for r, e in state["repos"].items() if mine(e) and r not in repos}
    gone_repos.update({k: e for k, e in (state.get("handled") or {}).items() if mine(e)})
    return sites, repos, gone_sites, gone_repos


def listed_spam(state, seen):
    """The spam repositories the typosquatting issue lists (taken down less than TAKEDOWN_DAYS ago included)."""
    return {r: e for r, e in state["spam"].items() if r in seen["spam"] or taken_down(e)}


def is_empty(state, seen, forks=False):
    """Does the typosquatting issue, or with forks the lookalike forks issue, list nothing right now
    (entries no longer imitating or reachable, and dismissed ones, don't count)? Then the workflow
    closes it until something is listed again (see lookalike_triage.write_tracker())."""
    sites, repos, _, _ = listings(state, seen, forks)
    if forks:
        return not (sites or repos)
    return not (sites or repos or listed_spam(state, seen) or state.get("parked") or state.get("other"))


def issue_link(number, label):
    return f"#{number}" if number else f"the issue labelled `{label}`"


def gone_section(gone_sites, gone_repos):
    if not (gone_sites or gone_repos):
        return []
    out = ["", f"<details><summary>No longer imitating or reachable ({len(gone_sites) + len(gone_repos)})"
           "</summary>", "", "| Name | Status now | Belonged to | Last seen |", "|---|---|---|---|"]
    out += [f"| `{k}` | {e.get('status', '—')} | {e.get('owner', '—')} | {e['last_seen']} |"
            for k, e in sorted({**gone_sites, **gone_repos}.items())]
    return out + ["", "</details>"]


def render(state, seen, forks_issue=None):
    """The typosquatting issue: everything found by its name (forks are in render_forks()). It also
    keeps the state of both issues."""
    sites, repos, gone_sites, gone_repos = listings(state, seen, forks=False)
    spam = listed_spam(state, seen)
    gone_repos.update({r: e for r, e in state["spam"].items() if r not in spam})
    other = state.get("other") or {}
    out = [
        f"The websites and GitHub repositories below use names that imitate **{PROJECT}** (typosquatting). "
        "They are **not** run by its developers or by this project. Please don't download anything "
        "from them: lookalike download pages are a common way to spread malware.",
        "",
        (f"Forks of {PROJECT} aren't typosquats: they have the name every fork gets. The few that are malicious "
         f"or misleading are listed in {issue_link(forks_issue, FORK_LABEL)}."),
        "",
        "**Official sources**",
        OFFICIAL_SOURCES or f"- https://github.com/{UPSTREAM}",
        "",
        "This list is updated automatically twice a day. **Subscribe** to this issue to be notified when "
        "new entries are found. If an entry is wrong, or you've found one that's missing, leave a comment.",
        "",
        f"### Websites ({len(sites)})",
    ]
    if sites:
        out += ["| Site | Status | Belongs to | Page title | Download links point to | First seen | Last seen |",
                "|---|---|---|---|---|---|---|"]
        out += [f"| `{h}` | {e.get('status', '—')} | {e.get('owner', '—')} | {e['title']} | {e['downloads']} "
                f"| {e['first_seen']} | {e['last_seen']} |" for h, e in sorted(sites.items())]
        if any(e.get("status") == FAKE_404 for e in sites.values()):
            out += ["", "🟠 *Fake 404*: the address shows the owner's own \"not found\" page instead of the host's "
                    "standard one. A site is deployed there, passes for offline, and can switch to real content "
                    "at any moment."]
    else:
        out.append("None found right now.")
    parked = state.get("parked") or {}
    if parked:
        out += ["", f"### Registered lookalike domains without a website yet ({len(parked)})",
                "Newly registered names that imitate the project but don't show a page (yet). "
                "They're listed so you recognise them if they go live.", "",
                "| Domain | Status | Belongs to | Noticed |", "|---|---|---|---|"]
        out += [f"| `{h}` | {e['status']} | {e['owner']} | {e['since']} |" for h, e in sorted(parked.items())]
    if other:
        out += ["", f"### Other sites to avoid ({len(other)})",
                "These don't imitate the name, but they mislead visitors about "
                f"{PROJECT} or expose them to malicious ads (checked by the maintainers, or found automatically: "
                "articles presenting an unofficial fork's T2 support as the project's, claiming support it doesn't "
                "have such as macOS 27 or Apple silicon Macs, or loading ad networks malicious ads come through).", "",
                "| Site | Status | Belongs to | What we found | Details |", "|---|---|---|---|---|"]
        out += [f"| `{h}` | {e['status']} | {e['owner']} | {e['what']} | {e['doc']} |" for h, e in sorted(other.items())]
    to_report = {h: e["report"] for h, e in {**sites, **parked, **other}.items() if e.get("report")}
    if to_report:
        out += ["", "<details><summary>Where to report these sites (IP addresses, registrar, DNS, hosting)"
                "</summary>", "",
                "Abuse contacts come from public RDAP records. The registrar can suspend the domain, the DNS "
                "and hosting providers can stop serving it. Include the address and why it's a fake "
                "(e.g. a link to this issue).", "",
                "| Site | IP addresses | Registered | Registrar (abuse contact) | DNS provider (abuse contact) "
                "| Hosting (abuse contact) |", "|---|---|---|---|---|---|"]
        out += [f"| `{h}` | {r['ips']} | {r['registered']} | {r['registrar']} | {r['dns']} | {r['hosting']} |"
                for h, r in sorted(to_report.items())]
        out += ["", "</details>"]
    out += ["", f"### GitHub repositories ({len(repos)})"]
    if repos:
        out += ["| Repository | Status | Belongs to | Why it's listed | First seen | Last seen |",
                "|---|---|---|---|---|---|"]
        out += [f"| `{r}`{mentioned(state, e)} | {entry_status(e) or '—'} | {e.get('owner', '—')} | {e['reasons']} "
                f"| {e['first_seen']} | {e['last_seen']} |" for r, e in sorted(repos.items())]
        if any(is_malicious(e) for e in repos.values()):
            out += ["", ("🐛 *Malicious*: malware was found in its code or latest release, or its releases hide "
                         f"what they really are: they pass off an unreleased development snapshot as an official {PROJECT} "
                         "version, claim another version than their code, change version suddenly, or ship another app "
                         "than the release shows. Don't install them.")]
        if any(mentioned(state, e) for e in repos.values()):
            out += ["", f"If you were mentioned: your repository's name imitates {PROJECT}, so it's listed here "
                    "to keep visitors from mistaking it for the official one. A listing isn't an accusation. "
                    "If that's not what you intended, renaming the repository or adding a clear notice to its "
                    f"README that it isn't affiliated with {PROJECT} takes it off the list."]
            if any(mentioned(state, e) and is_malicious(e) for e in repos.values()):
                out += ["", ("If your repository is marked 🐛 malicious: please delete it. It contains malware, or its "
                             f"releases present themselves as something they aren't, which puts people installing {PROJECT} at risk. "
                             "Renaming it doesn't change that.")]
    else:
        out.append("None found right now.")
    if spam:
        out += ["", f"### Spam repositories using the name ({len(spam)})",
                "Named after the project's abbreviation but filled with unrelated gambling ads, to show up in "
                "searches for it. They don't offer the software. You can report them to GitHub at "
                "https://github.com/contact/report-abuse (reason: spam).", "",
                "| Repository | Status | Belongs to | What's in it | First seen | Last seen |",
                "|---|---|---|---|---|---|"]
        out += [f"| `{r}` | {e.get('status', '—')} | {e.get('owner', '—')} | {e['reasons']} | {e['first_seen']} "
                f"| {e['last_seen']} |" for r, e in sorted(spam.items())]
    out += gone_section(gone_sites, gone_repos)
    out += dismissed_section(state, forks=False)
    out += [
        "",
        TRIAGE_NOTE,
        "",
        "<sub>Found with automated checks: lookalike domain names (typos, reordered words, added words "
        "like \"download\"), addresses on hosting platforms, certificate-transparency logs, newly registered "
        f"domains{', web search' if ts.BRAVE_KEY else ''} and GitHub search. **Belongs to** shows the GitHub account, or for domains the "
        "registrant (often hidden by privacy protection), registrar and hosting network from public RDAP data. "
        "**Status** is checked on every run; entries that stay taken down (🔴, e.g. deleted or made private) "
        f"for {TAKEDOWN_DAYS} day{'s' if TAKEDOWN_DAYS != 1 else ''} move to *No longer imitating or "
        "reachable* automatically, and are listed again if they come back. "
        "Repositories still using BridgePatcher's former name are always listed, forks included (BridgePatcher's "
        "own forks are listed in its tracker issue when malicious). Other repositories are only listed if they "
        "aren't forks and offer their own downloads or show other impersonation signals; forks of "
        f"{PROJECT} are in {issue_link(forks_issue, FORK_LABEL)}. Releases are compared "
        "with the official releases and tags and with their own code: one that claims a version that wasn't "
        "officially out when it was published, another version than its code, a sudden version change or "
        "another app than it shows is marked 🐛 malicious, and so is one whose code or latest release contains "
        "malware (ClamAV and this project's own malware checks). Otherwise a listing means the name "
        "imitates the project; it isn't proof that the content is malicious. Names are shown as code on "
        "purpose, so they aren't clickable.</sub>",
        "",
        MARKER,
        f"<!-- state:{base64.b64encode(json.dumps(state, separators=(',', ':')).encode()).decode()} -->",
    ]
    return "\n".join(out)


def render_forks(state, seen, typosquat_issue=None):
    """The lookalike forks issue: forks of upstream (forks of forks too) that are malicious or carry a
    warning, and the deceptive websites published from forks. Its state is kept in the typosquatting issue."""
    sites, repos, gone_sites, gone_repos = listings(state, seen, forks=True)
    out = [
        (f"The forks of **{PROJECT}** below (forks of forks too) and the websites published from forks are **not** "
         "run by its developers or by this project. Forking is how open source is meant to work and most forks are "
         "fine, so a fork is only listed here when something about it is malicious or misleading. These aren't "
         "typosquats: a fork has the name every fork gets, and publishing its own builds is normal. Sites and "
         f"repositories that imitate the name are listed in {issue_link(typosquat_issue, LABEL)}."),
        "",
        "**Official sources**",
        OFFICIAL_SOURCES or f"- https://github.com/{UPSTREAM}",
        "",
        ("This list is updated automatically twice a day. **Subscribe** to this issue to be notified when "
         "new entries are found. If an entry is wrong, leave a comment."),
        "",
        f"### Forks ({len(repos)})",
    ]
    if repos:
        out += ["| Repository | Status | Belongs to | Why it's listed | First seen | Last seen |",
                "|---|---|---|---|---|---|"]
        out += [f"| `{r}`{mentioned(state, e)} | {entry_status(e) or '—'} | {e.get('owner', '—')} | {e['reasons']} "
                f"| {e['first_seen']} | {e['last_seen']} |" for r, e in sorted(repos.items())]
        if any(is_malicious(e) for e in repos.values()):
            out += ["", ("🐛 *Malicious*: malware was found in its code or latest release, its README sends people "
                         "to downloads or makes false claims that the original's doesn't, or its website serves a "
                         "fake 404. Don't install them.")]
        if any(is_warned(e) and not is_malicious(e) for e in repos.values()):
            out += ["", (f"⚠️ *Unofficial version*: one of its releases presents itself as an official {PROJECT} "
                         "version that wasn't released yet when it was published, without saying it's an "
                         f"experimental or unofficial build. That build doesn't come from {PROJECT}'s developers. "
                         "This isn't marked malicious: forks may build and number their own versions, and a release "
                         "that says it's an experimental, unofficial or pre-release build isn't listed at all.")]
        if any(mentioned(state, e) for e in repos.values()):
            out += ["", ("If you were mentioned: your fork is listed for the reason in its row, not for its name or "
                         "for publishing your own builds. Once that's fixed (for example marking the release as a "
                         "pre-release, saying in it that it's an experimental build, or a clear notice in your README "
                         "that the fork is unofficial), it leaves the list on a later run. If the entry is wrong, "
                         "leave a comment.")]
    else:
        out.append("None found right now.")
    if sites:
        out += ["", f"### Websites published from forks ({len(sites)})",
                "| Site | Status | Belongs to | Page title | Download links point to | First seen | Last seen |",
                "|---|---|---|---|---|---|---|"]
        out += [f"| `{h}` | {e.get('status', '—')} | {e.get('owner', '—')} | {e['title']} | {e['downloads']} "
                f"| {e['first_seen']} | {e['last_seen']} |" for h, e in sorted(sites.items())]
        if any(e.get("status") == FAKE_404 for e in sites.values()):
            out += ["", ("🟠 *Fake 404*: the address shows the owner's own \"not found\" page instead of the "
                         "host's standard one. A site is deployed there, passes for offline, and can switch to real "
                         "content at any moment.")]
    out += gone_section(gone_sites, gone_repos)
    out += dismissed_section(state, forks=True)
    out += [
        "",
        TRIAGE_NOTE,
        "",
        (f"<sub>Found by walking the fork network of {UPSTREAM} (forks of forks too; BridgePatcher's own forks are "
         "left to its tracker issue). Forks with code or releases of their own are scanned for malware (ClamAV and "
         "this project's own malware checks), their README is compared with the original's, their latest releases "
         "with the official releases and tags, and websites published from forks are checked for download links to "
         "someone else and fake 404 pages. Names are shown as code on purpose, so they aren't clickable.</sub>"),
        "",
        FORK_MARKER,
    ]
    return "\n".join(out)


# The BridgePatcher tracker issue (bridgepatcher_tracker.py), in the same repository
BP_LABEL = "lookalike-tracker"
BP_MARKER = "<!-- bridgepatcher-tracker -->"
BP_STATE_RE = re.compile(r"<!-- tracker-state:([A-Za-z0-9+/=]*) -->")
# Owners of repositories listed before mentions existed (or while the BridgePatcher tracker issue
# couldn't be read) are mentioned too, at most this many per run, oldest listing first
MENTION_BACKLOG = int(os.environ.get("MENTION_BACKLOG", "5"))
LOGIN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}")


def bridgepatcher_mentions():
    """Lowercase logins already mentioned in the BridgePatcher tracker issue (the people behind
    the copies listed or handled there, and the owners of those repositories), so nobody is
    mentioned in both issues. None if the issue couldn't be read: then nobody is mentioned."""
    path = f"/repos/{ISSUE_REPO}/issues?labels={BP_LABEL}&state=all&per_page=100"
    status, _, _ = request("GET", path)
    if status >= 300:
        return None
    logins = set()
    for issue in paginate(path):
        body = issue.get("body") or ""
        if BP_MARKER not in body or "pull_request" in issue:
            continue
        logins |= {m.lower() for m in re.findall(r"@([A-Za-z0-9][A-Za-z0-9-]{0,38})", body)}
        m = BP_STATE_RE.search(body)
        try:
            bp = json.loads(base64.b64decode(m.group(1))) if m else {}
        except ValueError:
            return None
        entries = [e for k in ("repos", "sites", "articles") for e in (bp.get(k) or {}).values()]
        entries += [d.get("entry") or {} for d in (bp.get("dismissed") or {}).values()]
        keys = [key for section in ("repos", "dismissed") for key in (bp.get(section) or {})]
        logins |= {p.lower() for e in entries for p in e.get("people") or []}
        logins |= {k.split("/")[0].lower() for k in keys if "/" in k}
    return logins


def to_mention(state, new_repos, listed=()):
    """{repo: login} for the owners of new repositories, and of up to MENTION_BACKLOG repositories
    in listed (already on the list) whose owner was never mentioned, to mention once: user accounts only,
    never one mentioned before by this watch, in the BridgePatcher tracker issue, or a maintainer.
    Spam repositories and websites are never mentioned. Records the logins in state["mentioned"]."""
    done = state.setdefault("mentioned", {})
    backlog = sorted((r for r in listed if r not in new_repos and state["repos"].get(r, {}).get("login")
                      and state["repos"][r]["login"].lower() not in done),
                     key=lambda r: state["repos"][r].get("first_seen", ""))
    if not new_repos and not backlog:
        return {}
    skip = bridgepatcher_mentions()
    if skip is None:
        print("::notice::Couldn't read the BridgePatcher tracker issue, so nobody is mentioned this run.")
        return {}
    skip |= set(done) | {m.lstrip("@").lower() for m in MENTIONS} | ALLOW_OWNERS
    out, old = {}, 0
    for r in list(new_repos) + backlog:
        login = state["repos"][r].get("login") or ""
        if r not in new_repos:
            if old >= MENTION_BACKLOG:
                break
        if LOGIN_RE.fullmatch(login) and login.lower() not in skip:
            old += r not in new_repos
            out[r] = login
            skip.add(login.lower())
            done[login.lower()] = TODAY.isoformat()
    return out


def find_tracker(label=LABEL, marker=MARKER):
    path = f"/repos/{ISSUE_REPO}/issues?labels={label}&state=all&per_page=100"
    status, _, _ = request("GET", path)
    if status >= 300:
        # Don't mistake an API hiccup for "no warning issue yet" and open a duplicate
        raise SystemExit(f"Could not look up the warning issue (HTTP {status}); try again later.")
    for issue in paginate(path):
        if marker in (issue.get("body") or "") and "pull_request" not in issue:
            return issue
    return None


def pin(issue):
    q = "mutation($id: ID!) { pinIssue(input: {issueId: $id}) { issue { number } } }"
    status, data, _ = request("POST", "/graphql", {"query": q, "variables": {"id": issue["node_id"]}})
    if status >= 300 or (data or {}).get("errors"):
        print("::notice::Couldn't pin the warning issue; pin it by hand if you want it on top.")


def main():
    summary(f"## Lookalike scan for `{UPSTREAM}`, reported in `{ISSUE_REPO}`" + (" (dry run)" if DRY_RUN else ""))
    tracker = find_tracker()
    if triage.paused(tracker):
        summary(f"The warning issue #{tracker['number']} is closed, so the scan is paused. Reopen it to resume.")
        return
    state = load_state(tracker["body"] if tracker else "")
    forks_issue = find_tracker(FORK_LABEL, FORK_MARKER)
    by_label = apply_dismissals(state, [i for i in (tracker, forks_issue) if i])
    if TRIAGE_ONLY:
        return triage_only(state, tracker, forks_issue, by_label)

    found_sites, found_repos = scan_sites(state["watch"]), scan_repos(state["repos"])
    found_repos.update(scan_forks(state["repos"], found_repos))
    found_sites, found_repos = undismissed(state, found_sites), undismissed(state, found_repos)
    found_spam = undismissed(state, scan_spam(set(found_repos)))
    seen = {"sites": set(found_sites), "repos": set(found_repos), "spam": set(found_spam)}
    found_sites.update(undismissed(state, scan_copycat_sites(found_repos)))
    fork_sites, harmless, fake_404 = scan_fork_sites(found_repos, {k.lower() for k in found_sites})
    found_sites.update(undismissed(state, fork_sites))
    seen["sites"] = set(found_sites)
    for full, why in sorted(undismissed(state, fake_404).items()):  # forks whose site serves a fake 404 are malicious
        entry = found_repos.get(full) or fork_entry(full, {"parent": ""})
        if entry and not entry.get("fake_404"):
            entry["fake_404"] = why
            entry["reasons"] = cell(f"{why}; {entry['reasons']}", 400)
            found_repos[full] = entry
    seen["repos"] = set(found_repos)
    back = restore_handled(state, seen)  # before merge(), so they don't count as new
    new_spam = merge(state["spam"], found_spam)
    for k in harmless:  # an entry that turned out to be a harmless fork site leaves the website list
        state["sites"].pop(k, None)
    state.pop("copies", None)  # harmless fork sites used to be listed as unofficial copies
    old_other = state.get("other") or {}
    state["other"] = undismissed(state, scan_other_sites(old_other, {r.lower() for r in found_repos}))
    new_other = [h for h, e in state["other"].items() if e.get("auto") and h not in old_other]
    new_sites = merge(state["sites"], found_sites)
    now_malicious = sorted(r for r, e in found_repos.items()
                           if is_malicious(e) and not is_malicious(state["repos"].get(r) or {}))
    now_warned = sorted(r for r, e in found_repos.items() if is_warned(e) and not is_malicious(e)
                        and r in state["repos"] and not is_warned(state["repos"][r]))
    new_repos = merge(state["repos"], found_repos)
    state["parked"] = describe_parked(state["watch"])
    refresh_gone(state, seen)
    removed = prune_taken_down(state, seen)
    if tracker and not DRY_RUN:
        to_mention(state, new_repos, sorted(seen["repos"]))  # before render(): mentions go in the tables
    state["seen"] = {kind: sorted(keys) for kind, keys in seen.items()}  # for triage_only()
    body = render(state, seen, (forks_issue or {}).get("number"))
    forks_body = render_forks(state, seen, (tracker or {}).get("number"))
    for text in (body, forks_body):
        if len(text) > 65000:
            print("::warning::A warning issue is close to GitHub's size limit; consider lowering FORGET_DAYS.")

    for h in new_sites:
        summary(f"- new site: `{h}` — {state['sites'][h]['title']}")
    for r in new_repos:
        summary(f"- new repository: `{r}` — {state['repos'][r]['reasons']}")
    for r in now_malicious:
        summary(f"- **now malicious**: `{r}` — {status_of(state['repos'][r])}; open an issue and report it to GitHub")
    for r in now_warned:
        summary(f"- now listed with a warning: `{r}` — {entry_status(state['repos'][r])}")
    for r in new_spam:
        summary(f"- new spam repository: `{r}` — {state['spam'][r]['reasons']}")
    for h in new_other:
        summary(f"- new misleading article site: `{h}` — {state['other'][h]['headline']}")
    for k in removed:
        summary(f"- moved to the handled section (taken down): `{k}`")
    for k in back:
        summary(f"- back online, listed again: `{k}`")
    summary(f"\n{len(new_sites)} new sites, {len(new_repos)} new repositories, {len(removed)} moved to handled, "
            f"{len(back)} back.")
    if DRY_RUN:
        return

    if not tracker:
        # The forks issue is opened (or updated) on the next run, when it can link to this one
        open_issue(LABEL, f"Typosquatting sites and repos imitating {PROJECT}", TITLE, body,
                   f"typosquatting sites and repositories imitating {PROJECT}")
        return
    triage.write_tracker(request, ISSUE_REPO, tracker, body, TITLE, is_empty(state, seen), pin)
    if forks_issue is None:
        forks_issue = open_issue(FORK_LABEL, f"Malicious or misleading forks of {PROJECT}", FORK_TITLE, forks_body,
                                 f"malicious or misleading forks of {PROJECT}")
        # Linking back needs the new issue's number
        body = render(state, seen, forks_issue["number"])
        request("PATCH", f"/repos/{ISSUE_REPO}/issues/{tracker['number']}", {"body": body})
        forks_issue = None  # a new issue already shows everything: no new-entries comment
    elif triage.paused(forks_issue):
        print(f"::notice::The lookalike forks issue #{forks_issue['number']} is closed, so it isn't updated.")
        forks_issue = None
    else:
        triage.write_tracker(request, ISSUE_REPO, forks_issue, forks_body, FORK_TITLE,
                             is_empty(state, seen, forks=True), pin)

    # Each issue gets a comment about its own new entries; owners are mentioned in the tables
    # (see mentioned()), not in these comments
    def is_fork(key):
        return bool((state["repos"].get(key) or state["sites"].get(key) or state["handled"].get(key) or {}).get("fork"))

    for issue, forks in ((tracker, False), (forks_issue, True)):
        if not issue:
            continue
        mine = lambda keys, f=forks: [k for k in keys if is_fork(k) == f]
        lines = [f"- repository `{r}` is now listed as 🐛 malicious" for r in mine(now_malicious)]
        lines += [f"- repository `{r}` is now listed with ⚠️ a warning" for r in mine(now_warned)]
        lines += [f"- website `{h}`" for h in mine(new_sites)]
        lines += [f"- `{k}` is back online after being taken down" for k in mine(back)]
        if not forks:
            lines += [f"- misleading article on `{h}`" for h in new_other]
        lines += [f"- repository `{r}`" for r in mine(new_repos)]
        if lines:
            post(f"/repos/{ISSUE_REPO}/issues/{issue['number']}/comments",
                 {"body": "\n".join(["**New entries found today:**", "", *lines, "", "The list above has been updated."])})


def triage_only(state, tracker, forks_issue, by_label):
    """A triage run (lookalike_triage.py): the issues are regenerated with the latest dismissals, from
    what the last scan saw, without scanning. Notes what labels dismissed for the reply."""
    triage.report(PROJECT, by_label)
    if DRY_RUN or not tracker:
        return
    seen = {kind: set(state.get("seen", {}).get(kind) or []) for kind in ("sites", "repos", "spam")}
    if not any(seen.values()):  # issue written before "seen" was kept: everything still listed counts
        seen = {kind: {k for k, e in state[kind].items() if not taken_down(e)} for kind in seen}
    for issue, text, title, forks in ((tracker, render(state, seen, (forks_issue or {}).get("number")), TITLE, False),
                                      (forks_issue, render_forks(state, seen, tracker["number"]), FORK_TITLE, True)):
        if issue and not triage.paused(issue):
            triage.write_tracker(request, ISSUE_REPO, issue, text, title, is_empty(state, seen, forks), pin)
    summary(f"Triage: issues regenerated; {sum(len(v) for v in by_label.values())} entries dismissed by labels.")


def open_issue(label, description, title, body, what):
    """Open and pin one of the warning issues; returns it."""
    post(f"/repos/{ISSUE_REPO}/labels", {"name": label, "color": "b60205", "description": description})
    status, data = post(f"/repos/{ISSUE_REPO}/issues", {"title": title, "body": body, "labels": [label]})
    if status >= 300:
        raise SystemExit(f"Could not open the warning issue for {what} (HTTP {status})")
    pin(data)
    if MENTIONS:
        post(f"/repos/{ISSUE_REPO}/issues/{data['number']}/comments",
             {"body": "cc " + " ".join(MENTIONS) + f" for awareness: this issue lists {what}. "
              "It's updated automatically; no action needed."})
    return data

if __name__ == "__main__":
    try:
        main()
    except ts.SiteBlocked as e:
        summary(f"\nStopped: {e} may be blocking this runner. The Linux fallback job runs the scan instead.")
        raise SystemExit(3) from None
