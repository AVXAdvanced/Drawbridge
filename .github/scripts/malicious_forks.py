#!/usr/bin/env python3
"""Malicious forks, for the typosquat watches (typosquat_watch.py for forks of BridgePatcher,
upstream_typosquat_watch.py for forks of Dortania's OpenCore Legacy Patcher).

Otherwise the watches leave a project's own fork network alone: forking is how people are meant to
copy and change the code. But to a visitor a fork looks just like the original, which makes it an
easy way to pass something else off as the real thing. So every fork in the network (forks of forks
too) is checked for what makes a repository malicious elsewhere in the watches:
  - malware in its code or in the assets of its latest release (lookalike_malware.py)
  - releases that hide what they are: the release checks the watch passes in (for BridgePatcher's
    forks: another version than their code, a sudden version change, an app that isn't the one the
    release shows; for upstream's forks only an unreleased version passed off as official, which
    upstream_typosquat_watch.py lists as a warning)
  - a README that misleads: download links the original's README doesn't have (installers, file
    hosts, other GitHub accounts, anything labelled as a download), or a false claim about
    Dortania's OpenCore Legacy Patcher (typosquat_sites.FALSE_CLAIMS) that the original doesn't make
Forks whose website serves a fake 404 are found by the watches' website checks
(typosquat_sites.copycat_repos() for BridgePatcher, upstream_typosquat_watch.scan_fork_sites()).

Only forks with something of their own are checked: releases, or pushes after they were forked.
The results are kept in a cache file (restored and saved by the workflow with actions/cache), so a
fork is only checked again when its default branch or its releases change: at most
FORK_CHECKS_PER_RUN forks get their API checks per run (newest pushes first) and at most
FORK_MALWARE_SCANS_PER_RUN a malware scan (a scan is repeated after MALWARE_RESCAN_DAYS); the rest
keep their last result until a later run. Nothing is posted on the forks themselves.
"""

import datetime
import json
import os
import tempfile

import lookalike_malware
import typosquat_sites as ts
from typosquat_watch import get, readme_text, releases, request

CHECKS_PER_RUN = int(os.environ.get("FORK_CHECKS_PER_RUN", "100"))
SCANS_PER_RUN = int(os.environ.get("FORK_MALWARE_SCANS_PER_RUN", "3"))
# A safety limit for the walk through the fork network (forks of forks included)
MAX_FORKS = int(os.environ.get("FORK_MAX", "5000"))
CACHE_DIR = os.environ.get("FORK_CACHE_DIR", ".fork-watch-cache")
TODAY = datetime.date.today()
# Fields of a fork's result that make it malicious while they hold a reason: the watches' own
# release check fields (see bridgepatcher_tracker.MALICIOUS) plus these
MALWARE, README = "malware", "misleading_readme"

FORKS = """query($owner: String!, $name: String!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    forks(first: 100, after: $cursor) {
      pageInfo { hasNextPage endCursor }
      nodes {
        nameWithOwner createdAt pushedAt forkCount
        defaultBranchRef { target { oid } }
        releases(first: 1, orderBy: {field: CREATED_AT, direction: DESC}) {
          totalCount nodes { databaseId updatedAt }
        }
      }
    }
  }
}"""


def walk(root, skip=()):
    """{full name: GraphQL node} for every fork below root (forks of forks too), and whether the walk
    got through. skip: lowercase full names left out together with their forks."""
    found, todo, seen, complete = {}, [root], {root.lower()} | set(skip), True
    while todo:
        owner, name = todo.pop(0).split("/", 1)
        cursor = None
        while True:
            status, data, _ = request("POST", "/graphql", {"query": FORKS, "variables": {
                "owner": owner, "name": name, "cursor": cursor}})
            page = ((((data or {}).get("data") or {}).get("repository") or {}).get("forks")) or None
            if status >= 300 or (data or {}).get("errors") or page is None:
                print(f"::warning::Couldn't list the forks of {owner}/{name} (HTTP {status}); "
                      "forks that weren't listed keep their last result")
                complete = False
                break
            for node in page.get("nodes") or []:
                full = (node or {}).get("nameWithOwner") or ""
                if not full or full.lower() in seen:
                    continue
                seen.add(full.lower())
                found[full] = {**node, "parent": f"{owner}/{name}"}
                if node.get("forkCount"):
                    todo.append(full)
            if len(found) >= MAX_FORKS:
                print(f"::warning::Stopped walking the forks of {root} at FORK_MAX ({MAX_FORKS})")
                return found, False
            if not (page.get("pageInfo") or {}).get("hasNextPage"):
                break
            cursor = page["pageInfo"]["endCursor"]
    return found, complete


def release_key(node):
    """Changes whenever a release is published, edited or deleted: their number, the newest one's id
    and when it was last changed."""
    rels = node.get("releases") or {}
    newest = (rels.get("nodes") or [{}])[0] or {}
    return f"{rels.get('totalCount') or 0}:{newest.get('databaseId') or ''}:{newest.get('updatedAt') or ''}"


def own_commits(full, base, head):
    """Does the fork's default branch (head) have commits that the original's (base) doesn't? None
    when GitHub can't compare them. Forks share their network's commits, so both are found in the fork."""
    data = get(f"/repos/{full}/compare/{base}...{head}")
    return None if not isinstance(data, dict) else (data.get("ahead_by") or 0) > 0


class Original:
    """What a fork's README is compared with: the original's README."""

    def __init__(self, root, official, ok_hosts):
        # Links to the original itself are fine in a fork's README too
        self.official, self.ok_hosts = tuple(official) + (root,), ok_hosts
        self.text = ts.fold(readme_text(root) or "")
        self.links = set(ts.readme_download_links(self.text, root, self.official, ok_hosts))


def misleading_readme(full, original):
    """Why a fork's README misleads people, or "": download links the original's README doesn't have,
    or a false claim about Dortania's OpenCore Legacy Patcher the original doesn't make."""
    text = readme_text(full)
    if text is None:
        return ""
    why = []
    links = sorted(set(ts.readme_download_links(text, full, original.official, original.ok_hosts)) - original.links)
    if links:
        why.append(f"its README sends people to downloads the original's README doesn't have: {', '.join(links[:3])}"
                   + (f" and {len(links) - 3} more" if len(links) > 3 else ""))
    claim = ts.false_claim(ts.fold(text))
    if claim and claim[2] not in original.text:
        why.append(f"its README {claim[1]}")
    return "; ".join(why)


def cache_path(root):
    return os.path.join(CACHE_DIR, root.replace("/", "_").lower() + ".json")


def load_cache(root):
    try:
        with open(cache_path(root), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_cache(root, cache):
    """Written to a temporary file first, so an interrupted run never leaves half a cache."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=CACHE_DIR, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cache, f, separators=(",", ":"))
    os.replace(tmp, cache_path(root))


def scan(root, release_checks, check_fields, official=(), ok_hosts=(), skip=(), prior=None, dry_run=False,
         recheck=()):
    """Check the forks of root (owner/name). Returns ({fork: reasons}, complete): reasons maps
    check_fields, "malware" and "misleading_readme" to a reason ("" when that check found nothing),
    for the forks with at least one reason, plus "parent" (the repository it was forked from) and
    the records of release_checks (e.g. "release_assets") and of the malware scan ("malware_scan").
    complete is False when not every fork could be listed: then a fork listed before that is missing
    from the result may only not have been reached, so it stays listed as it is.
      release_checks(full, record): {field: reason, ...} for a fork with releases, record holding the
        results of its last checks (see upstream_typosquat_watch.malicious_releases())
      official: the repositories whose links are fine in a README (besides the fork and root)
      ok_hosts: hosts whose links are fine in a README
      skip: lowercase full names left out together with their forks (another watch's business)
      prior(full): a fork's entry in the issue, used when the cache has no record of it
      recheck: check_fields whose result is checked again on every run while it holds a reason, even
        if the fork didn't change, so a result the check no longer gives (the check was fixed, or what
        it compares with changed) doesn't stay in the cache"""
    forks, complete = walk(root, {s.lower() for s in skip})
    head = ((get(f"/repos/{root}/commits/HEAD") or {}).get("sha")) or ""
    cache = load_cache(root)
    prior = prior or (lambda _full: None)
    original = None
    print(f"{len(forks)} forks of {root}")

    # Forks with something of their own, newest pushes first: changed ones get their checks first
    own = {full: node for full, node in forks.items()
           if (node.get("releases") or {}).get("totalCount") or (node.get("pushedAt") or "") > (node.get("createdAt") or "")}
    records, checks = {}, CHECKS_PER_RUN
    for full in sorted(own, key=lambda f: own[f].get("pushedAt") or "", reverse=True):
        node = own[full]
        rec = dict(cache.get(full) or {k: v for k, v in (prior(full) or {}).items()
                                        if k in ("release_assets", "malware_scan")})
        oid = ((node.get("defaultBranchRef") or {}).get("target") or {}).get("oid") or ""
        # A check the record has no result for yet (a newly added one) counts as a change too
        has_releases = bool((node.get("releases") or {}).get("totalCount"))
        changed = (rec.get("head") != oid or rec.get("releases") != release_key(node)
                   or (has_releases and any(k not in rec for k in check_fields))
                   or (has_releases and any(rec.get(k) for k in recheck)))
        if changed and checks > 0 and head:
            checks -= 1
            ahead = (node.get("pushedAt") or "") > (node.get("createdAt") or "") and own_commits(full, head, oid) is not False
            if ahead and original is None:
                original = Original(root, official, ok_hosts)
            rec[README] = misleading_readme(full, original) if ahead else ""
            if (node.get("releases") or {}).get("totalCount"):
                rec.update(release_checks(full, rec))
            else:
                rec.update(dict.fromkeys(check_fields, ""))
                if not ahead:  # nothing of its own any more: only the original's code, nothing to scan
                    rec.pop("malware_scan", None)
            rec.update(head=oid, releases=release_key(node), ahead=ahead, checked=TODAY.isoformat())
        elif changed:
            print(f"  {full} changed, checked on a later run (FORK_CHECKS_PER_RUN used up)")
        rec["parent"] = node["parent"]
        records[full] = rec

    # Malware scan of the forks with code or releases of their own: never scanned or changed since
    # their last scan first, then the oldest scans (lookalike_malware.scan() skips those still fresh)
    if not dry_run:
        def has_own(rec):
            return rec.get("ahead") or not rec.get("releases", "0:").startswith("0:")

        def scanned(rec):  # scanned since its last change
            return bool(rec.get("malware_scan")) and rec.get("scanned_for") == rec.get("head", "") + rec.get("releases", "")

        def scan_date(rec):
            return (rec.get("malware_scan") or {}).get("date", "")

        fresh = (TODAY - datetime.timedelta(days=lookalike_malware.RESCAN_DAYS)).isoformat()
        due = sorted((f for f, rec in records.items() if has_own(rec)
                      and not (scanned(rec) and scan_date(rec) > fresh
                               and not lookalike_malware.outdated(rec.get("malware_scan")))),
                     key=lambda f: (not lookalike_malware.outdated(records[f].get("malware_scan")),
                                    scanned(records[f]), scan_date(records[f])))
        left, lookalike_malware.SCANS_LEFT[0] = lookalike_malware.SCANS_LEFT[0], SCANS_PER_RUN
        try:
            for full in due:
                if lookalike_malware.SCANS_LEFT[0] <= 0:
                    break
                rec = records[full]
                _reason, record = lookalike_malware.scan(full, releases(full, lookalike_malware.RELEASES),
                                                        rec.get("malware_scan"))
                if record is not rec.get("malware_scan"):  # scanned (otherwise it kept its last result)
                    rec.update(malware_scan=record, scanned_for=rec.get("head", "") + rec.get("releases", ""))
        finally:
            lookalike_malware.SCANS_LEFT[0] = left

    fields = tuple(check_fields) + (MALWARE, README)
    found = {}
    for full, rec in records.items():
        rec[MALWARE] = lookalike_malware.reason_of(rec.get("malware_scan"))
        if any(rec.get(k) for k in fields):
            found[full] = {**{k: rec.get(k) or "" for k in fields},
                           "parent": rec["parent"],
                           **{k: rec[k] for k in ("release_assets", "malware_scan") if k in rec}}
    if not dry_run:
        # Forks the walk didn't list are gone (deleted, made private) unless the walk was cut short
        save_cache(root, {**({} if complete else cache), **records})
    for full, why in sorted(found.items()):
        print(f"  listed fork {full}: " + "; ".join(why[k] for k in fields if why.get(k)))
    return found, complete

