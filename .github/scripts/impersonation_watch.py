#!/usr/bin/env python3
"""Find GitHub repositories and websites that present themselves as this
project without being part of it, whatever their name, and open a tracking
issue in this repository for each one. Forks that aren't named after the project
are only listed when they deceive (their README sends people to downloads outside
GitHub that their parent's doesn't), not for a mention in their description.
A repository whose README says clearly that it isn't affiliated with the project
(e.g. a tool that supports BridgePatcher or credits code from it) doesn't present
itself as the project, so it isn't listed unless it offers downloads outside GitHub."""

import base64
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from typosquat_watch import (copied_commit, describe_copy, fingerprints, fold, get,
                             NOT_AFFILIATED, request, shared_history, summary)  # noqa: E402
from typosquat_sites import DOWNLOAD_EXT, UA, fetch, rdap  # noqa: E402

ORIGINAL = os.environ["ORIGINAL_REPO"]
DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"
BRAVE_KEY = os.environ.get("BRAVE_API_KEY", "").strip()
LABEL = "impersonation"
MARKER = "<!-- impersonation:{} -->"
OFFICIAL_HOSTS = ("github.com", "githubusercontent.com")


def _list(var, sep):
    return [x.strip() for x in os.environ.get(var, "").split(sep) if x.strip()]


def norm(text):
    """Fold Unicode lookalikes, lowercase, treat - and _ as spaces, collapse whitespace."""
    return re.sub(r"\s+", " ", re.sub(r"[-_]", " ", fold(text)))


MARKERS = sorted({norm(m) for m in _list("CONTENT_MARKERS", "|")})

REPO_QUERIES = _list("REPO_QUERIES", "|")
WEB_QUERIES = _list("WEB_QUERIES", "|")
ALLOW_REPOS = {r.lower() for r in _list("ALLOWLIST_REPOS", " ")}
ALLOW_HOSTS = {h.lower() for h in _list("ALLOWLIST_HOSTS", " ")}


# --------------------------------------------------------------- helpers --

def mentions(text):
    t = norm(text)
    return [m for m in MARKERS if m in t]


def host_in(host, hosts):
    return any(host == h or host.endswith("." + h) for h in hosts)


def off_github_downloads(base, text):
    """Hosts outside GitHub that download links (by file type or link text) point to."""
    links = []
    for label, url in re.findall(r"\[([^\]]*)\]\(([^)\s]+)", text or ""):            # Markdown
        links.append((label, url))
    for url, label in re.findall(r"""<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""",
                                 text or "", re.I | re.S):                              # HTML
        links.append((label, url))
    hosts = set()
    for label, url in links:
        if DOWNLOAD_EXT.search(url) or "download" in label.lower():
            host = (urllib.parse.urlsplit(urllib.parse.urljoin(base, url)).hostname or "").lower()
            if host and not host_in(host, OFFICIAL_HOSTS):
                hosts.add(host)
    return sorted(hosts)


def disclaims_project(text, originals=()):
    """The sentence of a README saying that the repository isn't affiliated with this project, or isn't
    official ("not affiliated with or endorsed by Dortania, BridgePatcher, or Apple"), or "". The project
    must be named in that same sentence, so "not affiliated with Apple" doesn't count, and the sentence
    must not come from one of the originals (README texts it may have been copied from)."""
    copied = [norm(o) for o in originals]
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text or ""):
        s = norm(sentence).strip(" *_>#-|")
        if s and NOT_AFFILIATED.search(s) and mentions(s) and not any(s in o for o in copied):
            return s[:200]
    return ""


def account_age_days(login):
    user = get(f"/users/{login}") or {}
    if not user.get("created_at"):
        return None
    created = datetime.fromisoformat(user["created_at"].replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - created).days


def readme(full):
    data = get(f"/repos/{full}/readme")
    if not data or data.get("encoding") != "base64":
        return ""
    return base64.b64decode(data["content"]).decode("utf-8", "replace")


# ---------------------------------------------------------- GitHub repos --

def scan_repos(owner, root, shas, tracked):
    """(findings, {key: why} of repositories left out because they deceive nobody)."""
    found, seen, harmless = [], set(), {}
    # Our own README's notices (e.g. about Dortania) don't count when a copy carries them
    own_readme = readme(ORIGINAL)
    for q in REPO_QUERIES:
        _, data, _ = request("GET", f"/search/repositories?q={urllib.parse.quote(q)}&per_page=100")
        time.sleep(2.2)  # search API allows 30 requests per minute
        for item in (data or {}).get("items", []):
            full = item["full_name"]
            key = full.lower()
            if key in seen:
                continue
            seen.add(key)
            if (item["owner"]["login"].lower() == owner.lower() or key == root
                    or key in ALLOW_REPOS or key in tracked):
                continue
            cand = get(f"/repos/{full}") or item
            source = (cand.get("source") or {}).get("full_name", "")
            if cand.get("fork") and source.lower() == root:
                continue  # a normal fork of this project
            in_meta = mentions(f"{cand['name']} {cand.get('description') or ''}")
            text = readme(full)
            in_readme = mentions(text)
            downloads = off_github_downloads(f"https://github.com/{full}/", text)
            if cand.get("fork") and not mentions(cand["name"]):
                # A fork named after the project is a typosquat (the typosquat watch lists it). Any other
                # fork is only listed when it deceives, whatever its description (GitHub shows what it was
                # forked from): its README talks about the project and sends people to downloads outside
                # GitHub that the README of the repository it was forked from doesn't
                parent_downloads = off_github_downloads(f"https://github.com/{source}/", readme(source))
                downloads = [h for h in downloads if h not in parent_downloads]
                if not (in_readme and downloads):
                    harmless[key] = ("a fork that deceives nobody (forks not named after the project "
                                     "are only listed when malicious or deceptive)")
                    continue
            # A README that says clearly it isn't affiliated with the project doesn't pass itself off as it
            # (e.g. an independent tool that supports BridgePatcher or credits code taken from it). Only
            # downloads outside GitHub still get it listed.
            notice = disclaims_project(text, (own_readme,))
            if notice and not downloads:
                print(f"  skipped {full}: its README says it isn't affiliated (\"{notice}\")")
                harmless[key] = f"its README says it isn't affiliated with the project (“{notice}”)"
                continue
            # Presents itself as the project in its name/description, or its README
            # talks about the project and sends people to downloads outside GitHub.
            if not in_meta and not (in_readme and downloads):
                continue
            sha, own = shared_history(full)
            if not sha:
                sha, own = copied_commit(full, shas), None
            if own == 0 and not downloads:
                # An unchanged copy of this project (a backup or mirror) shows nothing that
                # isn't ours. It's skipped, not filed, so it's checked again on every run
                # and gets flagged as soon as its owner changes anything.
                print(f"  skipped {full}: unchanged copy, no outside downloads")
                continue
            found.append({
                "kind": "repo", "key": key, "name": full, "url": cand["html_url"],
                "description": (cand.get("description") or "").strip(),
                "where": ", ".join(x for x, hit in (("name/description", in_meta), ("README", in_readme)) if hit),
                "copy": describe_copy(sha, own),
                "fork_of": source if cand.get("fork") else None,
                "downloads": downloads,
                "owner_age": account_age_days(cand["owner"]["login"]),
                "pushed": (cand.get("pushed_at") or "")[:10],
            })
    return found, harmless


# -------------------------------------------------------------- websites --

def brave_search(query):
    url = "https://api.search.brave.com/res/v1/web/search?" + urllib.parse.urlencode({"q": query, "count": 20})
    req = urllib.request.Request(url, headers={
        "Accept": "application/json", "X-Subscription-Token": BRAVE_KEY, "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read())
    except Exception as e:
        print(f"::warning::Web search for {query!r} failed: {e}")
        return []
    return [res["url"] for res in data.get("web", {}).get("results", []) if res.get("url")]


def scan_web(site_host, tracked):
    if not BRAVE_KEY:
        print("::notice::No BRAVE_API_KEY secret configured; skipping the website search.")
        return []
    by_host = {}
    for q in WEB_QUERIES:
        for url in brave_search(q):
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if host and host != site_host and not host_in(host, OFFICIAL_HOSTS) and not host_in(host, ALLOW_HOSTS):
                by_host.setdefault(host, url)
        time.sleep(1.5)  # stay under the free tier's rate limit

    found = []
    for host, url in sorted(by_host.items()):
        if host in tracked:
            continue
        status, final, html = fetch(url)
        if not html:
            continue
        title = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
        title = re.sub(r"\s+", " ", title.group(1)).strip()[:150] if title else ""
        in_title = mentions(title)
        in_page = mentions(html)
        downloads = off_github_downloads(final, html)
        # Calls itself the project in its title, or talks about it and offers downloads elsewhere.
        if not in_title and not (in_page and downloads):
            continue
        found.append({
            "kind": "site", "key": host, "name": host, "url": final, "status": status, "title": title,
            "where": "page title" if in_title else "page text",
            "downloads": downloads,
            "links_official": f"github.com/{ORIGINAL}".lower() in html.lower(),
        })
    return found


# ------------------------------------------------------------------ main --

def main():
    repo = get(f"/repos/{ORIGINAL}")
    owner = repo["owner"]["login"]
    root = (repo.get("source") or repo)["full_name"].lower()
    pages_url = (get(f"/repos/{ORIGINAL}/pages") or {}).get("html_url") or ""
    site_host = (urllib.parse.urlsplit(pages_url).hostname or "").lower()
    shas = fingerprints(repo)

    # Findings go into the tracker issue (bridgepatcher_tracker.py). Entries another watch lists
    # (e.g. a copy the typosquat watch tracks) and dismissed ones are left alone.
    from bridgepatcher_tracker import Tracker  # noqa: E402
    tracker = Tracker("impersonation watch", DRY_RUN)
    if tracker.paused:
        summary("The tracker issue is closed, so the watch is paused. Reopen it to resume.")
        return
    tracked = set(tracker.state["dismissed"])
    for section in ("repos", "sites", "articles"):
        tracked |= {k for k, e in tracker.state[section].items() if e.get("source") != "impersonation"}

    summary(f"## Impersonation scan for `{ORIGINAL}`" + (" (dry run)" if DRY_RUN else ""))
    repo_findings, harmless_forks = scan_repos(owner, root, shas, tracked)
    findings = repo_findings + scan_web(site_host, tracked)
    new = 0
    for f in findings:
        section = "repos" if f["kind"] == "repo" else "sites"
        if not tracker.entry(section, f["key"]):
            new += 1
            summary(f"- **{f['name']}** ({f['kind']}) — mentions the project in {f['where']}"
                    + (f"; downloads from {', '.join(f['downloads'])}" if f["downloads"] else ""))
        if DRY_RUN:
            continue
        if f["kind"] == "repo":
            age = f"{f['owner_age']} days" if f["owner_age"] is not None else "unknown"
            what = (f"presents itself as the project in its {f['where']}; {f['copy']}; "
                    + (f"fork of {f['fork_of']}; " if f["fork_of"] else "not a GitHub fork; ")
                    + (f"downloads outside GitHub: {', '.join(f['downloads'])}; " if f["downloads"] else "")
                    + f"owner account {age} old, last push {f['pushed'] or '—'}")
            tracker.upsert("repos", f["key"], {"name": f["name"], "source": "impersonation",
                                                "status": "⚠️ possible impersonation", "what": what,
                                                "request": "— (report it: **Report repository** in its sidebar)"})
        else:
            reg = rdap(f["name"]) if not f["name"].endswith(".github.io") else {}
            what = (f"“{f['title'] or '—'}”, names the project in its {f['where']}; "
                    + ("links to the official repo; " if f["links_official"] else "doesn't link to the official repo; ")
                    + (f"downloads outside GitHub: {', '.join(f['downloads'])}" if f["downloads"] else "no outside downloads"))
            report = (f"{reg.get('registrar') or 'registrar'} ({reg.get('abuse') or 'abuse contact unknown'}), "
                      "Google Safe Browsing" if reg else "GitHub (Report repository / Block or report)")
            tracker.upsert("sites", f["key"], {"name": f["name"], "source": "impersonation",
                                                "status": f"🟢 online (HTTP {f['status']})", "what": what, "report": report})
    # Repositories listed before that deceive nobody (forks listed for their description alone,
    # repositories whose README disclaims affiliation) drop off the list a few days after this
    for key, why in sorted(harmless_forks.items()):
        if not DRY_RUN and (tracker.entry("repos", key) or {}).get("source") == "impersonation":
            tracker.upsert("repos", key, {"status": f"✅ {why}"})
    tracker.save()

    summary(f"\n{new} new possible impersonations found.")


if __name__ == "__main__":
    main()
