#!/usr/bin/env python3
"""Find websites and GitHub repositories that imitate an upstream project
(Dortania's OpenCore Legacy Patcher) and keep ONE public warning issue in this
repository up to date, so users know which ones to avoid.

Nothing is posted anywhere except this repository: neither the upstream
maintainers nor the owners of the listed sites or repositories are contacted.
Closing the warning issue pauses the workflow; reopening it resumes it.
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
import typosquat_sites as ts  # noqa: E402
from bridgepatcher_tracker import status_of  # noqa: E402
from typosquat_watch import (assess, cell_text, contains_name, fake_release, fake_version, get, looks_like,  # noqa: E402
                             paginate, post, release_version, releases, request, summary, variants, version_jump,
                             version_key)

DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"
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
TITLE = f"⚠️ Fake and lookalike {PROJECT} websites and repositories"
TODAY = datetime.date.today()
BIN_EXT = re.compile(r"\.(dmg|pkg|zip|app|exe|iso|7z|rar|tgz|tar\.gz)$", re.I)
FILE_HOSTS = ("mediafire.com", "mega.nz", "mega.io", "drive.google.com", "dropbox.com", "bit.ly",
              "tinyurl.com", "t.ly", "cutt.ly", "gofile.io", "pixeldrain.com", "workupload.com",
              "sourceforge.net", "anonfiles.com", "files.fm", "1drv.ms", "is.gd", "rebrand.ly")
# Download links in a README that lead here are fine (Apple and the official project)
README_OK_HOSTS = ("apple.com", "dortania.github.io")
GITHUB_HOSTS = ("github.com", "www.github.com", "raw.githubusercontent.com")
# Abuse report forms for providers that prefer them over e-mail
ABUSE_FORMS = {"cloudflare": "https://abuse.cloudflare.com/",
               "github": "https://github.com/contact/report-abuse"}
MD_LINK = re.compile(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\((https?://[^)\s]+)\)")


def host_in(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def cell(text, limit=80):
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    return text.replace("|", "\\|").replace("`", "'") or "—"


# ------------------------------------------------------------- GitHub repos --

def readme_download_links(full):
    """Where the README's download links and buttons point, apart from the repo itself,
    the upstream project and Apple. A link counts if it points at an installer or a file
    host, or is labelled as a download ("Download macOS"), wherever it leads, GitHub included."""
    data = get(f"/repos/{full}/readme") or {}
    try:
        text = base64.b64decode(data.get("content", "")).decode("utf-8", "replace")
    except Exception:
        return []
    urls = set(ts.download_links(text, f"https://github.com/{full}/blob/HEAD/"))
    for label, url in MD_LINK.findall(text):
        if ts.DOWNLOAD_WORDS.search(ts.fold(label)) or BIN_EXT.search(urllib.parse.urlsplit(url).path):
            urls.add(url)
    for url in re.findall(r"""(?:\]\(|href\s*=\s*["'])(https?://[^)\s"'<>]+)""", text, re.I):
        parts = urllib.parse.urlsplit(url)
        if BIN_EXT.search(parts.path) or host_in((parts.hostname or "").lower(), FILE_HOSTS):
            urls.add(url)
    # The repo itself, upstream and this project (links to our releases are fine)
    own = {full.lower(), UPSTREAM.lower(), ISSUE_REPO.lower()}
    found = set()
    for url in urls:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host or host_in(host, README_OK_HOSTS):
            continue
        if host in GITHUB_HOSTS:
            repo = "/".join(parts.path.strip("/").split("/")[:2]).lower()
            if repo in own:
                continue  # the repo's own files (its releases are checked separately) or upstream
        found.add(ts.describe_host(url))
    return sorted(found)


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


def unreleased_version(full, limit=5):
    """Does one of a lookalike's latest releases claim a version that wasn't officially out on the day
    it was published, e.g. "3.0.0" from a development snapshot months before upstream's first 3.0.0
    release candidate? That passes an unfinished build off as an official release. Versions are
    compared with upstream's and this project's releases and tags (copies of BridgePatcher's own
    versions are the BridgePatcher watch's business). Returns the reason or ""."""
    official, ours = official_versions(UPSTREAM), official_versions(ISSUE_REPO)
    if not official:
        return ""  # couldn't read the official versions: don't judge
    for rel in releases(full, limit):
        claim, text = release_version(rel)
        when = (rel.get("published_at") or rel.get("created_at") or "")[:10]
        if not claim or not when or any(k >= claim and d <= when for k, _, d in official):
            continue
        if any(k[:3] == claim[:3] and k >= claim and d <= when for k, _, d in ours):
            continue  # a version of BridgePatcher's own (a copy of it, see typosquat_watch.py)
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


# Fields of a repository entry that make it malicious while they hold a reason
MALICIOUS_FIELDS = ("malware", "unreleased_version", "fake_version", "version_jump", "fake_release")


def is_malicious(entry):
    return any(entry.get(k) for k in MALICIOUS_FIELDS)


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
    # whether it's a fork (of upstream, of this project or of anything else) or not.
    former = contains_name(repo.get("name", ""), FORMER_NAMES)
    if not former and source.lower() == root:
        return None  # a normal fork inside the upstream fork network
    if not former and source.lower() == ISSUE_REPO.lower():
        return None  # a fork of this project under its own name
    reasons = []
    if former:
        reasons.append("uses BridgePatcher's former name (" + ", ".join(FORMER_NAMES) + ")"
                       + (f", fork of {source}" if source else ""))
    assets, asset_urls = set(), []
    for rel in get(f"/repos/{full}/releases?per_page=10") or []:
        for a in rel.get("assets", []):
            if BIN_EXT.search(a["name"]):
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
    return {**bad,
            "reasons": cell("; ".join(why + reasons + signals), 400 if why else 160),
            "owner": gh_account(repo["owner"]["login"]),
            # Mentioned in the repository table (see to_mention()); organizations aren't,
            # since an organization's name doesn't notify anyone
            "login": repo["owner"]["login"] if repo["owner"].get("type") == "User" else "",
            "status": repo_status(repo)}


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
    status, data, _ = request("GET", f"/repos/{full}")
    if status == 451:
        return "🔴 taken down (blocked by GitHub, e.g. DMCA)"
    if status == 404:
        return "🔴 deleted (or made private)"
    if status < 300 and data:
        return public_offline(full) or (repo_status(data) + " · no longer matches (renamed, or downloads removed)")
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
    # (OpenCore-Legacy-Patcher-T2-Fork, a fork of upstream or of this project) is listed too.
    # Forks of this project made before the rename keep the old name, so its fork list is walked
    # as well: repository search doesn't always return forks.
    former_items = []
    for n in FORMER_NAMES:
        former_items += paginate(f"/search/repositories?q={urllib.parse.quote(n + ' in:name fork:true')}&per_page=100")
        time.sleep(2.2)
    if FORMER_NAMES:
        former_items += paginate(f"/repos/{ISSUE_REPO}/forks?per_page=100")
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


def registrable(host):
    """example.co.uk / example.com for a host (rough: the last two labels, three for ccTLD-style
    second levels like co.uk); github.com/owner stays as it is."""
    if "/" in host:
        return host.lower()
    labels = host.lower().split(".")
    n = 3 if len(labels) > 2 and labels[-2] in ("co", "com", "net", "org", "ac", "gov", "edu") else 2
    return ".".join(labels[-n:])


# Download links that are fine on a copy of the official docs
OFFICIAL_DOWNLOADS = ("github.com", "github.com/dortania", "github.com/bridgepatcher",
                      "dortania.github.io", "bridgepatcher.github.io")
COPY_STATUS = "🟡 unofficial copy"


def scan_fork_sites(found_repos, skip):
    """Websites published from forks: of upstream, of this project and of every listed repo.
    A fork with GitHub Pages on, or with a homepage of its own (not its parent's), is checked.
    A copy of the docs is only an "unofficial copy" (often a contributor's fork, but outdated and a
    ready-made base for a fake), also when it's on the owner's own domain or offers the owner's own
    builds (their GitHub releases, a domain of theirs): derivatives with their own downloads aren't
    fakes. It counts as a lookalike website when its download links lead to someone else: file
    hosts, unrelated domains, other GitHub accounts.
    Returns (lookalike sites, copies), keyed host/path."""
    roots = [UPSTREAM, ISSUE_REPO] + sorted(found_repos)
    ignore = ALLOW_OWNERS | {m.lstrip("@").lower() for m in MENTIONS} | {UPSTREAM.split("/")[0].lower()}
    candidates = {}
    for root in roots:
        parent = get(f"/repos/{root}") or {}
        parent_home = (parent.get("homepage") or "").strip().rstrip("/").lower()
        for f in paginate(f"/repos/{root}/forks?per_page=100&sort=newest"):
            owner, name = f["owner"]["login"], f["name"]
            if owner.lower() in ignore or f["full_name"].lower() in ALLOW_REPOS:
                continue
            home = (f.get("homepage") or "").strip()
            own_home = home and home.rstrip("/").lower() != parent_home
            if own_home:
                host, path = ts.split_address(home)
                if not host or ts.allowed(host, "") or host in ("github.com", "www.github.com"):
                    own_home = False
            if own_home:
                candidates.setdefault((host, path), (f["full_name"], root))
            if f.get("has_pages"):
                pages = f"{owner.lower()}.github.io"
                candidates.setdefault((pages, "/" if name.lower() == pages else f"/{name}/"), (f["full_name"], root))
    print(f"{len(candidates)} fork websites to check")
    sites, copies = {}, {}
    for (host, path), (repo, root) in sorted(candidates.items()):
        key = f"{host}{path.rstrip('/')}"
        if key.lower() in skip:
            continue
        r = ts.inspect_watched(host, path, ts.COPYCAT_MARK, repo=repo, need_marker=True)
        own_domain = not host.endswith(".github.io")
        if not r or (r.get("fake404") and not own_domain):
            continue  # nothing published, or a broken Pages build on the fork's own address
        owner = repo.split("/")[0].lower()
        final = (urllib.parse.urlsplit(r["url"]).hostname or host).lower()
        own_domains = {registrable(host), registrable(final)}

        def owners(h):
            h = h.lower()
            if h in (f"github.com/{owner}", host, final):
                return True
            base = registrable(h)
            return base in own_domains or re.sub(r"[^a-z0-9]", "", owner) in re.sub(r"[^a-z0-9]", "", base.split(".")[0])

        others = [h for h in r["download_hosts"] if h.lower() not in OFFICIAL_DOWNLOADS and not owners(h)]
        own_dl = [h for h in r["download_hosts"] if h.lower() not in OFFICIAL_DOWNLOADS and owners(h)
                  and h.lower() not in (host, final)]
        title = html.unescape(r["title"]) or "—"
        entry = {
            "downloads": cell(", ".join(r["download_hosts"]) or "no download links", 60),
            "owner": site_owner(host, r.get("ips") or None),
            "report": report_info(host, r.get("ips") or None),
        }
        if others:
            entry.update(title=cell(f"{title} · site of `{repo}`, a fork of `{root}`; downloads point to "
                                    f"{', '.join(others)}", 160),
                         status=FAKE_404 if r.get("fake404") else "🟢 online")
            sites[key] = entry
        else:
            notes = (["on its own domain"] if own_domain or final != host else []) + \
                    ([f"offers its owner's own builds ({', '.join(own_dl)})"] if own_dl else [])
            entry.update(title=cell(f"{title} · site of `{repo}`, a fork of `{root}`"
                                    + (f"; {', '.join(notes)}" if notes else ""), 160), status=COPY_STATUS)
            copies[key] = entry
    return sites, copies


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
            if not host or ts.allowed(host, "") or host_in(host, ts.FARM_ALLOWLIST):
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
        state[kind][r]["status"] = gone_repo_status(r)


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
        return {"sites": {}, "repos": {}, "spam": {}, "watch": {}, "parked": {}, "copies": {}, "handled": {}}
    state = json.loads(base64.b64decode(m.group(1)))
    for k in ("sites", "repos", "spam", "watch", "parked", "handled"):
        state.setdefault(k, {})
    return state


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


def render(state, seen):
    # Taken down (🔴) less than TAKEDOWN_DAYS ago: still listed, with its status
    listed = lambda kind, k, e: k in seen[kind] or taken_down(e)
    sites = {h: e for h, e in state["sites"].items() if listed("sites", h, e)}
    repos = {r: e for r, e in state["repos"].items() if listed("repos", r, e)}
    gone_sites = {h: e for h, e in state["sites"].items() if h not in sites}
    gone_repos = {r: e for r, e in state["repos"].items() if r not in repos}
    spam = {r: e for r, e in state["spam"].items() if listed("spam", r, e)}
    gone_repos.update({r: e for r, e in state["spam"].items() if r not in spam})
    gone_repos.update(state.get("handled") or {})
    other = state.get("other") or {}
    out = [
        f"The websites and GitHub repositories below use names that imitate **{PROJECT}**. "
        "They are **not** run by its developers or by this project. Please don't download anything "
        "from them: lookalike download pages are a common way to spread malware.",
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
    copies = state.get("copies") or {}
    if copies:
        out += ["", f"### Unofficial copies of the official site ({len(copies)})",
                f"Forks that publish their own copy of the {PROJECT} documentation. They aren't fakes as far as "
                "the checks can tell (their download links lead to the official releases), but they may be "
                "outdated and aren't maintained by the developers: use the official site instead. A copy "
                "that changes its download links or moves to its own domain is listed as a website above.", "",
                "| Site | Status | Belongs to | Page title | Download links point to | First seen | Last seen |",
                "|---|---|---|---|---|---|---|"]
        out += [f"| `{h}` | {e['status']} | {e.get('owner', '—')} | {e['title']} | {e['downloads']} "
                f"| {e['first_seen']} | {e['last_seen']} |" for h, e in sorted(copies.items())]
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
        out += [f"| `{r}`{mentioned(state, e)} | {status_of(e) or '—'} | {e.get('owner', '—')} | {e['reasons']} "
                f"| {e['first_seen']} | {e['last_seen']} |" for r, e in sorted(repos.items())]
        if any(is_malicious(e) for e in repos.values()):
            out += ["", ("🐛 *Malicious*: malware was found in its code or latest release, or its releases hide "
                         f"what they really are: they pass off an unreleased development snapshot as an official {PROJECT} "
                         "version, claim another version than their code, change version suddenly, or ship another app "
                         "than the release shows. Don't install them.")]
        if any(mentioned(state, e) for e in repos.values()):
            out += ["", f"If you were mentioned: your repository's name imitates {PROJECT}, so it's listed here "
                    "to keep visitors from mistaking it for the official one. A listing isn't an accusation. "
                    "If that's not what you intended, renaming the repository takes it off the list."]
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
    if gone_sites or gone_repos:
        out += ["", f"<details><summary>No longer imitating or reachable ({len(gone_sites) + len(gone_repos)})"
                "</summary>", "", "| Name | Status now | Belonged to | Last seen |", "|---|---|---|---|"]
        out += [f"| `{k}` | {e.get('status', '—')} | {e.get('owner', '—')} | {e['last_seen']} |"
                for k, e in sorted({**gone_sites, **gone_repos}.items())]
        out += ["", "</details>"]
    out += [
        "",
        "<sub>Found with automated checks: lookalike domain names (typos, reordered words, added words "
        "like \"download\"), addresses on hosting platforms, certificate-transparency logs, newly registered "
        f"domains{', web search' if ts.BRAVE_KEY else ''} and GitHub search. **Belongs to** shows the GitHub account, or for domains the "
        "registrant (often hidden by privacy protection), registrar and hosting network from public RDAP data. "
        "**Status** is checked on every run; entries that stay taken down (🔴, e.g. deleted or made private) "
        f"for {TAKEDOWN_DAYS} day{'s' if TAKEDOWN_DAYS != 1 else ''} move to *No longer imitating or "
        "reachable* automatically, and are listed again if they come back. "
        "Repositories still using BridgePatcher's former name are always listed, forks included. "
        "Other repositories are only listed if they aren't forks "
        "and offer their own downloads or show other impersonation signals. Their releases are compared "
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


def find_tracker():
    path = f"/repos/{ISSUE_REPO}/issues?labels={LABEL}&state=all&per_page=100"
    status, _, _ = request("GET", path)
    if status >= 300:
        # Don't mistake an API hiccup for "no warning issue yet" and open a duplicate
        raise SystemExit(f"Could not look up the warning issue (HTTP {status}); try again later.")
    for issue in paginate(path):
        if MARKER in (issue.get("body") or "") and "pull_request" not in issue:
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
    if tracker and tracker["state"] == "closed":
        summary(f"The warning issue #{tracker['number']} is closed, so the scan is paused. Reopen it to resume.")
        return
    state = load_state(tracker["body"] if tracker else "")

    found_sites, found_repos = scan_sites(state["watch"]), scan_repos(state["repos"])
    found_spam = scan_spam(set(found_repos))
    seen = {"sites": set(found_sites), "repos": set(found_repos), "spam": set(found_spam)}
    found_sites.update(scan_copycat_sites(found_repos))
    fork_sites, copies = scan_fork_sites(found_repos, {k.lower() for k in found_sites})
    found_sites.update(fork_sites)
    seen["sites"] = set(found_sites)
    back = restore_handled(state, seen)  # before merge(), so they don't count as new
    new_spam = merge(state["spam"], found_spam)
    old_copies = state.get("copies") or {}
    for k in copies:  # an entry that turned out to be a mere copy leaves the website list
        state["sites"].pop(k, None)
    state["copies"] = {k: dict(v, first_seen=(old_copies.get(k) or {}).get("first_seen", TODAY.isoformat()),
                               last_seen=TODAY.isoformat()) for k, v in copies.items()}
    old_other = state.get("other") or {}
    state["other"] = scan_other_sites(old_other, {r.lower() for r in found_repos})
    new_other = [h for h, e in state["other"].items() if e.get("auto") and h not in old_other]
    new_sites = merge(state["sites"], found_sites)
    now_malicious = sorted(r for r, e in found_repos.items()
                           if is_malicious(e) and not is_malicious(state["repos"].get(r) or {}))
    new_repos = merge(state["repos"], found_repos)
    state["parked"] = describe_parked(state["watch"])
    refresh_gone(state, seen)
    removed = prune_taken_down(state, seen)
    if tracker and not DRY_RUN:
        to_mention(state, new_repos, sorted(seen["repos"]))  # before render(): mentions go in the table
    body = render(state, seen)
    if len(body) > 65000:
        print("::warning::Warning issue is close to GitHub's size limit; consider lowering FORGET_DAYS.")

    for h in new_sites:
        summary(f"- new site: `{h}` — {state['sites'][h]['title']}")
    for r in new_repos:
        summary(f"- new repository: `{r}` — {state['repos'][r]['reasons']}")
    for r in now_malicious:
        summary(f"- **now malicious**: `{r}` — {status_of(state['repos'][r])}; open an issue and report it to GitHub")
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
        post(f"/repos/{ISSUE_REPO}/labels",
             {"name": LABEL, "color": "b60205", "description": f"Lookalike sites and repos imitating {PROJECT}"})
        status, data = post(f"/repos/{ISSUE_REPO}/issues", {"title": TITLE, "body": body, "labels": [LABEL]})
        if status >= 300:
            raise SystemExit(f"Could not open the warning issue (HTTP {status})")
        pin(data)
        if MENTIONS:
            post(f"/repos/{ISSUE_REPO}/issues/{data['number']}/comments",
                 {"body": "cc " + " ".join(MENTIONS) + 
                  " for awareness: this issue lists lookalike sites and repositories imitating "
                  f"{PROJECT}. It's updated automatically; no action needed."})
        return

    if body != tracker["body"]:
        status, _, _ = request("PATCH", f"/repos/{ISSUE_REPO}/issues/{tracker['number']}", {"body": body})
        if status >= 300:
            raise SystemExit(f"Could not update the warning issue (HTTP {status})")
    # Owners are mentioned in the repository table (see mentioned()), not in this comment
    if new_sites or new_repos or new_other or back or now_malicious:
        lines = ["**New entries found today:**", ""]
        lines += [f"- repository `{r}` is now listed as 🐛 malicious" for r in now_malicious]
        lines += [f"- website `{h}`" for h in new_sites]
        lines += [f"- `{k}` is back online after being taken down" for k in back]
        lines += [f"- misleading article on `{h}`" for h in new_other]
        lines += [f"- repository `{r}`" for r in new_repos]
        lines += ["", "The list above has been updated."]
        post(f"/repos/{ISSUE_REPO}/issues/{tracker['number']}/comments", {"body": "\n".join(lines)})


if __name__ == "__main__":
    try:
        main()
    except ts.SiteBlocked as e:
        summary(f"\nStopped: {e} may be blocking this runner. The Linux fallback job runs the scan instead.")
        raise SystemExit(3) from None
