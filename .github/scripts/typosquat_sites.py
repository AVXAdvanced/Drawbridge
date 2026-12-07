#!/usr/bin/env python3
"""Find websites that imitate this project's name or its GitHub Pages site,
and open a tracking issue in this repository for each one."""

import base64
import concurrent.futures as cf
import datetime
import email.utils
import html
import http.client
import io
import itertools
import json
import os
import re
import socket
import ssl
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bridgepatcher_tracker import Tracker  # noqa: E402
from typosquat_watch import (MAX_DIST, contains_name, fold, get, lev, paginate, request,  # noqa: E402
                             skeleton, summary, variants)
from user_agent import user_agent

ORIGINAL = os.environ["ORIGINAL_REPO"]
DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"
SITE_URL = os.environ.get("SITE_URL", "").strip()
KEYWORDS = os.environ.get("KEYWORDS", "").split()
CT_KEYWORDS = os.environ.get("CT_KEYWORDS", "").split()
TLDS = os.environ.get("TLDS", "com net org io app dev").split()
MARKERS = [fold(m.strip()) for m in os.environ.get("CONTENT_MARKERS", "").split("|") if m.strip()]
ALLOWLIST = {h.lower() for h in os.environ.get("ALLOWLIST", "").split()}
# Former names of the project (e.g. OpenCore-Legacy-Patcher-T2): a working website whose address
# contains one counts as a lookalike even if its page doesn't mention the project
FORMER_NAMES = os.environ.get("FORMER_NAMES", "").split()
# Words that lookalike download sites put around the name (get-oclp.com, oclp-download.net).
# They're added to the keywords as written, not to every typo of them.
AFFIXES = [a.lower() for a in os.environ.get("AFFIXES", "").split()]
# Hosting platforms where anyone can claim <name>.<platform> (oclp.netlify.app, oclp.itch.io).
# Those addresses share the platform's wildcard certificate, so they never show up in
# certificate-transparency logs or newly registered domain lists: they're checked directly.
PLATFORMS = [p.lower().lstrip(".") for p in os.environ.get("PLATFORMS", "").split()]
# Former official addresses of the project (e.g. oclp-t2.github.io). They no longer belong to it,
# so they are reported as soon as anything is published there again. While they're down
# (404 or no response) they're skipped. Their issues use their own marker (<host>#live), so a
# closed issue from an earlier check doesn't hide a site that goes live later.
FORMER_HOSTS = [h.lower() for h in os.environ.get("FORMER_HOSTS", "").split()]
FORMER_HOST_MARK = "former official address of this project, no longer ours"
# Known impersonation sites (full addresses, path included, e.g. a copycat fork's GitHub Pages
# project site). Like former addresses they're checked on every run, online or not: while they're
# down they're only listed in the run summary, and an issue is opened as soon as they serve a page.
KNOWN_SITES = os.environ.get("KNOWN_SITES", "").split()
KNOWN_SITE_MARK = "known impersonation site, on the watch list"
# Copycat repositories' websites: GitHub repos that present themselves as this project (found
# with REPO_QUERIES, plus the forks of this repo and their forks) are checked for a website of their own,
# their homepage link and their GitHub Pages project site. Those sites are watched like
# KNOWN_SITES: listed while down, an issue as soon as one serves a page.
REPO_QUERIES = [q.strip() for q in os.environ.get("REPO_QUERIES", "").split("|") if q.strip()]
CHECK_FORKS = os.environ.get("CHECK_FORKS", "true").lower() == "true"
ALLOWLIST_REPOS = {r.lower() for r in os.environ.get("ALLOWLIST_REPOS", "").split()}
COPYCAT_MARK = "website of a copycat repository"
# Quick runs only check FORMER_HOSTS, KNOWN_SITES and copycat repositories' websites (no
# lookalike, certificate, registration or web search), so a site going live is noticed within hours
QUICK_RUN = os.environ.get("QUICK_RUN", "false").lower() == "true"
# Newly registered domains: how many past days of registrations to check, and the
# names to look for in them (compared without dots, dashes or underscores)
NRD_DAYS = int(os.environ.get("NRD_DAYS", "3"))
NRD_KEYWORDS = [re.sub(r"[^a-z0-9]", "", k.lower()) for k in os.environ.get("NRD_KEYWORDS", "").split()]
# Content farms: sites under any domain name that scrape this project's releases, issues
# and PRs, often with fake "official" Dortania branding and ad overlays. They're found
# through a web search API (Brave Search), since their domains look nothing like ours.
# Without BRAVE_SEARCH_API_KEY this part is skipped.
SEARCH_QUERIES = [q.strip() for q in os.environ.get("SEARCH_QUERIES", "").split("|") if q.strip()]
BRAVE_KEY = os.environ.get("BRAVE_SEARCH_API_KEY", "").strip()
SEARCH_RESULTS = min(int(os.environ.get("SEARCH_RESULTS", "20")), 20)
# Forums, news and video sites that discuss the project legitimately; never flagged as farms
FARM_ALLOWLIST = {h.lower() for h in os.environ.get("FARM_ALLOWLIST", "").split()}
# Script and iframe sources of ad networks typical for scraped "download" pages
AD_NETWORKS = ("googlesyndication.com", "adsbygoogle", "doubleclick.net", "adservice.google",
               "propellerads", "popads.net", "popcash.net", "adsterra", "monetag", "a-ads.com",
               "hilltopads", "clickadu", "exoclick", "juicyads", "ezoic", "mediavine", "taboola",
               "outbrain", "revcontent", "mgid.com", "adcash", "onclickads", "galaksion")
# Pop-under, redirect and push-notification ad networks that malicious ads (fake payment pages,
# phishing logins, browser hijackers, notification spam) commonly come through. Mainstream networks
# (Google, Ezoic, Taboola, ...) are left out: they're in AD_NETWORKS and alone don't mark a site.
MALVERTISING = ("propellerads", "propeller-tracking", "popads.net", "popcash.net", "adsterra",
                "highperformanceformat", "profitablecpmrate", "effectivegatecpm", "toprevenuegate",
                "monetag", "hilltopads", "clickadu", "exoclick", "juicyads", "onclickads", "onclicka.",
                "galaksion", "adcash", "admaven", "ad-maven", "richads", "evadav", "rollerads",
                "pushground", "trafficstars", "zeropark", "clickaine", "realsrv.com", "popunder")
# Text that an honest page about this fork would contain
DISCLAIMERS = ("not affiliated", "unofficial", "independent community fork", "nicht mit dortania",
               "nicht offiziell", "inoffiziell")
LABEL = "typosquat-site"
# Misattributing articles: news and blog posts (often machine-translated editions such as
# en.soydemac.com) that present this fork's T2 support as news about Dortania's OpenCore Legacy
# Patcher, without naming BridgePatcher or saying it's an unofficial fork. Found through news
# feeds (Bing News, Google News; no key needed) and, with BRAVE_SEARCH_API_KEY, web search.
NEWS_QUERIES = [q.strip() for q in os.environ.get("NEWS_QUERIES", "").split("|") if q.strip()]
# Bing/Google News editions to search, as language-COUNTRY (each costs two requests per query)
NEWS_MARKETS = os.environ.get("NEWS_MARKETS", "en-US").split()
ARTICLE_LABEL = "misattributed-article"
# News sites always searched (through their WordPress search) even when no feed lists them
NEWS_SITES = [h.lower() for h in os.environ.get("NEWS_SITES", "").split()]
# Articles published before this date can't be about this fork's T2 support: until macOS Sequoia
# (announced 2024-06-10) dropped the 2018/2019 MacBook Air, every T2 Mac ran the current macOS
# officially, so there was no T2 support to report. Older OpenCore Legacy Patcher news (e.g. Ars
# Technica's 2023 article on Sonoma for 16-year-old Macs) is about Dortania's own releases.
T2_NEWS_SINCE = datetime.date.fromisoformat(os.environ.get("T2_NEWS_SINCE") or "2024-06-10")
# Language subdomains of translated editions (en.example.com); see edition_hosts()
EDITION_PREFIXES = os.environ.get("EDITION_PREFIXES", "en es de fr it pt br").split()
# Searched on WordPress news sites, through their REST API
SITE_SEARCHES = ["OpenCore Legacy Patcher", "OCLP T2"]
# The upstream project's names, as articles write them
OCLP_NAMES = re.compile(r"opencore[\s-]*legacy[\s-]*patcher|\boclp\b(?![\s-]*t2\b)")
T2_CHIP = re.compile(r"\bt2(?![0-9])")  # T2, T2s, T2-equipped
# Words that claim support or a new capability (English, Spanish, German, French, Italian, Portuguese).
# "compatible" claims it, the noun only names a topic ("Compatibilité Mac Intel, limites puce T2" -
# linformatique.org, 2026); "adds compatibility" still counts through "adds"
SUPPORT_CLAIM = re.compile(
    r"(?<!un)support|(?<!in)compatib(?!ilit|ilid)|now (?:works|runs)|\badds?\b|\bbrings?\b|expands?|extends?|unlocks?|"
    r"soport|admite|ampl[ií]a|llega|unterst[uü]tz|erweitert|bringt|prend en charge|prise en charge|"
    r"[ée]tend|ajoute|supporto|estende|aggiunge|suport|adiciona|amplia")
# Words that negate a claim or leave T2 Macs out; a sentence containing one doesn't count
# ("doesn't support T2", "schließt T2-Geräte aus", "excepto los Mac T2", "T2 Macs remain unsupported").
# Bare "unsupported" isn't one: "brings Tahoe to unsupported T2 Macs" is a claim.
EXCLUDED = re.compile(
    r"\bnot\b|n't\b|\bno\b(?!\s+mac)|\bwithout\b|\bexcept|\bexclud|\bnever\b|"
    r"\b(?:remains?|are|is|stays?|still|left)\s+unsupported|"
    r"\bnicht\b|\bkein|\bohne\b|\bau(?:ß|ss)er\b|ausgenommen|ausgeschlossen|schlie(?:ß|ss)t\b.*\baus\b|"
    r"\bsin\b|\bexcept[oa]\b|\bsalvo\b|\bexcluy|\bnunca\b|"
    r"\bsauf\b|\bsans\b|\bexclu|\bpas\b|\bne\b|"
    r"\bnon\b|\btranne\b|\beccetto\b|\bsenza\b|\besclu|"
    r"\bn[ãa]o\b|\bsem\b|\bexceto\b|\bexclui")
# Correction and update notes: they repeat a false claim only to withdraw it ("Update: This article
# originally said OpenCore Legacy Patcher would be an option for Intel Macs to run macOS 27. That has
# been corrected." — Cult of Mac, 2026). A sentence matching this, or right after one, isn't a claim.
RETRACTED = re.compile(
    r"\b(?:originally|previously|initially|earlier|first)\s+(?:said|stated|reported|claimed|suggested|wrote|"
    r"listed|mentioned|indicated|implied)\b|\b(?:earlier|previous|prior|original|older)\s+version\b|"
    r"\bcorrect(?:ed|ion)\b|\bretract|\b(?:erroneously|incorrectly|wrongly|mistakenly|falsely)\b|"
    r"\b(?:this|the)\s+(?:article|post|story)\s+(?:has\s+been|was)\s+(?:updated|amended|changed)|"
    r"urspr[uü]nglich|korrigiert|\bkorrektur|f[aä]lschlich|"
    r"\boriginalmente|\binicialmente|\bcorregid|\bcorrecci[oó]n|err[oó]neamente|"
    r"\binitialement|\bcorrig[ée]|\brectifi|par erreur|"
    r"\bcorrezione|\bper errore|\bcorrigid|\bcorre[cç][aã]o")
SENTENCE_END = re.compile(r"(?<=[.!?;])\s+|(?<=[。！？；])|\s+[|•·–—]\s+")
# Longer "sentences" are run-on text (lists, scripts, writing without punctuation); not judged
MAX_SENTENCE = 400
# A negation shortly before a claim word ("doesn't support", "no es compatible", "nicht unterstützt")
NEGATED = re.compile(r"(?:\bnot\b|n't\b|\bno\b|\bwithout\b|\bnicht\b|\bkein\w*|\bsin\b|\bpas\b|"
                     r"\bnon\b|\bn[ãa]o\b|\bsem\b|\bnunca\b|\bnever\b)[^.!?]{0,25}$")
# Text that credits the fork correctly; an article containing any of these isn't flagged
CREDITS = ("bridgepatcher", "bridge patcher", "unofficial", "not official", "fork", "bifurcaci",
           "no oficial", "inoffiziell", "nicht offiziell", "non officiel", "non ufficiale", "não oficial",
           "nao oficial", "albert m", "opencore-legacy-patcher-t2", "opencore legacy patcher t2", "oclp-t2",
           "oclp t2")
# Earlier real-world case against the upstream project, linked in every issue as a reference
PRIOR_CASE = ("For a real example of how such a site operated and was taken down, see Dortania's "
              "write-up on opencorelegacypatcher.com: "
              "https://github.com/dortania/OpenCore-Legacy-Patcher/issues/1120")
MARKER = "<!-- typosquat-site:{} -->"
UA = user_agent()
HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
DOWNLOAD_EXT = re.compile(r"\.(dmg|pkg|zip|app|exe|iso)(\?|#|$)", re.I)
# A link or button also counts as a download when its label says so, even if the URL has
# no file extension (e.g. a "Download macOS" button pointing to a GitHub releases page,
# a file host or the site's own /download page)
DOWNLOAD_WORDS = re.compile(
    r"download|herunterladen|t[ée]l[ée]charger|descargar|scaricare|baixar|pobierz|indir|"
    r"скачать|завантажити|下载|下載|ダウンロード|다운로드", re.I)
DOWNLOAD_PATH = re.compile(r"/(?:releases|downloads?)(?:/|$)", re.I)
DOWNLOAD_ATTR = re.compile(r"(?:^|\s)download(?:\s*=|\s|/|$)", re.I)
CLICKABLE = re.compile(r"<(a|button)\b([^>]*)>(.*?)</\1\s*>", re.I | re.S)
URL_ATTR = re.compile(r"""\b(?:href|data-href|data-url|data-link|data-download|formaction)\s*=\s*(["'])(.*?)\1""",
                      re.I | re.S)
JS_URL = re.compile(r"""(?:location(?:\.href)?\s*=|location\.(?:assign|replace)\s*\(|window\.open\s*\()\s*["'`]([^"'`]+)["'`]""",
                    re.I)
LABEL_ATTR = re.compile(r"""\b(?:title|aria-label|alt|class|id|value)\s*=\s*(["'])(.*?)\1""", re.I | re.S)
TAG = re.compile(r"<[^>]+>")

socket.setdefaulttimeout(10)


# --------------------------------------------------------------- network --

def resolve(host):
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, 443)})
    except (OSError, UnicodeError):
        return []


# With SITE_BLOCK_FALLBACK=true (the Windows job of the watch workflows), a site that blocks the runner
# (bot challenge or CDN block page, HTTP 429) or doesn't answer it at all (timeout, connection reset or
# refused: an IP block can look like that) stops the scan when it's about to be reported as down (see
# confirm_down()), before anything is filed, so the workflow's Linux fallback job checks it instead.
# Lookalike candidates that block the runner are only left out, as before: thousands are checked, and
# some always block GitHub's runners (Linux ones too), so stopping for them would hand nearly every run
# to Linux. The fallback itself has nowhere else to go, so there a blocked or silent site counts as down.
SITE_BLOCK_FALLBACK = os.environ.get("SITE_BLOCK_FALLBACK", "false").lower() == "true"
# Bot challenges and firewall block pages of the big CDNs (Cloudflare, Akamai, Sucuri, Imperva)
BLOCK_PAGE = re.compile(
    r"<title>\s*(?:Just a moment\.\.\.|Attention Required! \| Cloudflare)\s*</title>|challenges\.cloudflare\.com"
    r"|errors\.edgesuite\.net|Sucuri WebSite Firewall - Access Denied|Incapsula incident ID", re.I)


class SiteBlocked(BaseException):
    """A site that's about to be reported as down blocks the runner (SITE_BLOCK_FALLBACK). BaseException,
    so the scan's own "except Exception" error handling doesn't swallow it and file the site as down."""


# host -> why its last fetch() didn't get the site's own answer: a block page or 429 from that same
# host, or no answer although its name resolved (a name that doesn't resolve isn't noted: no IP block
# can cause that)
NO_ANSWER = {}


def no_answer(host, err):
    """Note why fetch() got no answer from host (err: the exception, or URLError's reason)."""
    network = isinstance(err, (OSError, http.client.HTTPException)) and not isinstance(err, socket.gaierror)
    NO_ANSWER[host] = f"{type(err).__name__}: {err}"[:120] if network else None


def confirm_down(host):
    """Call before reporting host as down. With SITE_BLOCK_FALLBACK, raises SiteBlocked when its last
    fetch() was blocked or got no answer (NO_ANSWER), so the Linux fallback checks it instead."""
    why = NO_ANSWER.get(host.lower())
    if SITE_BLOCK_FALLBACK and why:
        print(f"::notice::{host} looks down from this runner, but it may be blocking it ({why}); stopping so "
              f"the Linux fallback job checks it", flush=True)
        raise SiteBlocked(f"{host} ({why})")


def blocked(status, headers, body):
    """Whether an error response is a bot challenge or block page rather than the site's own answer."""
    return status == 429 or (status in (403, 503) and (
        (headers.get("cf-mitigated") or "").lower() == "challenge" or bool(BLOCK_PAGE.search(body))))


def fetch(url, limit=2_000_000, error_body=False):
    """GET a page without running anything. Returns (status, final_url, html).
    With error_body, the page sent along with an error status (e.g. a 404 page) is returned too.
    A block page or no answer is noted in NO_ANSWER (see confirm_down())."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    NO_ANSWER.pop(host, None)
    for ctx in (ssl.create_default_context(), ssl._create_unverified_context()):
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html"})
        try:
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                ctype = r.headers.get("Content-Type", "")
                body = r.read(limit) if ("html" in ctype or "text" in ctype) else b""
                NO_ANSWER.pop(host, None)  # answered on the retry without certificate verification
                return r.status, r.geturl(), body.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            NO_ANSWER.pop(host, None)
            body = ""
            final = e.geturl() or url
            if error_body or SITE_BLOCK_FALLBACK:
                try:
                    ctype = e.headers.get("Content-Type", "")
                    raw = e.read(limit or 65536) if ("html" in ctype or "text" in ctype) else b""
                    body = raw.decode("utf-8", "replace")
                except Exception:
                    pass
            # Only a block by the site itself: one after a redirect elsewhere (e.g. a gitlab.io name
            # that doesn't exist, sent on to gitlab.com's sign-in page) is another site's answer
            if blocked(e.code, e.headers, body) and (urllib.parse.urlsplit(final).hostname or "").lower() == host:
                NO_ANSWER[host] = f"HTTP {e.code} block page"
            return e.code, final, body if error_body else ""
        except urllib.error.URLError as e:
            no_answer(host, e.reason)
            if isinstance(e.reason, ssl.SSLError):
                continue  # retry once without certificate verification
            break
        except Exception as e:  # e.g. a timeout or reset while reading the page
            no_answer(host, e)
            break
    return None, url, ""


def fetch_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            # rdap.org and crt.sh rate-limit bursts: wait and retry instead of reporting "no data"
            if e.code not in (429, 502, 503, 504) or attempt == 3:
                raise
            wait = e.headers.get("retry-after")
            time.sleep(min(int(wait), 30) if wait and wait.isdigit() else 3 * (attempt + 1))


# ------------------------------------------------------------ discovery --

def site_info(owner, name):
    pages = get(f"/repos/{ORIGINAL}/pages") or {}
    url = SITE_URL or pages.get("html_url") or f"https://{owner}.github.io/{name}/"
    parts = urllib.parse.urlsplit(url)
    return url, parts.hostname.lower(), parts.path or "/"


# Latin letters that have a Cyrillic twin, for internationalized (IDN) lookalike domains
CYRILLIC_TWINS = {"a": "а", "c": "с", "e": "е", "i": "і", "j": "ј", "o": "о", "p": "р",
                  "s": "ѕ", "x": "х", "y": "у"}


def unpuny(host):
    """Show punycode labels (xn--...) the way browsers display them."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def homograph_variants(keyword):
    """The keyword with Cyrillic lookalike letters, encoded as punycode labels."""
    kw = keyword.lower()
    spelled = {kw[:i] + CYRILLIC_TWINS[c] + kw[i + 1:] for i, c in enumerate(kw) if c in CYRILLIC_TWINS}
    spelled.add("".join(CYRILLIC_TWINS.get(c, c) for c in kw))
    out = set()
    for v in spelled - {kw}:
        try:
            out.add(v.encode("idna").decode("ascii"))
        except UnicodeError:
            pass
    return out


def _flat(text):
    return re.sub(r"[^a-z0-9]", "", fold(text))


def former_name_in_host(host):
    """Former project names contained in a hostname (ignoring the TLD, separators and lookalike letters)."""
    flat = _flat("".join(unpuny(host).lower().split(".")[:-1]))
    return [n for n in FORMER_NAMES if _flat(n) and _flat(n) in flat]


def former_name_pages():
    """<former name>.github.io: GitHub Pages addresses anyone could claim with a former project name."""
    hosts = set()
    for n in FORMER_NAMES:
        for v in {n.lower(), n.lower().replace("-", "")}:
            if HOST_LABEL.match(v):
                hosts.add(f"{v}.github.io")
    return hosts


def _words(keyword):
    return [w for w in re.split(r"[-_.\s]+", keyword.lower()) if w]


def name_forms(keyword):
    """The keyword's words in every order, joined with and without dashes, each also as a plural:
    legacy-opencore-patcher, legacyopencorepatcher, opencorelegacypatchers, ... Typo variants
    alone miss these, because reordering words or adding a letter is more than two typos."""
    words = _words(keyword)
    orders = itertools.permutations(words) if len(words) <= 3 else [words]
    out = set()
    for order in orders:
        for sep in ("", "-"):
            v = sep.join(order)
            out.update((v, v + "s"))
    return {v for v in out if HOST_LABEL.match(v)}


def affixed(keyword):
    """The keyword with AFFIXES in front or behind: getoclp, oclp-download, ..."""
    words = _words(keyword)
    out = set()
    for base in {"".join(words), "-".join(words)}:
        for a in AFFIXES:
            for sep in ("", "-"):
                out.update((a + sep + base, base + sep + a))
    return {v for v in out if HOST_LABEL.match(v)}


def platform_of(host):
    """The hosting platform a host is a subdomain of (e.g. "netlify.app"), or ""."""
    return next((p for p in PLATFORMS if host.endswith("." + p)), "")


def domain_candidates(keywords):
    hosts = set()
    for kw in keywords:
        labels = {v for v in variants(kw) if HOST_LABEL.match(v)} | name_forms(kw) | affixed(kw)
        for v in labels | homograph_variants(kw):
            hosts.update(f"{v}.{tld}" for tld in TLDS)
        # Platform subdomains only for the name itself (GitHub account names: at most 39 characters)
        for v in name_forms(kw):
            hosts.update(f"{v}.{p}" for p in PLATFORMS if len(v) <= 39)
    return hosts


def ct_hosts(keyword):
    """Hostnames from certificate-transparency logs that contain the keyword."""
    q = urllib.parse.quote(f"%{keyword}%")
    url = f"https://crt.sh/?q={q}&output=json&exclude=expired&deduplicate=Y"
    for attempt in range(3):
        try:
            rows = fetch_json(url, timeout=90)
            names = set()
            for row in rows:
                for n in (row.get("name_value") or "").split("\n"):
                    n = n.strip().lower().lstrip("*.")
                    if n and "@" not in n:
                        names.add(n)
            return names
        except Exception as e:
            print(f"  crt.sh attempt {attempt + 1} for '{keyword}' failed: {e}")
            time.sleep(15)
    print(f"::warning::Certificate-transparency lookup for '{keyword}' failed; skipped this run.")
    return set()


def github_pages_candidates(site_host, site_path):
    """Lookalike <user>.github.io accounts that actually exist."""
    if not site_host.endswith(".github.io"):
        return {}
    user = site_host.split(".")[0]
    found = {}
    for v in variants(user):
        if v != user and HOST_LABEL.match(v) and get(f"/users/{v}"):
            found[f"{v}.github.io"] = site_path
    return found


def nrd_domains(days):
    """Domains registered in the last `days` days, from WhoisDS's free daily lists."""
    domains = set()
    today = datetime.datetime.now(datetime.timezone.utc).date()
    for back in range(1, days + 1):
        day = (today - datetime.timedelta(days=back)).isoformat()
        token = base64.b64encode(f"{day}.zip".encode()).decode()
        url = f"https://whoisds.com/whois-database/newly-registered-domains/{token}/nrd"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=90) as r:
                data = r.read()
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for name in z.namelist():
                    domains.update(line.strip().lower()
                                   for line in z.read(name).decode("ascii", "ignore").split())
        except Exception as e:
            print(f"::warning::Newly registered domain list for {day} unavailable: {e}")
    print(f"{len(domains)} newly registered domains checked")
    return domains


def nrd_match(domain):
    """True if the domain's name contains, or is a near-miss of, one of NRD_KEYWORDS."""
    label = re.sub(r"[^a-z0-9]", "", fold(unpuny(domain).split(".")[0]))
    for kw in NRD_KEYWORDS:
        if kw in label:
            return True
        dist = MAX_DIST if len(kw) >= 8 else 1  # short names only allow one typo
        if abs(len(label) - len(kw)) <= dist and (
                skeleton(label) == skeleton(kw) or lev(label, kw) <= dist):
            return True
    return False


# ------------------------------------------------------------ inspection --

def split_address(address):
    """("host", "/path/") for a watched address given as a URL or as host[/path]."""
    parts = urllib.parse.urlsplit(address if "://" in address else f"https://{address}")
    return (parts.hostname or "").lower(), parts.path or "/"


def watch_key(host, path):
    """Issue key for a watched address; "<host>#live" for a site root, as for former hosts."""
    return f"{host}{path.rstrip('/')}#live".lower()


# GitHub Pages' own error pages: the only answers that mean nothing is published at an address.
# Any other page, even one sent with HTTP 404 or saying "not found", is the owner's own page.
STOCK_PAGES_ERROR = re.compile(r"(?:site|page) not found\s*(?:&middot;|·)\s*github pages|"
                               r"there isn't a github pages site here|"
                               r"the site configured at this address does not contain the requested file", re.I)
SAYS_NOT_FOUND = re.compile(r"\b404\b|not found|page (?:doesn't|does not) exist|\blost\b", re.I)


def watched_state(host, status, page):
    """"down", "live" or "fake404" for a watched address.

    down: no response, or an error status with GitHub Pages' stock error page (or, off GitHub,
    an error page that shows nothing of the project). fake404: a page of the owner's own that
    claims "not found", by status or by content, e.g. a custom 404.html deployed to the account:
    the site is set up and can switch content at any moment. live: anything else."""
    if not status:
        confirm_down(host)
        return "down"
    if status >= 400:
        if not page.strip() or STOCK_PAGES_ERROR.search(page):
            confirm_down(host)
            return "down"
        if not host.endswith(".github.io"):
            low = fold(page)
            if not (any(m in low for m in MARKERS) or OCLP_NAMES.search(low) or DOWNLOAD_EXT.search(page)):
                confirm_down(host)
                return "down"  # an ordinary error page of some web host
        return "fake404"
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    heading = re.search(r"<h1[^>]*>(.*?)</h1>", page, re.I | re.S)
    shown = " ".join(TAG.sub(" ", x.group(1)) for x in (title, heading) if x)
    return "fake404" if SAYS_NOT_FOUND.search(shown) else "live"


def inspect_watched(host, path, mark, repo=None, need_marker=False, report_down=False):
    """A FORMER_HOSTS, KNOWN_SITES or copycat repository address: reported whenever it serves
    a page (with need_marker, only if the page names the project). While it's down (an error
    status or no response) it's only reported with report_down, once, as an offline site
    (key <address>#down); it gets its own issue (<address>#live) when it goes live."""
    status, final, page = fetch(f"https://{host}{path}", error_body=True)
    state = watched_state(host, status, page)
    if state == "down":
        print(f"Watched address {host}{path} is down ({status or 'no response'})")
        summary(f"- `{host}{path}` (watched" + (f", site of {repo}" if repo else "")
                + f"): down ({status or 'no response'})")
        if not report_down:
            return None
        return {
            "host": host, "url": f"https://{host}{path}", "status": status, "ips": resolve(host),
            "title": "", "markers": [mark], "download_hosts": [], "links_official": False,
            "new_registration": False, "down": True, "repo": repo,
            "key": watch_key(host, path).replace("#live", "#down"), "label": f"{host}{path.rstrip('/')}",
        }
    low = fold(page)
    if need_marker and state == "live" and not any(m in low for m in MARKERS):
        print(f"  {host}{path} ({repo}) is up but doesn't name the project; not reported")
        return None
    if state == "fake404":
        print(f"Watched address {host}{path} serves its own 'not found' page (HTTP {status}): fake 404")
        summary(f"- `{host}{path}` (watched): fake 404 (HTTP {status}, the owner's own page)")
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    return {
        "fake404": state == "fake404",
        "host": host, "url": final, "status": status, "ips": resolve(host),
        "title": re.sub(r"\s+", " ", html.unescape(title.group(1))).strip()[:150] if title else "",
        "markers": [mark] + [m for m in MARKERS if m in low],
        "download_hosts": sorted({describe_host(u) for u in download_links(page, final)}),
        "links_official": f"github.com/{ORIGINAL}".lower() in low,
        "new_registration": False, "key": watch_key(host, path),
        "label": f"{host}{path.rstrip('/')}", "repo": repo,
    }


def copycat_repos(original, our_owners=()):
    """Repositories (other than ours and allowlisted ones) that may present themselves as
    this project: REPO_QUERIES search results, and the forks of this repository (forks of forks too,
    marked in_network). our_owners are accounts whose repositories are this project's own: besides
    this repository's owner, in a fork the owners of its parent and of the original repository,
    so a fork's watch doesn't report the official project (e.g. its bridgepatcher.github.io website)."""
    owners = {original.split("/")[0].lower()} | {o.lower() for o in our_owners if o}
    repos = {}
    for q in REPO_QUERIES:
        _, data, _ = request("GET", f"/search/repositories?q={urllib.parse.quote(q)}&per_page=100")
        time.sleep(2.2)  # search API allows 30 requests per minute
        for item in (data or {}).get("items", []):
            repos.setdefault(item["full_name"].lower(), item)
    todo, walked = ([original] if CHECK_FORKS else []), set()
    while todo:
        for item in paginate(f"/repos/{todo.pop(0)}/forks?per_page=100&sort=newest"):
            key = item["full_name"].lower()
            if key in walked:
                continue
            walked.add(key)
            repos.setdefault(key, item)["in_network"] = True  # see deceives()
            if item.get("forks_count"):
                todo.append(item["full_name"])
    return {k: r for k, r in repos.items()
            if r["owner"]["login"].lower() not in owners and k not in ALLOWLIST_REPOS}


def copycat_sites(repos, site_host):
    """{(host, path): (repo, own_pages)} for the websites copycat repositories point to: the
    homepage link and, if Pages is on, <owner>.github.io/<repo>/. own_pages is True for a repo's
    own Pages address, which counts whatever it shows; other homepages only count if they name
    the project (a fork's owner may link a personal site). Forks copy their parent's homepage
    link, so an address is credited to the repo whose own Pages address it is."""
    own_sites, links = {}, {}
    for full, r in sorted(repos.items()):
        owner, name = r["owner"]["login"].lower(), r["name"]
        pages = f"{owner}.github.io"
        if allowed(pages, site_host):
            continue  # an allowlisted address (e.g. the official bridgepatcher.github.io) is never a copycat's
        own = (pages, "/") if name.lower() == pages else (pages, f"/{name}/")
        home = (r.get("homepage") or "").strip()
        if home:
            host, path = split_address(home)
            if host and not allowed(host, site_host) and host not in ("github.com", "www.github.com"):
                if host == pages and path.rstrip("/").lower() == own[1].rstrip("/").lower():
                    own_sites[own] = (r["full_name"], True)
                else:
                    links.setdefault((host, path), (r["full_name"], False))
        if r.get("has_pages"):
            own_sites[own] = (r["full_name"], True)
    sites = dict(own_sites)
    for (host, path), v in links.items():
        if (host, path.lower()) not in {(h, p.lower()) for h, p in sites}:
            # Another account's GitHub Pages project address counts as that repo's own site
            sites[(host, path)] = (v[0], host.endswith(".github.io") and path.strip("/") != "")
    return sites


def judged_as_fork(repo):
    """Is a copycat repository's website only listed when it deceives (see deceives())? So it is for
    this project's own forks, and for forks of other repositories not named after this project
    (found for a mention in their description or README): GitHub shows what they were forked from.
    Forks of other repositories named after it (e.g. a fork of Dortania's repository renamed
    "BridgePatcher") are typosquats, whose website is listed whatever it shows."""
    named = contains_name(repo.get("name") or "", [ORIGINAL.split("/")[1]] + FORMER_NAMES)
    return bool(repo.get("fork")) and (repo.get("in_network") or not named)


def deceives(r, repo, host):
    """Does the website of a fork (r: inspect_watched()'s result) deceive: does it serve a fake 404, or
    do its download links lead to someone else (see fork_downloads())?"""
    return bool(r.get("fake404") or (not r.get("down") and fork_downloads(r, repo, host)[0]))


def link_target(url, base):
    """Absolute URL of a link, or None for in-page, mail and script-only links."""
    url = html.unescape(url).strip()
    if not url or url.lower().startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    return urllib.parse.urljoin(base, url)


def describe_host(url):
    """Where a link leads: its host, plus the account for GitHub links."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "?").lower()
    if host in ("github.com", "www.github.com"):
        owner = parts.path.strip("/").split("/")[0]
        return f"github.com/{owner}" if owner else "github.com"
    return host


def download_links(page, base):
    """URLs of the links and buttons on a page that offer a download.

    A link counts if it points at an installer file, carries the `download`
    attribute, leads to a releases/download page, or is labelled as a download
    ("Download macOS", an icon with alt="Download", class="btn-download", ...),
    wherever it points to, GitHub included."""
    found = set()
    for _tag, attrs, inner in CLICKABLE.findall(page):
        urls = [u for _q, u in URL_ATTR.findall(attrs)] + JS_URL.findall(html.unescape(attrs))
        urls = [u for u in (link_target(u, base) for u in urls) if u]
        if not urls:
            continue
        label = " ".join([TAG.sub(" ", inner)] + [v for _q, v in LABEL_ATTR.findall(attrs + " " + inner)])
        labelled = bool(DOWNLOAD_WORDS.search(fold(html.unescape(label))) or DOWNLOAD_ATTR.search(attrs))
        for u in urls:
            if labelled or DOWNLOAD_EXT.search(u) or DOWNLOAD_PATH.search(urllib.parse.urlsplit(u).path):
                found.add(u)
    # Anything else on the page that points straight at an installer file
    for _q, u in URL_ATTR.findall(page):
        u = link_target(u, base)
        if u and DOWNLOAD_EXT.search(u):
            found.add(u)
    return found


# README download links (readme_download_links()): installers, file hosts and link shorteners
BIN_EXT = re.compile(r"\.(dmg|pkg|zip|app|exe|iso|7z|rar|tgz|tar\.gz)$", re.I)
FILE_HOSTS = ("mediafire.com", "mega.nz", "mega.io", "drive.google.com", "dropbox.com", "bit.ly",
              "tinyurl.com", "t.ly", "cutt.ly", "gofile.io", "pixeldrain.com", "workupload.com",
              "sourceforge.net", "anonfiles.com", "files.fm", "1drv.ms", "is.gd", "rebrand.ly")
GITHUB_HOSTS = ("github.com", "www.github.com", "raw.githubusercontent.com")
MD_LINK = re.compile(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\((https?://[^)\s]+)\)")


def host_in(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def readme_download_links(text, full, own=(), ok_hosts=()):
    """Where the download links and buttons in a README (text, of the repository full) point, as
    describe_host() names them, apart from the repository itself, the repositories in own and the
    hosts in ok_hosts. A link counts if it points at an installer or a file host, or is labelled as
    a download ("Download macOS"), wherever it leads, GitHub included."""
    urls = set(download_links(text, f"https://github.com/{full}/blob/HEAD/"))
    for label, url in MD_LINK.findall(text):
        if DOWNLOAD_WORDS.search(fold(label)) or BIN_EXT.search(urllib.parse.urlsplit(url).path):
            urls.add(url)
    for url in re.findall(r"""(?:\]\(|href\s*=\s*["'])(https?://[^)\s"'<>]+)""", text, re.I):
        parts = urllib.parse.urlsplit(url)
        if BIN_EXT.search(parts.path) or host_in((parts.hostname or "").lower(), FILE_HOSTS):
            urls.add(url)
    own = {full.lower()} | {r.lower() for r in own}
    found = set()
    for url in urls:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host or host_in(host, ok_hosts):
            continue
        if host in GITHUB_HOSTS:
            repo = "/".join(parts.path.strip("/").split("/")[:2]).lower()
            if repo in own:
                continue  # the repo's own files (its releases are checked separately) or an official one
        found.add(describe_host(url))
    return sorted(found)


def registrable(host):
    """example.co.uk / example.com for a host (rough: the last two labels, three for ccTLD-style
    second levels like co.uk); github.com/owner stays as it is."""
    if "/" in host:
        return host.lower()
    labels = host.lower().split(".")
    n = 3 if len(labels) > 2 and labels[-2] in ("co", "com", "net", "org", "ac", "gov", "edu") else 2
    return ".".join(labels[-n:])


# Download links that are fine on a fork's copy of a site (fork_downloads())
OFFICIAL_DOWNLOADS = ("github.com", "github.com/dortania", "github.com/bridgepatcher",
                      "dortania.github.io", "bridgepatcher.github.io")


def fork_downloads(r, repo, host):
    """(others, own) for the website of a fork (repo: owner/name) at host (r: inspect_watched()'s
    result): the download hosts that lead to someone else (file hosts, unrelated domains, other
    GitHub accounts), which makes it deceptive, and those that offer its owner's own builds (their
    GitHub releases, a domain of theirs), which derivatives do. Official places count as neither."""
    owner = repo.split("/")[0].lower()
    final = (urllib.parse.urlsplit(r["url"]).hostname or host).lower()
    own_domains = {registrable(host), registrable(final)}

    def owners(h):
        if h in (f"github.com/{owner}", host, final):
            return True
        base = registrable(h)
        return base in own_domains or re.sub(r"[^a-z0-9]", "", owner) in re.sub(r"[^a-z0-9]", "", base.split(".")[0])

    hosts = [h for h in r["download_hosts"] if h.lower() not in OFFICIAL_DOWNLOADS]
    return ([h for h in hosts if not owners(h.lower())],
            [h for h in hosts if owners(h.lower()) and h.lower() not in (host, final)])


def allowed(host, site_host):
    return host == site_host or any(host == a or host.endswith("." + a) for a in ALLOWLIST)


def inspect(host, path):
    ips = resolve(host)
    if not ips:
        return None
    status, final, page = fetch(f"https://{host}{path}")
    if not page:
        status, final, page = fetch(f"http://{host}{path}")
    if not page:
        return None
    low = fold(page)
    hits = [m for m in MARKERS if m in low]
    if not hits:
        former = former_name_in_host(host)
        if not former:
            return None  # resolves, but doesn't present itself as this project
        hits = [f"former project name in the address ({', '.join(former)})"]
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    dl_hosts = sorted({describe_host(u) for u in download_links(page, final)})
    return {
        "host": host, "url": final, "status": status, "ips": ips,
        "title": re.sub(r"\s+", " ", title.group(1)).strip()[:150] if title else "",
        "markers": hits, "download_hosts": dl_hosts,
        "links_official": f"github.com/{ORIGINAL}".lower() in low,
    }


# Registrant names that are only a privacy placeholder, not the real owner
REDACTED = re.compile(r"(?i)redact|privacy|private|protect|proxy|withheld|whois|not disclosed|"
                      r"masking|anonymi[sz]ed|gdpr|domains by|contact information|data restricted")


def rdap(host):
    """Registrar, abuse contact and registration date (best effort)."""
    domain = ".".join(host.split(".")[-2:])
    try:
        data = fetch_json(f"https://rdap.org/domain/{domain}")
    except Exception:
        return {}

    def vcard(entity, key):
        for item in (entity.get("vcardArray") or [None, []])[1]:
            if item and item[0] == key:
                return item[3]
        return None

    info = {}
    for ent in data.get("entities", []):
        if "registrant" in ent.get("roles", []):
            who = vcard(ent, "org") or vcard(ent, "fn")
            if isinstance(who, list):
                who = " ".join(str(w) for w in who if w)
            if who and not REDACTED.search(str(who)):
                info["registrant"] = str(who).strip()
        if "registrar" in ent.get("roles", []):
            info["registrar"] = vcard(ent, "fn")
            for sub in ent.get("entities", []):
                if "abuse" in sub.get("roles", []):
                    info["abuse"] = vcard(sub, "email")
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration":
            info["registered"] = ev.get("eventDate", "")[:10]
    info["nameservers"] = sorted({(ns.get("ldhName") or "").lower().rstrip(".")
                                  for ns in data.get("nameservers", []) if ns.get("ldhName")})
    return info


# --------------------------------------------------------- content farms --

def brave_search(query):
    """Result URLs for one query from the Brave Search API."""
    q = urllib.parse.urlencode({"q": query, "count": SEARCH_RESULTS, "safesearch": "off"})
    req = urllib.request.Request(f"https://api.search.brave.com/res/v1/web/search?{q}", headers={
        "Accept": "application/json", "X-Subscription-Token": BRAVE_KEY, "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read())
    except Exception as e:
        print(f"::warning::Web search for '{query}' failed: {e}")
        return []
    return [res.get("url") for res in (data.get("web") or {}).get("results", []) if res.get("url")]


def farm_candidates(site_host):
    """One result URL per host from the web search, minus allowlisted hosts."""
    if not SEARCH_QUERIES:
        return {}
    if not BRAVE_KEY:
        print("::notice::BRAVE_SEARCH_API_KEY not set; content-farm search skipped.")
        return {}
    urls = {}
    for query in SEARCH_QUERIES:
        for url in brave_search(query):
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if not host or allowed(host, site_host) or any(
                    host == a or host.endswith("." + a) for a in FARM_ALLOWLIST):
                continue
            urls.setdefault(host, url)
        time.sleep(1.2)  # free plan: about one request per second
    print(f"{len(urls)} hosts from web search to check for scraped content")
    return urls


def inspect_farm(host, url):
    """A search hit counts as a content farm when it shows this project's name AND at
    least one sign of misleading users: fake Dortania branding without a disclaimer,
    ad networks, or download buttons that lead away from GitHub."""
    status, final, page = fetch(url)
    if not page:
        return None
    low = fold(page)
    hits = [m for m in MARKERS if m in low]
    if not hits:
        return None
    ads = sorted({a for a in AD_NETWORKS if a in low})
    brand_claim = "dortania" in low and not any(d in low for d in DISCLAIMERS)
    dl_hosts = sorted({describe_host(u) for u in download_links(page, final)})
    foreign_dl = [h for h in dl_hosts if not (h.startswith("github.com") or h == host)]
    if not (ads or brand_claim or foreign_dl):
        return None  # mentions the project, but nothing points to deception
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    return {
        "host": host, "url": final, "status": status, "ips": resolve(host),
        "title": re.sub(r"\s+", " ", html.unescape(title.group(1))).strip()[:150] if title else "",
        "markers": hits, "download_hosts": dl_hosts,
        "links_official": f"github.com/{ORIGINAL}".lower() in low,
        "farm": True, "ads": ads, "brand_claim": brand_claim,
    }


# ------------------------------------------------ misattributing articles --

def main_content(page):
    """The article itself: the longest <article> block, else <main>, else the whole page.
    Keeps site menus, sidebars and related-post lists out of the judgement."""
    blocks = re.findall(r"<article\b[^>]*>(.*?)</article\s*>", page, re.I | re.S)
    if blocks:
        return max(blocks, key=len)
    m = re.search(r"<main\b[^>]*>(.*?)</main\s*>", page, re.I | re.S)
    return m.group(1) if m else page


def slugify(title):
    """The address slug blogs (WordPress and most others) make from a headline."""
    t = unicodedata.normalize("NFKD", fold(title))
    t = "".join(c for c in t if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+", "-", t).strip("-")


def site_family(host):
    """A news site without its language or www subdomain: en.soydemac.com -> soydemac.com."""
    labels = host.split(".")
    return ".".join(labels[1:]) if len(labels) > 2 and labels[0] in EDITION_PREFIXES + ["www"] else host


def edition_hosts(host):
    """Other language editions of a news site: es.example.com -> example.com, www.example.com,
    en.example.com, ... Translated editions usually keep the original's address path."""
    labels = host.split(".")
    base = ".".join(labels[1:]) if len(labels) > 2 and labels[0] in EDITION_PREFIXES + ["www"] else host
    return ({base, f"www.{base}"} | {f"{p}.{base}" for p in EDITION_PREFIXES}) - {host}


def wp_search(host, query):
    """(url, title) of a WordPress site's posts matching a query, via its public REST API."""
    q = urllib.parse.urlencode({"search": query, "per_page": 20, "_fields": "link,title"})
    try:
        posts = fetch_json(f"https://{host}/wp-json/wp/v2/posts?{q}", timeout=20)
    except Exception:
        return []
    if not isinstance(posts, list):
        return []
    return [(p["link"], html.unescape(((p.get("title") or {}).get("rendered")) or ""))
            for p in posts if isinstance(p, dict) and p.get("link")]


def page_text(page):
    """Visible text of an HTML page, folded (scripts, styles and tags removed)."""
    page = re.sub(r"<(script|style|noscript)\b.*?</\1\s*>", " ", page, flags=re.I | re.S)
    return re.sub(r"\s+", " ", fold(html.unescape(TAG.sub(" ", page))))


ISO_DATE = re.compile(r"\b((?:19|20)\d\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])")
DATE_META = re.compile(r"<meta\b[^>]*\b(?:property|name|itemprop)\s*=\s*[\"']?(?:article:published_time|"
                       r"og:article:published_time|datepublished|date|pubdate|publishdate|publish[-_]date|"
                       r"dc\.date(?:\.issued)?|parsely-pub-date|sailthru\.date)[\"'\s>][^>]*>", re.I)
URL_DATE = re.compile(r"/((?:19|20)\d\d)/(0[1-9]|1[0-2])(?:/(0[1-9]|[12]\d|3[01]))?/")


def _iso(text):
    m = ISO_DATE.search(text or "")
    try:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None
    except ValueError:
        return None


def published_date(page, url="", feed_date=""):
    """When an article was published: the page's metadata (article:published_time, JSON-LD
    datePublished, ...), else a /YYYY/MM/(DD/) address, else the news feed's date, else the
    first <time datetime> in the article. None if unknown."""
    if page:
        for tag in DATE_META.findall(page[:300_000]):
            m = re.search(r"\bcontent\s*=\s*[\"']([^\"']+)", tag, re.I)
            d = _iso(m.group(1)) if m else None
            if d:
                return d
        m = re.search(r"[\"']datePublished[\"']\s*:\s*[\"']([^\"']+)", page)
        if m and _iso(m.group(1)):
            return _iso(m.group(1))
    m = URL_DATE.search(urllib.parse.urlsplit(url).path or "")
    if m:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3) or 1))
    if feed_date:
        try:
            return email.utils.parsedate_to_datetime(feed_date).date()
        except (TypeError, ValueError):
            d = _iso(feed_date)
            if d:
                return d
    if page:
        m = re.search(r"<time\b[^>]*\bdatetime\s*=\s*[\"']([^\"']+)", main_content(page), re.I)
        if m:
            return _iso(m.group(1))
    return None


def page_lang(page):
    """Primary language a page declares in <html lang>, e.g. "en"; "" if none."""
    m = re.search(r"<html\b[^>]*\blang\s*=\s*[\"']?([A-Za-z]{2,3})", page or "", re.I)
    return m.group(1).lower() if m else ""


def not_a_claim(sentences, i):
    """sentences[i] asks a question ("Can OpenCore Legacy Patcher run macOS 27?") or belongs to a
    correction note (RETRACTED, in it or in the sentence before), so it states nothing."""
    sent = sentences[i].strip()
    return (sent.endswith(("?", "？")) or bool(RETRACTED.search(sent))
            or (i > 0 and bool(RETRACTED.search(sentences[i - 1]))))


def t2_claim(text, context=2):
    """The sentence in which `text` says OpenCore Legacy Patcher (gained) support for T2 Macs, or "":
    one that mentions T2 and a claim word and nothing that negates it or leaves T2 Macs out,
    with the project's name in it or in the `context` sentences around it."""
    sentences = [x for x in SENTENCE_END.split(text) if x.strip()]
    for i, sent in enumerate(sentences):
        if len(sent) > MAX_SENTENCE or not T2_CHIP.search(sent) or EXCLUDED.search(sent):
            continue
        if not_a_claim(sentences, i):
            continue
        if not any(not NEGATED.search(sent[max(0, c.start() - 40):c.start()])
                   for c in SUPPORT_CLAIM.finditer(sent)):
            continue
        if OCLP_NAMES.search(" ".join(sentences[max(0, i - context):i + context + 1])):
            return sent.strip()
    return ""


# Claims about Dortania's OpenCore Legacy Patcher that are false no matter who makes them, checked
# by the upstream tracker (this project's own watch only checks T2): (name, topic, what's wrong)
FALSE_CLAIMS = [
    ("macos27", re.compile(r"macos\s*27\b|golden\s*gate"),
     "says OpenCore Legacy Patcher runs macOS 27, which exists only for Apple silicon Macs"),
    ("apple-silicon", re.compile(r"apple[\s-]*silicon|\bm[1-5](?:\s*(?:pro|max|ultra))?[\s-]+(?:chip|mac|macbook|imac)|"
                                 r"\barm64\s+macs?\b|\barm[\s-]*macs?\b"),
     "says OpenCore Legacy Patcher supports Apple silicon Macs; it's made for Intel Macs only"),
]
# Words that let a claim run on: "runs", "lets you install", "boots" (besides SUPPORT_CLAIM)
RUN_CLAIM = re.compile(r"\bruns?\b|\binstall(?:s|ing)?\b|\bboots?\b|\bworks?\s+on\b|\bauf\b.{0,20}\binstallier|"
                       r"\bfunciona\b|\bfonctionne\b|\bfunziona\b")
# Where a sentence turns to something else ("adds Tahoe support, but macOS 27 is Apple-only")
CLAUSE_BREAK = re.compile(r"[,;:(]|\b(?:but|however|while|whereas|unlike|although|aber|jedoch|pero|aunque|"
                          r"mais|alors que|ma|mentre|mas|enquanto)\b")


def false_claim(text, names=None):
    """(name, what's wrong, sentence) for the first FALSE_CLAIMS claim in `text`, or None. The
    sentence must name the project, then a claim word, then the topic, in that order and in one
    clause, with nothing that negates or excludes it."""
    sentences = [x for x in SENTENCE_END.split(text) if x.strip()]
    for i, sent in enumerate(sentences):
        if len(sent) > MAX_SENTENCE or EXCLUDED.search(sent) or not_a_claim(sentences, i):
            continue
        for m in OCLP_NAMES.finditer(sent):
            tail = sent[m.end():m.end() + 200]
            for c in list(SUPPORT_CLAIM.finditer(tail)) + list(RUN_CLAIM.finditer(tail)):
                if NEGATED.search(tail[max(0, c.start() - 40):c.start()]) or CLAUSE_BREAK.search(tail[:c.start()]):
                    continue
                rest = tail[c.end():c.end() + 100]
                cut = CLAUSE_BREAK.search(rest)
                rest = rest[:cut.start()] if cut else rest
                for name, topic, what in FALSE_CLAIMS:
                    if (names is None or name in names) and topic.search(rest):
                        return name, what, sent.strip()
    return None


# Feed searches that returned no usable feed, as (feed, query, market, reason); article_candidates
# reports them in one warning instead of one per query and market.
FEED_FAILURES = []
XML_INVALID = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
BARE_AMP = re.compile(r"&(?!(?:[A-Za-z][A-Za-z0-9]*|#[0-9]+|#x[0-9A-Fa-f]+);)")
RSS_ITEM = re.compile(r"<item\b[^>]*>(.*?)</item>", re.S | re.I)
CDATA = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.S)


def _rss_field(block, tag):
    """(text, attributes) of the first <tag> in an RSS item's markup, or ("", {})."""
    m = re.search(rf"<{tag}\b([^>]*?)(?:/>|>(.*?)</{tag}\s*>)", block, re.S | re.I)
    if not m:
        return "", {}
    text = CDATA.sub(lambda c: c.group(1), m.group(2) or "")
    attrs = {k.lower(): html.unescape(v) for k, v in re.findall(r'([\w:-]+)\s*=\s*"([^"]*)"', m.group(1))}
    return html.unescape(re.sub(r"<[^>]+>", "", text)).strip(), attrs


def rss_items(raw):
    """[{title, link, pubDate, source, source_url}] of an RSS feed, or None if `raw` isn't one.

    Bing and Google sometimes answer a feed request with an empty body or an HTML page (a
    consent or bot check, or a market that redirects elsewhere), and Bing's feeds can carry bare
    `&` or control characters that make them not well-formed XML. Those used to fail the whole
    search; a feed that only has such flaws is now repaired or read item by item instead."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    text = text.lstrip("﻿ \t\r\n")
    if not re.search(r"<(?:rss|channel|item)\b", text[:4096], re.I):
        return None
    root = None
    for attempt in (text, BARE_AMP.sub("&amp;", XML_INVALID.sub("", text))):
        try:
            root = ET.fromstring(attempt.encode("utf-8"))
            break
        except ET.ParseError:
            continue
    items = []
    if root is not None:
        for item in root.iter("item"):
            src = item.find("source")
            items.append({
                "title": (item.findtext("title") or "").strip(),
                "link": (item.findtext("link") or "").strip(),
                "pubDate": (item.findtext("pubDate") or "").strip(),
                "source": (src.text or "").strip() if src is not None else "",
                "source_url": src.get("url", "") if src is not None else "",
            })
        return items
    for block in RSS_ITEM.findall(text):
        source, attrs = _rss_field(block, "source")
        items.append({
            "title": _rss_field(block, "title")[0],
            "link": _rss_field(block, "link")[0],
            "pubDate": _rss_field(block, "pubDate")[0],
            "source": source,
            "source_url": attrs.get("url", ""),
        })
    return items


def fetch_feed(name, url, query, market):
    """Items of the RSS feed at `url`, or [] (recorded in FEED_FAILURES) if there is none."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/rss+xml, application/xml;q=0.9, */*;q=0.1"})
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
    except Exception as e:
        FEED_FAILURES.append((name, query, market, str(e) or type(e).__name__))
        return []
    items = rss_items(raw)
    if items is None:
        FEED_FAILURES.append((name, query, market, "empty response" if not raw.strip() else "response is not an RSS feed"))
        return []
    return items


def bing_news(query, market):
    """(url, title, date) from Bing News' RSS feed; links carry the article URL in `url=`."""
    q = urllib.parse.urlencode({"q": query, "format": "rss", "mkt": market, "setlang": market.split("-")[0]})
    out = []
    for item in fetch_feed("Bing News", f"https://www.bing.com/news/search?{q}", query, market):
        link = item["link"]
        real = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query).get("url", [link])[0]
        out.append((real, item["title"], item["pubDate"]))
    return out


def google_news(query, market):
    """(url, title, source host, date) from Google News' RSS feed. Its links are Google
    redirects that need JavaScript, so these items are judged by title and source only."""
    lang, country = (market.split("-") + ["US"])[:2]
    q = urllib.parse.urlencode({"q": query, "hl": market, "gl": country, "ceid": f"{country}:{lang}"})
    out = []
    for item in fetch_feed("Google News", f"https://news.google.com/rss/search?{q}", query, market):
        host = (urllib.parse.urlsplit(item["source_url"]).hostname or "").lower()
        title = item["title"]
        if item["source"] and title.endswith(" - " + item["source"]):
            title = title[: -len(item["source"]) - 3]  # Google appends " - <site name>"
        out.append((item["link"], title, host, item["pubDate"]))
    return out


def report_feed_failures():
    """One warning for all feed searches that returned nothing usable, grouped by feed and reason."""
    if not FEED_FAILURES:
        return
    groups = {}
    for name, query, market, reason in FEED_FAILURES:
        groups.setdefault((name, reason), []).append(f"'{query}' ({market})")
    lines = [f"{name}: {reason} for {len(searches)} search(es): {', '.join(searches)}"
             for (name, reason), searches in sorted(groups.items())]
    print(f"::warning::{len(FEED_FAILURES)} news feed searches returned no feed%0A" + "%0A".join(lines))
    FEED_FAILURES.clear()


def article_candidates(site_host):
    """{host: (url, title, fetchable, feed date)} for news and search hits outside allowlisted sites."""
    found = {}

    def add(url, title, host=None, fetchable=True, date=""):
        host = (host or urllib.parse.urlsplit(url).hostname or "").lower()
        if not host or allowed(host, site_host) or any(host == a or host.endswith("." + a) for a in FARM_ALLOWLIST):
            return
        if host not in found or (fetchable and not found[host][2]):
            found[host] = (url, title, fetchable, date)

    for query in NEWS_QUERIES:
        for market in NEWS_MARKETS:
            for url, title, date in bing_news(query, market):
                add(url, title, date=date)
            for url, title, host, date in google_news(query, market):
                add(url, title, host, fetchable=False, date=date)
            time.sleep(1)
        if BRAVE_KEY:
            for url in brave_search(query):
                add(url, "")
            time.sleep(1.2)
    for host in NEWS_SITES:
        for query in SITE_SEARCHES:
            for url, title in wp_search(host, query):
                add(url, title)
    report_feed_failures()
    print(f"{len(found)} sites with news or search hits to check for misattribution")
    return found


def article_editions(hit, copycats, site_host, malvertising=False, false_claims=False):
    """Other language editions of a flagged article's site: the same address path on each
    edition host, and the edition's own WordPress search. A page only counts as an edition if
    that host serves it itself (no redirect to another host, as sites with catch-all subdomains
    do) and it's in another language than the article (or, without a declared language, has
    another headline), so www.example.com isn't an "edition" of example.com."""
    parts = urllib.parse.urlsplit(hit["url"])
    path = parts.path or "/"
    if (parts.hostname or "").lower() != hit["host"]:  # a Google News link: guess from the headline
        path = f"/{slugify(hit['title'])}/" if hit["title"] else "/"
    out = []
    for host in sorted(edition_hosts(hit["host"])):
        if allowed(host, site_host) or not resolve(host):
            continue
        tries = [(f"https://{host}{path}", "")] if path != "/" else []
        for query in SITE_SEARCHES:
            tries += wp_search(host, query)
        for url, title in tries:
            r = inspect_article(host, url, title, True, copycats, malvertising, false_claims)
            if r and not distinct_edition(hit, host, r):
                r = None
            if r:
                r["edition_of"] = hit["host"]
                out.append(r)
                break
    return out


def distinct_edition(hit, host, r):
    """r is really another edition of hit's article, served by `host` (see article_editions)."""
    if (urllib.parse.urlsplit(r["url"]).hostname or "").lower() != host:
        return False
    if hit.get("lang") and r.get("lang"):
        return hit["lang"] != r["lang"]
    return fold(r.get("title") or "") != fold(hit.get("title") or "")


def inspect_article(host, url, title, fetchable, copycats, malvertising=False, false_claims=False, feed_date=""):
    """An article that presents T2 support as OpenCore Legacy Patcher news without crediting
    this fork. Judged on the page when it can be fetched, otherwise on the headline.
    With malvertising, also any article about the project on a page that loads ad networks
    malicious ads come through (MALVERTISING), whatever it says. With false_claims, also articles
    making one of the FALSE_CLAIMS about Dortania's project (macOS 27, Apple silicon)."""
    status, final, page = fetch(url) if fetchable else (None, url, "")
    if not fetchable and title:
        # Google News only gives a headline: try the address blogs derive from it
        guess = f"https://{host}/{slugify(title)}/"
        g_status, g_final, g_page = fetch(guess)
        if g_page and g_status and g_status < 400 and slugify(title)[:40] in slugify(page_text(g_page)):
            status, final, page = g_status, g_final, g_page
    if page:
        m = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
        title = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip() if m else title
    text = page_text(main_content(page)) if page else ""
    head = fold(title)
    claim = t2_claim(head) or t2_claim(text)
    if claim and any(c in head or c in text for c in CREDITS):
        claim = ""  # names the fork or says it's unofficial
    published = published_date(page, final or url, feed_date)
    if claim and published and published < T2_NEWS_SINCE:
        claim = ""  # older than any T2 support to report: Dortania's own news
    low = fold(page)
    mal = sorted({n.rstrip(".") for n in MALVERTISING if n in low})
    wrong = (false_claim(head) or false_claim(text)) if false_claims else None
    if claim:
        kind = "misattribution"
    elif wrong:
        kind, claim = "false-claim", wrong[2]
    elif malvertising and mal and (OCLP_NAMES.search(head) or OCLP_NAMES.search(text)):
        kind = "malvertising"
    else:
        return None
    linked = sorted({f"{o}/{n}" for o, n in re.findall(r"github\.com/([\w.-]+)/([\w.-]+)", low)})
    return {
        "host": host, "url": final, "status": status, "ips": resolve(host), "title": title[:200],
        "markers": [], "download_hosts": sorted({describe_host(u) for u in download_links(page, final)}) if page else [],
        "links_official": f"github.com/{ORIGINAL}".lower() in low,
        "article": True, "claim": claim[:400], "judged_on": "page" if page else "headline",
        "dortania": "dortania" in low or "dortania" in head,
        "copycat_links": [r for r in linked if r.lower() in copycats],
        "ads": sorted({a for a in AD_NETWORKS if a in low}),
        "malvertising": mal, "kind": kind, "false_claim": wrong[1] if wrong and kind == "false-claim" else "",
        "lang": page_lang(page), "published": published.isoformat() if published else "",
        "key": f"article:{host}",
    }


def find_articles(site_host, copycats, extra=(), malvertising=False, false_claims=False):
    """Misattributing articles, one result per site with all its language editions in
    r["editions"] (keyed article:<site>). `extra` adds (url, title) pairs to re-check,
    e.g. articles found on earlier runs that today's feeds don't list."""
    arts = article_candidates(site_host)
    for url, title in extra:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if host and host not in arts:
            arts[host] = (url, title, True, "")
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        hits = [r for r in ex.map(lambda kv: inspect_article(kv[0], *kv[1][:3], copycats, malvertising,
                                                             false_claims, feed_date=kv[1][3]), arts.items()) if r]
    # Translated editions (en.soydemac.com for soydemac.com) rarely show up in news feeds
    known = {r["host"] for r in hits}
    for hit in list(hits):
        for r in article_editions(hit, copycats, site_host, malvertising, false_claims):
            if r["host"] not in known:
                known.add(r["host"])
                hits.append(r)
    families = {}
    for r in sorted(hits, key=lambda r: (bool(r.get("edition_of")), r["host"])):
        families.setdefault(site_family(r["host"]), []).append(r)
    out = []
    for family, group in families.items():
        main_hit = group[0]
        main_hit["key"] = f"article:{family}"
        main_hit["family"] = family
        main_hit["editions"] = [(r["host"], r["url"], r["title"]) for r in group[1:]]
        main_hit.pop("edition_of", None)
        out.append(main_hit)
    return out



# ----------------------------------------------------------------- texts --




def tracker_entry(r, tracker):
    """(section, key, info) of a result for the tracker issue."""
    shown = unpuny(r["host"])
    if r.get("article"):
        family = r.get("family", r["host"])
        if r.get("kind") == "false-claim":
            what = f"{r['false_claim']}: “{r['title'] or r['claim'][:140]}”"
        elif r.get("kind") == "malvertising":
            what = f"article about the project on a page with risky ads: “{r['title']}”"
        else:
            what = (f"presents BridgePatcher's T2 support as news about Dortania's OpenCore Legacy Patcher, "
                    f"without naming BridgePatcher: “{r['title']}”")
        hosts = [h for h, _u, _t in r.get("editions", [])]
        what += f" ({r['url']})"
        if hosts:
            what += f". Also in {len(hosts)} other language edition(s): {', '.join(hosts)}"
        if r.get("copycat_links"):
            what += f". Links to copycat repos: {', '.join(r['copycat_links'])}"
        if r.get("malvertising"):
            what += f". Risky ad networks: {', '.join(r['malvertising'])}"
        return "articles", family, {"name": family, "source": "misattributed-article", "what": what}
    key = norm_watch_key(r)
    label = r.get("label", r["host"])
    marks = [m for m in r.get("markers", []) if m not in (FORMER_HOST_MARK, KNOWN_SITE_MARK, COPYCAT_MARK)]
    if r.get("down"):
        status = f"⚪ set up, offline for now ({'HTTP ' + str(r['status']) if r['status'] else 'no response'})"
    elif r.get("fake404"):
        status = f"🟠 fake 404 (HTTP {r['status']})"
    elif r.get("farm"):
        status = "🟢 content farm"
    else:
        status = f"🟢 online (HTTP {r['status']})" if r.get("status") else "🟢 registered"
    parts = []
    if r.get("markers") and r["markers"][0] == FORMER_HOST_MARK:
        parts.append("former official address of this project, no longer ours")
    if r.get("markers") and r["markers"][0] == KNOWN_SITE_MARK:
        parts.append("known impersonation site")
    if r.get("repo"):
        parts.append(f"site of the copycat repo {r['repo']}")
    if r.get("title"):
        parts.append(f"“{r['title']}”")
    if marks:
        parts.append("names the project")
    if r.get("new_registration"):
        parts.append(f"domain registered in the last {NRD_DAYS} days")
    if r.get("download_hosts"):
        parts.append(f"downloads point to {', '.join(r['download_hosts'])}")
    if r.get("ads"):
        parts.append(f"ads: {', '.join(r['ads'])}")
    if shown != r["host"]:
        parts.append(f"shown in browsers as {shown}")
    prior = tracker.entry("sites", key) or {}
    report = prior.get("report")
    if not report:
        if r["host"].endswith(".github.io"):
            report = "GitHub: Report repository / Block or report on the account"
        elif platform_of(r["host"]):
            report = f"{platform_of(r['host'])} (its report form)"
        else:
            reg = rdap(r["host"]) if not DRY_RUN else {}
            report = (f"{reg.get('registrar') or 'registrar'} ({reg.get('abuse') or 'abuse contact unknown'}), "
                      "hosting provider, Google Safe Browsing")
    return "sites", key, {"name": label, "source": "typosquat-site", "status": status,
                          "what": "; ".join(parts) or "lookalike name", "report": report}


def mark_fake_404_repos(tracker, results, checked):
    """A repository whose website serves a fake 404 (its own "not found" page: the site is set up
    and can switch to real content at any moment) is malicious: its tracker entry gets the reason
    in fake_404 (see bridgepatcher_tracker.MALICIOUS), and is added if no watch lists it yet. checked:
    the repositories whose sites this run looked at; their reason is cleared once the fake 404 is gone."""
    fake = {}
    for r in results:
        if r.get("fake404") and r.get("repo"):
            reason = (f"its site {r.get('label', r['host'])} serves its own 'not found' page "
                      f"(HTTP {r['status']}), so it can switch to real content at any moment")
            fake.setdefault(r["repo"].lower(), (r["repo"], reason))
    for key, (name, reason) in sorted(fake.items()):
        if tracker.dismissed(key):
            continue
        if tracker.entry("repos", key):
            tracker.upsert("repos", key, {"fake_404": reason})
        else:
            tracker.upsert("repos", key, {"name": name, "source": "typosquat-site", "status": "⚠️ suspicious",
                                          "what": reason, "fake_404": reason})
    for key in sorted(tracker.keys("repos") & checked - set(fake)):
        e = tracker.entry("repos", key)
        if e.get("fake_404"):
            info = {"fake_404": ""}
            if e.get("source") == "typosquat-site":  # listed only for its fake 404
                info["status"] = "✅ its site no longer serves a fake 404"
            tracker.upsert("repos", key, info)


def norm_watch_key(r):
    return re.sub(r"#(live|down)$", "", (r.get("key") or r["host"]).lower()).rstrip("/")


# ------------------------------------------------------------------ main --

def main():
    repo = get(f"/repos/{ORIGINAL}")
    owner, name = repo["owner"]["login"], repo["name"]
    site_url, site_host, site_path = site_info(owner, name)
    keywords = KEYWORDS or [name.lower(), name.lower().replace("-", "")]

    summary(f"## Lookalike site scan for `{site_url}`" + (" (dry run)" if DRY_RUN else ""))

    targets, new_regs = {}, set()
    if QUICK_RUN:
        print("QUICK_RUN: checking only FORMER_HOSTS, KNOWN_SITES and copycat repositories' websites")
    else:
        targets = {h: "/" for h in domain_candidates(keywords)}
        for kw in CT_KEYWORDS:
            for h in ct_hosts(kw):
                targets.setdefault(h, "/")
        targets.update(github_pages_candidates(site_host, site_path))
        for h in former_name_pages():
            targets.setdefault(h, "/")
        new_regs = {d for d in nrd_domains(NRD_DAYS) if nrd_match(d)} if NRD_KEYWORDS else set()
        for h in new_regs:
            targets.setdefault(h, "/")
        targets = {h: p for h, p in targets.items() if not allowed(h, site_host)}
    print(f"{len(targets)} hostnames to check")

    with cf.ThreadPoolExecutor(max_workers=48) as ex:
        results = [r for r in ex.map(lambda hp: inspect(*hp), targets.items()) if r]

    # Content farms under unrelated domain names, found through web search
    farm_urls = {} if QUICK_RUN else {h: u for h, u in farm_candidates(site_host).items()
                                       if h not in {r["host"] for r in results}}
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        results += [r for r in ex.map(lambda hu: inspect_farm(*hu), farm_urls.items()) if r]

    # A lookalike domain registered in the last few days counts even before it shows
    # any content, so it's caught before it goes live.
    found_hosts = {r["host"] for r in results}
    for r in results:
        r["new_registration"] = r["host"] in new_regs
    for host in sorted(new_regs - found_hosts):
        if allowed(host, site_host):
            continue
        results.append({
            "host": host, "url": f"http://{host}/", "status": None, "ips": resolve(host),
            "title": "", "markers": [], "download_hosts": [], "links_official": False,
            "new_registration": True,
        })

    # Former official addresses and known impersonation sites are checked every run and
    # reported once something is published there (again). Their issues use their own key
    # (<address>#live), so a closed issue from an earlier finding doesn't hide them.
    watched = [(h, FORMER_HOST_MARK) for h in FORMER_HOSTS] + [(u, KNOWN_SITE_MARK) for u in KNOWN_SITES]
    by_host = {r["host"]: r for r in results if not r.get("farm")}
    for address, mark in watched:
        host, path = split_address(address)
        if not host:
            print(f"::warning::Can't read watched address '{address}'; skipped")
            continue
        if path == "/" and host in by_host:  # already found by the lookalike scan
            r = by_host[host]
            r["markers"].insert(0, mark)
            r["key"] = watch_key(host, path)
            continue
        r = inspect_watched(host, path, mark, report_down=mark == KNOWN_SITE_MARK)
        if r:
            results.append(r)

    # Websites of copycat repositories (their homepage link or GitHub Pages site)
    watched_keys = {watch_key(*split_address(a)) for a, _ in watched}
    # In a fork, the official repository (and the fork's parent) is ours too, not a copycat
    upstream = {(repo.get(k) or {}).get("owner", {}).get("login", "") for k in ("parent", "source")}
    repos = copycat_repos(ORIGINAL, upstream)

    # Articles presenting this fork's T2 support as OpenCore Legacy Patcher news (daily runs only)
    if not QUICK_RUN and NEWS_QUERIES:
        results += find_articles(site_host, set(repos))
    all_sites = copycat_sites(repos, site_host)
    for r in results:  # a KNOWN_SITES entry that is also a copycat repo's site: name the repo
        if r.get("key") and not r.get("repo"):
            for hp, (repo, _own) in all_sites.items():
                if watch_key(*hp).split("#")[0] == r["key"].split("#")[0]:
                    r["repo"] = repo
    sites = {hp: v for hp, v in all_sites.items() if watch_key(*hp) not in watched_keys}
    print(f"{len(repos)} copycat repositories, {len(sites)} websites of theirs to check")
    by_key = {r.get("key", r["host"]): r for r in results}
    harmless = set()  # tracker keys of forks' websites that deceive nobody
    for (host, path), (repo, own_pages) in sites.items():
        key = watch_key(host, path)
        if key in by_key or (path == "/" and host in by_key):  # already found by the lookalike scan
            hit = by_key.get(key) or by_key[host]
            hit["markers"].insert(0, COPYCAT_MARK)
            hit.update(key=key, repo=repo)
            continue
        fork = judged_as_fork(repos.get(repo.lower()) or {})
        r = inspect_watched(host, path, COPYCAT_MARK, repo=repo, need_marker=not own_pages,
                            report_down=own_pages and host.endswith(".github.io") and not fork)
        if r and fork and not deceives(r, repo, host):
            print(f"  {host}{path} ({repo}): a fork's site that deceives nobody; not reported")
            harmless.add(re.sub(r"#(live|down)$", "", key).rstrip("/"))
            continue
        if r:
            r["fork"] = fork  # a fork's site goes in the lookalike issue (see bridgepatcher_tracker.is_lookalike())
            results.append(r)
            by_key[key] = r

    # Findings go into the tracker issue (bridgepatcher_tracker.py), one entry per site or article
    tracker = Tracker("lookalike-site watch", DRY_RUN)
    if tracker.paused:
        summary("The tracker issue is closed, so the watch is paused. Reopen it to resume.")
        return
    new = 0
    for r in sorted(results, key=lambda r: r["host"]):
        section, key, info = tracker_entry(r, tracker)
        if r.get("fork") and section == "sites":
            info["fork"] = True
        watched = bool(set(r.get("markers") or []) & {FORMER_HOST_MARK, KNOWN_SITE_MARK, COPYCAT_MARK})
        if tracker.dismissed(key) and not (watched and info.get("status", "")[:1] in ("🟢", "🟠")):
            continue
        existing = tracker.entry(section, key)
        if existing and existing.get("source") not in (None, "typosquat-site", "misattributed-article", "sites"):
            continue  # listed by another watch
        if not existing:
            new += 1
            summary(f"- **{info['name']}** ({section[:-1]}) — {info.get('status', '')} {info['what'][:200]}")
        if not DRY_RUN:
            watched = bool(set(r.get("markers") or []) & {FORMER_HOST_MARK, KNOWN_SITE_MARK, COPYCAT_MARK})
            tracker.upsert(section, key, info, revive_when_online=watched)
    if not DRY_RUN:
        mark_fake_404_repos(tracker, results, {repo.lower() for repo, _own in all_sites.values()})
        # Forks' websites listed before that deceive nobody drop off the list a few days after this
        for key in sorted(harmless):
            if (tracker.entry("sites", key) or {}).get("source") == "typosquat-site":
                tracker.upsert("sites", key, {"status": "✅ a fork's site that deceives nobody (forks' sites are "
                                                         "only listed for a fake 404 or someone else's downloads)"})
    tracker.save()
    summary(f"\n{new} new lookalike sites or articles found ({len(results)} matching in total).")


if __name__ == "__main__":
    try:
        main()
    except SiteBlocked as e:
        summary(f"\nStopped: {e} may be blocking this runner. The Linux fallback job runs the scan instead.")
        raise SystemExit(3) from None
