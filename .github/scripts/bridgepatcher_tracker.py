#!/usr/bin/env python3
"""One public tracker issue for everything this project's watches find (copied and impersonating
repositories, lookalike websites, misleading articles), instead of one issue per finding.

Each watch records what it found with Tracker.upsert() and calls Tracker.save() at the end. save()
re-reads the issue right before writing, so watches running at the same time don't overwrite each
other's entries. New entries (and watched sites that go online) get one comment per run, so people
who subscribe to the issue are notified.

Maintainers (owner, members, collaborators) handle entries with a comment on the issue:
  /dismiss <name> <reason>   false positive or handled: hidden, and never listed again
  /undismiss <name>          list it again
Closing the issue pauses the watches; reopening it resumes them. An issue that lists nothing right now is
closed by the watches themselves and reopened when something is listed again (see
lookalike_triage.write_tracker()); that doesn't pause them.

On its first run the tracker imports the per-finding issues the watches used to open (open ones
as entries, closed ones as dismissed, with the maintainer's closing comment as the reason).
"""

import base64
import datetime
import json
import os
import re

import lookalike_triage as triage
from lookalike_triage import (  # noqa: F401 (MAINTAINERS is imported from here, see cleanup_old_issues.py)
    COMMAND,
    MAINTAINERS,
)
from typosquat_watch import paginate, post, request

ORIGINAL = os.environ["ORIGINAL_REPO"]
LABEL = "lookalike-tracker"
MARKER = "<!-- bridgepatcher-tracker -->"
STATE_RE = re.compile(r"<!-- tracker-state:([A-Za-z0-9+/=]*) -->")
TITLE = "⚠️ Typosquatting: fake BridgePatcher repositories and websites, and misleading articles"
# Lookalikes that aren't typosquats (forks, impersonations by description, websites of forks) get an
# issue of their own, rendered from the state kept in the typosquatting issue (see is_lookalike())
LOOKALIKE_LABEL = "bridgepatcher-lookalikes"
LOOKALIKE_MARKER = "<!-- bridgepatcher-lookalikes -->"
LOOKALIKE_TITLE = "⚠️ Lookalikes of BridgePatcher: malicious forks, impersonations and their websites"
SECTIONS = ("repos", "sites", "articles")
TODAY = datetime.date.today().isoformat()
# Entries no watch has seen for this long are dropped
FORGET_DAYS = int(os.environ.get("TRACKER_FORGET_DAYS", "90"))
# Entries resolved (✅) this many days in a row are dropped
RESOLVED_DAYS = int(os.environ.get("TRACKER_RESOLVED_DAYS", "3"))
# Entries deleted or made private (🔴) this many days in a row move to *Dismissed or handled*
# (they come back if they go online again)
HANDLED_DAYS = int(os.environ.get("TRACKER_HANDLED_DAYS", "1"))
# Fields of a repository entry that make it malicious while they hold a reason (set and cleared by
# the watches): what each one is called in the Status column
MALICIOUS = {
    "malware": "malware found in its code or release",  # typosquat watches (lookalike_malware.py)
    "license_ignored": "ignores the license notice",  # typosquat watch
    "fake_version": "claims another version than its code",  # typosquat watch
    "version_jump": "sudden version change",  # typosquat watch
    "fake_release": "its release ships something else than it shows",  # typosquat watch
    "fake_404": "its site serves a fake 404",  # lookalike-site watch
    "unreleased_version": "passes off an unreleased version as official",  # upstream typosquat watch
    "misleading_readme": "its README misleads people",  # typosquat watch, forks (malicious_forks.py)
}
# The per-finding issues the watches used to open: label -> marker pattern
OLD_ISSUES = {
    "typosquat": re.compile(r"<!-- typosquat:(\S+) -->"),
    "typosquat-site": re.compile(r"<!-- typosquat-site:(\S+) -->"),
    "misattributed-article": re.compile(r"<!-- typosquat-site:(\S+) -->"),
    "impersonation": re.compile(r"<!-- impersonation:(\S+) -->"),
}


def online(status):
    return str(status or "").startswith(("🟢", "🟠"))


def status_of(entry):
    """An entry's Status column: 🐛 malicious while one of its MALICIOUS fields holds a reason,
    followed by what the watch reports otherwise (unless that only said active or suspicious)."""
    status = str(entry.get("status") or "")
    why = [label for field, label in MALICIOUS.items() if entry.get(field)]
    if not why or status.startswith(("🔴", "✅")):
        return status
    rest = "" if status.startswith(("🟢", "⚠️ suspicious")) or not status else f" · {status}"
    return f"🐛 malicious ({'; '.join(why)}){rest}"


def people(entry):
    """" (by @owner, @author)" after a repository: the people behind it, as
    typosquat_watch.their_authors() found them, mentioned so they're notified. Anything that
    isn't a GitHub login is left out."""
    logins = [p for p in entry.get("people") or [] if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", p)]
    return f" (by {', '.join(f'@{p}' for p in logins)})" if logins else ""


def cell(text, limit=300):
    text = re.sub(r"\s+", " ", str(text or "")).replace("|", "\\|").replace("`", "'").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def norm_key(key):
    """Entry key: lowercase, without the old issue keys' #live / #down suffix or trailing slash."""
    return re.sub(r"#(live|down)$", "", key.strip().lower()).rstrip("/")


def old_key(raw):
    """(section, key) for a marker of an old per-finding issue."""
    key = norm_key(raw)
    if key.startswith("article:"):
        return "articles", key[len("article:"):]
    if re.fullmatch(r"[\w.-]+/[\w.-]+", key) and "." not in key.split("/")[0]:
        return "repos", key  # owner/repo (a site key has a dot in its host)
    return "sites", key


def is_lookalike(section, entry):
    """Does an entry go in the lookalike issue instead of the typosquatting one? Forks (listed when
    malicious), repositories presenting themselves as the project in their description without its name
    (impersonation watch), repositories listed only for their website's fake 404, and websites of forks
    or impersonating ones. Copies found by an imitating name, lookalike domains and articles stay."""
    if section == "repos":
        return entry.get("source") in ("fork", "impersonation", "typosquat-site")
    if section == "sites":
        return bool(entry.get("fork")) or entry.get("source") == "impersonation"
    return False


def dismissed_lookalike(key, d):
    """is_lookalike() for an entry in the *Dismissed or handled* list."""
    if "lookalike" in d:
        return bool(d["lookalike"])
    section = "repos" if re.fullmatch(r"[\w.-]+/[\w.-]+", key) and "." not in key.split("/")[0] else "sites"
    return is_lookalike(section, d.get("entry") or {})


def find_issue(label=LABEL, marker=MARKER):
    status, _, _ = request("GET", f"/repos/{ORIGINAL}/issues?labels={label}&state=all&per_page=100")
    if status >= 300:
        raise SystemExit(f"Could not look up the tracker issue (HTTP {status}); try again later.")
    for issue in paginate(f"/repos/{ORIGINAL}/issues?labels={label}&state=all&per_page=100"):
        if marker in (issue.get("body") or "") and "pull_request" not in issue:
            return issue
    return None


def load_state(body):
    m = STATE_RE.search(body or "")
    state = json.loads(base64.b64decode(m.group(1))) if m else {}
    for k in SECTIONS + ("dismissed",):
        state.setdefault(k, {})
    return state


def migrate_old_issues():
    """State built from the per-finding issues the watches used to open."""
    state = load_state("")
    for label, pattern in OLD_ISSUES.items():
        for issue in paginate(f"/repos/{ORIGINAL}/issues?labels={label}&state=all&per_page=100"):
            m = pattern.search(issue.get("body") or "")
            if not m or "pull_request" in issue:
                continue
            section, key = old_key(m.group(1))
            title = issue["title"].split(": ", 1)[-1]
            if issue["state"] == "closed":
                reason = "closed as handled"
                for c in reversed(paginate(f"/repos/{ORIGINAL}/issues/{issue['number']}/comments?per_page=100")):
                    if c.get("author_association") in MAINTAINERS and not (c.get("body") or "").lstrip().startswith(">"):
                        reason = c["body"]
                        break
                state["dismissed"][key] = {"name": title.split(" (")[0], "reason": cell(reason, 200),
                                           "on": (issue.get("closed_at") or "")[:10], "by": "migrated",
                                           "was": f"#{issue['number']}"}
                continue
            body = issue.get("body") or ""
            their = re.search(r"\*\*Issue on their repo:\*\* (\S+)", body)
            state[section][key] = {
                "name": title.split(" (")[0], "status": "🟢 listed (imported, re-checked on the next run)",
                "what": cell(issue["title"], 200), "request": their.group(1) if their else "",
                "first_seen": issue["created_at"][:10], "last_seen": TODAY, "source": label,
                "was": f"#{issue['number']}",
            }
    for s in SECTIONS:  # a dismissal (e.g. a maintainer's "false positive") wins over an open duplicate
        for key in list(state[s]):
            if key in state["dismissed"]:
                del state[s][key]
    return state


class Tracker:
    def __init__(self, source, dry_run=False):
        self.source = source            # which watch is writing (shown in the new-entries comment)
        self.dry_run = dry_run
        self.issue = find_issue()
        self.paused = triage.paused(self.issue)
        self.state = load_state(self.issue["body"]) if self.issue else migrate_old_issues()
        self.ops = []                   # (section, key, info) recorded this run
        if self.issue:
            self._apply_commands(self.state)

    # ---------------------------------------------------------------- reading --
    def _apply_commands(self, state):
        """/dismiss and /undismiss comments from maintainers in either issue, oldest first (the last one
        wins), then dismissals by a false-positive / allowlisted label on an issue disputing an entry
        (see lookalike_triage.py). Label dismissals are rebuilt every time, so removing the label lists
        the entry again. Returns what labels dismissed: {issue number: [names]}."""
        issues = [self.issue] + [i for i in [find_issue(LOOKALIKE_LABEL, LOOKALIKE_MARKER)] if i]

        def dismiss(key, reason, by, on, via=""):
            section = next((s for s in SECTIONS if key in state[s]), None)
            entry = state[section][key] if section else {}
            state["dismissed"][key] = {"name": entry.get("name") or key, "reason": cell(reason or "dismissed", 200),
                                       "on": on, "by": by, "status": entry.get("status", ""),
                                       "lookalike": bool(section) and is_lookalike(section, entry),
                                       **({"via": via} if via else {})}
            for s in SECTIONS:
                state[s].pop(key, None)

        for verb, key, reason, by, on in triage.commands(paginate, ORIGINAL, issues):
            key = norm_key(key)
            if verb == "dismiss":
                dismiss(key, reason, by, on)
            else:
                state["dismissed"].pop(key, None)
        before = {k: d for k, d in state["dismissed"].items() if d.get("via")}
        for k in before:
            del state["dismissed"][k]
        by_label = {}
        for issue, names in triage.labelled(paginate, ORIGINAL, (LABEL, LOOKALIKE_LABEL)):
            for key in sorted(norm_key(n) for n in names):
                listed = any(key in state[s] for s in SECTIONS)
                if key in state["dismissed"] or not (listed or key in before):
                    continue  # dismissed already, or not one of this tracker's entries
                if listed:
                    by_label.setdefault(issue["number"], []).append(state[next(s for s in SECTIONS if key in state[s])]
                                                                    [key].get("name") or key)
                dismiss(key, f"false positive (#{issue['number']})", "label",
                        (issue.get("closed_at") or issue.get("updated_at") or "")[:10], f"#{issue['number']}")
                if key in before:  # keep what was known about it
                    state["dismissed"][key].update({k: v for k, v in before[key].items() if k in ("name", "lookalike", "status")})
        return by_label

    def dismissed(self, key):
        """Dismissed by a maintainer. Entries the tracker moved to *handled* itself (deleted or made
        private) don't count, so the watches keep checking them and list them again if they come back."""
        d = self.state["dismissed"].get(norm_key(key))
        return bool(d) and not d.get("auto")

    def entry(self, section, key):
        return self.state[section].get(norm_key(key))

    def known(self, key):
        """Listed in any section, or dismissed."""
        key = norm_key(key)
        return key in self.state["dismissed"] or any(key in self.state[s] for s in SECTIONS)

    def keys(self, section):
        return set(self.state[section])

    # ---------------------------------------------------------------- writing --
    def upsert(self, section, key, info, revive_when_online=False):
        """Add or refresh an entry (info: name, status, what, and optionally request/report/people).
        Returns True if it's new. Dismissed entries are ignored, except with revive_when_online
        (watched addresses: former official ones, known fakes, copycat repos' sites): one that was
        dismissed while offline comes back when it goes online. So does any entry the tracker moved to
        *handled* itself because it was deleted or made private."""
        key = norm_key(key)
        d = self.state["dismissed"].get(key)
        if d and (revive_when_online or d.get("auto")) and online(info.get("status")) and not online(d.get("status")):
            self.state["dismissed"].pop(key)
            self.ops.append(("undismiss", key, {}))
            # What was known before it went away (first seen, requests, notices), updated with this run's findings
            before = {k: v for k, v in (d.get("entry") or {}).items() if k not in ("status", "resolved_since")}
            info = {**before, **info, "what": f"came online after being dismissed ({d.get('reason', '')[:80]}); "
                                              + info.get("what", before.get("what", ""))}
        elif d:
            return False
        new = key not in self.state[section]
        self.ops.append((section, key, dict(info)))
        self._apply(self.state, section, key, info)
        return new

    @staticmethod
    def _apply(state, section, key, info):
        if key in state["dismissed"]:
            return
        entry = state[section].setdefault(key, {"first_seen": TODAY})
        before = entry.get("status", "")
        entry.update(info, last_seen=TODAY)
        entry.pop("was", None)
        resolved = str(entry.get("status", "")).startswith(("🔴", "✅"))
        if resolved and not str(before).startswith(("🔴", "✅")):
            entry["resolved_since"] = TODAY
        elif not resolved:
            entry.pop("resolved_since", None)

    def save(self):
        """Re-read the issue, apply this run's entries on top, render and write it. Comments once
        on new entries and on watched sites that came online."""
        if self.dry_run or self.paused:
            return
        latest = find_issue() if self.issue else None
        state = load_state(latest["body"]) if latest else self.state
        if latest:
            self.issue = latest
            triage.report("BridgePatcher", self._apply_commands(state))
        old = {(s, k): dict(e) for s in SECTIONS for k, e in state[s].items()}
        lookalikes = find_issue(LOOKALIKE_LABEL, LOOKALIKE_MARKER)
        for section, key, info in self.ops:
            if section == "undismiss":
                state["dismissed"].pop(key, None)
            else:
                self._apply(state, section, key, info)
        self._prune(state)
        news = {False: [], True: []}  # typosquatting issue, lookalike issue
        for section, key, info in self.ops:
            if section == "undismiss":
                continue
            e = state[section].get(key)
            if not e:
                continue
            was = old.get((section, key))
            lines = news[is_lookalike(section, e)]
            if was is None:
                lines.append(f"- {section[:-1]} `{e.get('name') or key}` — {cell(status_of(e), 80)}")
            elif section == "repos" and status_of(e).startswith("🐛") and not status_of(was).startswith("🐛"):
                lines.append(f"- `{e.get('name') or key}` is now listed as malicious: {cell(status_of(e), 120)}")
            elif str(was.get("status", "")).startswith("🔴") and str(e.get("status", "")).startswith(("🟢", "🟠")):
                lines.append(f"- `{e.get('name') or key}` is now online: {cell(e.get('status'), 60)}")
        body = render(state, (lookalikes or {}).get("number"))
        if not latest:
            # The lookalike issue is opened on the next run, when it can link to this one
            self.issue = self._open(LABEL, "Typosquats of this project", TITLE, body)
            return
        triage.write_tracker(request, ORIGINAL, latest, body, TITLE, is_empty(state), self._pin)
        lookalike_body = render(state, latest["number"], lookalike=True)
        if not lookalikes:
            lookalikes = self._open(LOOKALIKE_LABEL, "Malicious forks and impersonations of this project",
                                    LOOKALIKE_TITLE, lookalike_body)
            body = render(state, lookalikes["number"])  # link to the new issue
            request("PATCH", f"/repos/{ORIGINAL}/issues/{latest['number']}", {"body": body})
            news[True] = []  # a new issue already shows everything
        elif triage.paused(lookalikes):
            print(f"::notice::The lookalike issue #{lookalikes['number']} is closed, so it isn't updated.")
            lookalikes, news[True] = None, []
        else:
            triage.write_tracker(request, ORIGINAL, lookalikes, lookalike_body, LOOKALIKE_TITLE,
                                 is_empty(state, lookalike=True), self._pin)
        for issue, lines in ((latest, news[False]), (lookalikes, news[True])):
            if issue and lines:
                post(f"/repos/{ORIGINAL}/issues/{issue['number']}/comments",
                     {"body": f"**New from the {self.source}:**\n\n" + "\n".join(lines[:50])
                              + ("\n- …" if len(lines) > 50 else "") + "\n\nThe list above has been updated."})

    def _open(self, label, description, title, body):
        post(f"/repos/{ORIGINAL}/labels", {"name": label, "color": "b60205", "description": description})
        status, data = post(f"/repos/{ORIGINAL}/issues", {"title": title, "body": body, "labels": [label]})
        if status >= 300:
            raise SystemExit(f"Could not open the tracker issue {title!r} (HTTP {status})")
        self._pin(data)
        return data

    @staticmethod
    def _prune(state):
        forget = (datetime.date.today() - datetime.timedelta(days=FORGET_DAYS)).isoformat()
        resolved = (datetime.date.today() - datetime.timedelta(days=RESOLVED_DAYS)).isoformat()
        handled = (datetime.date.today() - datetime.timedelta(days=HANDLED_DAYS)).isoformat()
        for s in SECTIONS:
            for key, e in list(state[s].items()):
                if e.get("last_seen", "") < forget:
                    del state[s][key]
                elif str(e.get("status", "")).startswith("🔴") and e.get("resolved_since", "9999") <= handled:
                    # deleted or made private: moved to *Dismissed or handled*, listed again if it comes back
                    state["dismissed"][key] = {"name": e.get("name") or key, "reason": "deleted or made private",
                                               "on": TODAY, "by": "tracker", "auto": True,
                                               "status": e.get("status", ""), "entry": dict(e)}
                    del state[s][key]
                elif e.get("resolved_since", "9999") <= resolved:
                    del state[s][key]

    @staticmethod
    def _pin(issue):
        q = "mutation($id: ID!) { pinIssue(input: {issueId: $id}) { issue { number } } }"
        status, data, _ = request("POST", "/graphql", {"query": q, "variables": {"id": issue["node_id"]}})
        if status >= 300 or (data or {}).get("errors"):
            print("::notice::Couldn't pin the tracker issue; pin it by hand if you want it on top.")


def listed(state, lookalike=False):
    """(repositories, websites, articles) the typosquatting issue lists, or with lookalike the lookalike
    issue (see is_lookalike())."""
    mine = lambda section, e: is_lookalike(section, e) == lookalike
    repos = {k: e for k, e in state["repos"].items() if mine("repos", e)}
    sites = {k: e for k, e in state["sites"].items() if mine("sites", e)}
    return repos, sites, {} if lookalike else state["articles"]


def is_empty(state, lookalike=False):
    """Does the issue list nothing right now (its dismissed or handled entries don't count)? Then the
    watches close it until something is listed again (see lookalike_triage.write_tracker())."""
    return not any(listed(state, lookalike))


def render(state, other_issue=None, lookalike=False):
    """The typosquatting issue (which also keeps the state), or with lookalike the lookalike issue
    (see is_lookalike()). other_issue: the other one's number, to link to it."""
    repos, sites, arts = listed(state, lookalike)
    gone = {k: d for k, d in state["dismissed"].items() if dismissed_lookalike(k, d) == lookalike}
    if lookalike:
        other = f"#{other_issue}" if other_issue else f"the issue labelled `{LABEL}`"
        intro = [
            ("The forks and repositories below look like **BridgePatcher** (formerly OpenCore Legacy Patcher T2) "
             "without imitating its name: forks of this repository that are malicious or mislead people, "
             "repositories that present themselves as BridgePatcher in their description, and websites published "
             "from them. They are **not** run by this project. These aren't typosquats: forking is how open "
             "source is meant to work, so a fork is only listed for what's in its row, never for its name. "
             f"Repositories and websites that imitate the name are listed in {other}."),
        ]
    else:
        other = f"#{other_issue}" if other_issue else f"the issue labelled `{LOOKALIKE_LABEL}`"
        intro = [
            ("The GitHub repositories and websites below imitate the name of **BridgePatcher** (formerly OpenCore "
             "Legacy Patcher T2), and the articles mislead people about it. They are **not** run by this project. "
             "Please don't download anything from them."),
            "",
            (f"Malicious forks, impersonations by description and their websites aren't typosquats: they're "
             f"listed in {other}."),
        ]
    out = intro + [
        "",
        f"**Official sources:** https://github.com/{ORIGINAL} and https://bridgepatcher.github.io/ . For "
        "Dortania's OpenCore Legacy Patcher, see the upstream warning issues: typosquats (label "
        "`upstream-typosquat`) and malicious or misleading forks (label `upstream-lookalike-forks`).",
        "",
        "This list is kept up to date automatically by the typosquat, impersonation and lookalike-site "
        "watches. **Subscribe** to this issue to be notified when something new is found.",
        "",
        f"### Repositories ({len(repos)})",
    ]
    if repos:
        out += ["| Repository | Status | What we found | Rename request | License notice | First seen | Last seen |",
                "|---|---|---|---|---|---|---|"]
        out += [f"| `{e.get('name') or k}`{people(e)} | {cell(status_of(e), 160)} | {cell(e.get('what'))} "
                f"| {cell(e.get('request') or '—', 120)} | {cell(e.get('license') or '—', 120)} "
                f"| {e['first_seen']} | {e['last_seen']} |"
                for k, e in sorted(repos.items())]
    else:
        out.append("None right now.")
    out += ["", f"### Websites ({len(sites)})"]
    if sites:
        out += ["| Site | Status | What we found | Where to report | First seen | Last seen |",
                "|---|---|---|---|---|---|"]
        out += [f"| `{e.get('name') or k}` | {cell(e.get('status'), 80)} | {cell(e.get('what'))} "
                f"| {cell(e.get('report') or '—', 160)} | {e['first_seen']} | {e['last_seen']} |"
                for k, e in sorted(sites.items())]
        if any(str(e.get("status", "")).startswith("🟠") for e in sites.values()):
            out += ["", "🟠 *Fake 404*: the address shows the owner's own \"not found\" page instead of the host's "
                    "standard one: a site is deployed there and can switch to real content at any moment."]
    else:
        out.append("None right now.")
    if not lookalike:
        out += ["", f"### Misleading articles ({len(arts)})"]
        if arts:
            out += ["| Site | What we found | First seen | Last seen |", "|---|---|---|---|"]
            out += [f"| `{e.get('name') or k}` | {cell(e.get('what'), 500)} | {e['first_seen']} | {e['last_seen']} |"
                    for k, e in sorted(arts.items())]
        else:
            out.append("None right now.")
    if gone:
        out += ["", f"<details><summary>Dismissed or handled ({len(gone)})</summary>", "",
                "| Name | Why | Since |", "|---|---|---|"]
        out += [f"| `{d.get('name') or k}` | {cell(d.get('reason'), 200)} | {d.get('on') or '—'} |"
                for k, d in sorted(gone.items())]
        out += ["", "</details>"]
    out += [
        "",
        "<sub>**For maintainers:** comment `/dismiss <name> <reason>` (in either tracker issue) to mark an entry as "
        "a false positive or handled (it moves to *Dismissed* and is never listed again), or `/undismiss <name>` "
        "to list it again. "
        "Copies whose issues are enabled get a rename request automatically if they look unintentional; "
        "suspicious ones are only listed, so they can be reported (**Report repository** in their sidebar). "
        "Every copy of this project's code also gets a license violation notice, suspicious or not; renamed "
        "copies stay listed (⚠️) until their license file keeps the copyright notices. Copies that still "
        "break the license 5 days after their notice while their owner has put it aside (backlog, wontfix, "
        "closed without a fix, ...) are listed as 🐛 malicious and asked to take the repository down. So are "
        "(without the request) repositories whose code or latest release contains malware (ClamAV and this "
        "project's own malware checks), repositories whose website serves a fake 404, copies whose release claims "
        "another version than the code it ships or whose version changes suddenly between releases, and "
        "copies whose release ships an app that isn't the one it shows (another version, or built from "
        "other code than its tag). Releases that say themselves they're experimental, unofficial or pre-release "
        "builds aren't counted for naming a newer version than their code, or for being built from another "
        "commit of their own repository. Forks of this repository (forks of forks too) are listed only when "
        "one of these makes them malicious, or when their README sends people to downloads or makes false "
        "claims that this repository's README doesn't; their websites only for a fake 404 or someone else's "
        "downloads. "
        f"Entries deleted or made private for {HANDLED_DAYS} day{'s' if HANDLED_DAYS != 1 else ''} move to "
        "*Dismissed or handled* (and are listed again if they come back online). "
        f"Entries no watch has seen for {FORGET_DAYS} days, or resolved for {RESOLVED_DAYS} days, "
        "are removed. While nothing is listed, the watches close this issue and reopen it when something new is "
        "found; closing it yourself pauses the watches. Names are shown as code on purpose, so they "
        "aren't clickable.</sub>",
        "",
    ]
    if lookalike:
        return "\n".join(out + [LOOKALIKE_MARKER])
    out += [MARKER, f"<!-- tracker-state:{base64.b64encode(json.dumps(state, separators=(',', ':')).encode()).decode()} -->"]
    return "\n".join(out)
