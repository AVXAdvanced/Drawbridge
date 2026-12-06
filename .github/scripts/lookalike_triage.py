#!/usr/bin/env python3
"""Self-service triage for the lookalike tracker issues (upstream_typosquat_watch.py's typosquatting and
lookalike forks issues, bridgepatcher_tracker.py's typosquatting and lookalike issues).

Maintainers resolve a dispute without waiting for the next scan:
  - `/dismiss <name> <reason>` in a comment on one of the tracker issues dismisses an entry (it leaves
    the list and is never listed again), `/undismiss <name>` lists it again
  - labelling an issue that disputes an entry `false-positive` or `allowlisted` dismisses the entries
    it names (in its title, or in its body if the title names none); removing the label undoes it
Only maintainers can do either: commands count only from OWNER / MEMBER / COLLABORATOR comments, and
only people with triage access can label issues. The watches apply both on every run (rebuilt from
the comments and labels, so nothing is lost when a scan and a triage run overlap); the triage job of
upstream-typosquat-watch.yml applies them right away and regenerates the issues without scanning.

Issue titles, bodies and comments are untrusted: they're only matched against names already listed.

A tracker issue that lists nothing right now is closed by the watches, and reopened as soon as something
is listed again (write_tracker()), so empty warning issues don't stay open. Closing one by hand still
pauses the watches (paused()).

Usage (triage job):
  lookalike_triage.py bridgepatcher   regenerate the BridgePatcher tracker issues
  lookalike_triage.py reply           answer the labelled dispute issue (GITHUB_EVENT_PATH) with what
                                      was dismissed (TRIAGE_REPORT, written by both trackers) and close it
"""

import json
import os
import re
import sys

TRIAGE_LABELS = ("false-positive", "allowlisted")
MAINTAINERS = {"OWNER", "MEMBER", "COLLABORATOR"}
# What a /dismiss or /undismiss comment looks like
COMMAND = re.compile(r"^\s*/(dismiss|undismiss)\s+`?([^\s`]+)`?\s*(.*)$", re.IGNORECASE | re.MULTILINE)
# A repository (owner/name) or an address (host, optionally with a path) named in a dispute
NAME = re.compile(r"(?<![\w.@/-])((?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[\w.-]+)*|[a-z0-9][a-z0-9-]{0,38}/[\w.-]{1,100})(?![\w-])",
                  re.IGNORECASE)
# Where the trackers note what labels dismissed, for the reply (one JSON object per line)
REPORT = os.environ.get("TRIAGE_REPORT", "")
# Kept at the end of a tracker issue the watches closed themselves because it listed nothing: the time
# it was closed, so closing it by hand later (which pauses the watches) isn't mistaken for it
EMPTY_CLOSED = re.compile(r"\n*<!-- closed-while-empty:([0-9TZ:.+-]+) -->\s*$")
EMPTY_COMMENT = ("Nothing is listed right now, so this issue is closed. It's reopened automatically as soon as "
                 "something new is found; subscribers are notified then.")


def norm(name):
    """A name as the trackers key it: lowercase, no trailing slash, a GitHub URL as owner/name."""
    name = re.sub(r"^(?:https?://)?(?:www\.)?", "", name.strip().lower()).rstrip("/.")
    m = re.fullmatch(r"github\.com/([\w-]+/[\w.-]+)(?:/.*)?", name)
    return m.group(1) if m else name


def named_in(issue):
    """Lowercase names (repositories, addresses) a dispute issue names: in its title, or in its body
    if the title names none."""
    for text in (issue.get("title"), issue.get("body")):
        text = re.sub(r"https?://(?:www\.)?", " ", text or "", flags=re.IGNORECASE)  # URLs count by address
        names = {norm(m.group(1)) for m in NAME.finditer(text)}
        names.discard("github.com")
        if names:
            return names
    return set()


def commands(paginate, repo, issues):
    """(verb, key, reason, by, date) of the /dismiss and /undismiss commands in maintainers' comments on
    the issues, oldest first."""
    comments = [c for i in issues if i
                for c in paginate(f"/repos/{repo}/issues/{i['number']}/comments?per_page=100")]
    out = []
    for c in sorted(comments, key=lambda c: c.get("created_at") or ""):
        if c.get("author_association") not in MAINTAINERS:
            continue
        for verb, name, reason in COMMAND.findall(c.get("body") or ""):
            out.append((verb.lower(), norm(name), reason.strip(), c["user"]["login"], c["created_at"][:10]))
    return out


def labelled(paginate, repo, tracker_labels):
    """(issue, names) for every issue (open or closed) labelled false-positive / allowlisted, except the
    tracker issues themselves (a label on one doesn't say which entry is meant)."""
    out, seen = [], set()
    for label in TRIAGE_LABELS:
        for issue in paginate(f"/repos/{repo}/issues?labels={label}&state=all&per_page=100"):
            labels = {(lb.get("name") or "").lower() for lb in issue.get("labels") or []}
            if issue["number"] in seen or "pull_request" in issue or labels & set(tracker_labels):
                continue
            seen.add(issue["number"])
            out.append((issue, named_in(issue)))
    return out


def closed_while_empty(issue):
    """Was a tracker issue closed by the watches because it listed nothing (write_tracker()), and not
    closed by hand since? A maintainer reopening and closing it again changes its closing time."""
    m = EMPTY_CLOSED.search((issue or {}).get("body") or "")
    return bool(issue) and issue.get("state") == "closed" and bool(m) and m.group(1) == issue.get("closed_at")


def paused(issue):
    """Closed by hand: the watches pause (an issue they closed themselves for being empty doesn't count)."""
    return bool(issue) and issue.get("state") == "closed" and not closed_while_empty(issue)


def write_tracker(request, repo, issue, body, title, empty, pin=None):
    """Update a tracker issue that isn't paused(): closed while it lists nothing (empty), with a comment
    saying why, and reopened (pinned again with pin(issue)) once it lists something. Returns "closed",
    "reopened", "updated" or "" (nothing changed). Exits when GitHub refuses the update."""
    path = f"/repos/{repo}/issues/{issue['number']}"
    asleep = closed_while_empty(issue)

    def patch(fields):
        status, data, _ = request("PATCH", path, fields)
        if status >= 300:
            raise SystemExit(f"Could not update #{issue['number']} (HTTP {status})")
        return data or {}

    if empty and asleep:
        body += EMPTY_CLOSED.search(issue["body"]).group(0)  # stays closed: keep its closing time
    elif not empty and asleep:
        patch({"body": body, "title": title, "state": "open"})
        if pin:
            pin(issue)
        return "reopened"
    elif empty:
        request("POST", f"{path}/comments", {"body": EMPTY_COMMENT})
        closed = patch({"body": body, "title": title, "state": "closed", "state_reason": "completed"})
        if closed.get("closed_at"):
            patch({"body": f"{body}\n\n<!-- closed-while-empty:{closed['closed_at']} -->\n"})
        else:  # without its closing time it would count as closed by hand and pause the watches
            print(f"::warning::#{issue['number']} was closed, but its closing time couldn't be read; reopen it.")
        return "closed"
    if body == issue.get("body") and title == issue.get("title"):
        return ""
    patch({"body": body, "title": title})
    return "updated"


def report(tracker, by_label):
    """Note what labels dismissed ({issue number: [names]}) for the reply step."""
    if not REPORT:
        return
    with open(REPORT, "a", encoding="utf-8") as f:
        f.writelines(json.dumps({"issue": number, "tracker": tracker, "names": sorted(names)}) + "\n"
                     for number, names in sorted(by_label.items()))


def reply():
    """Answer the dispute issue that was just labelled false-positive / allowlisted, and close it when
    something was dismissed."""
    from typosquat_watch import cell_text, post, request
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
        event = json.load(f)
    issue, label = event.get("issue") or {}, ((event.get("label") or {}).get("name") or "").lower()
    if event.get("action") != "labeled" or label not in TRIAGE_LABELS or not issue:
        return
    repo, number = os.environ["GITHUB_REPOSITORY"], issue["number"]
    found = {}
    try:
        with open(REPORT, encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                if r.get("issue") == number:
                    found.setdefault(r["tracker"], set()).update(r["names"])
    except (OSError, ValueError):
        pass
    if not found:
        body = ("This issue was labelled `" + label + "`, but it doesn't name an entry that's listed in one of the "
                "lookalike tracker issues (name the repository as `owner/name` or the site's address in the title). "
                "A maintainer can also comment `/dismiss <name> <reason>` on the tracker issue.")
        post(f"/repos/{repo}/issues/{number}/comments", {"body": body})
        return
    lines = [f"- `{cell_text(n)}` (in the {tracker} issue)" for tracker, names in sorted(found.items()) for n in sorted(names)]
    body = ("Thanks for the report. A maintainer marked it as a false positive, so these entries were taken off the "
            "list and won't be listed again:\n\n" + "\n".join(lines)
            + "\n\nIf this was a mistake, removing the label lists them again on the next scan.")
    post(f"/repos/{repo}/issues/{number}/comments", {"body": body})
    request("PATCH", f"/repos/{repo}/issues/{number}", {"state": "closed", "state_reason": "completed"})


def regenerate_bridgepatcher():
    """Re-render the BridgePatcher tracker issues with the latest dismissals, without a scan."""
    from bridgepatcher_tracker import Tracker
    tracker = Tracker("triage")
    if tracker.paused:
        print("The BridgePatcher tracker issue is closed, so it isn't updated.")
        return
    tracker.save()


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what == "bridgepatcher":
        regenerate_bridgepatcher()
    elif what == "reply":
        reply()
    else:
        raise SystemExit(__doc__)
