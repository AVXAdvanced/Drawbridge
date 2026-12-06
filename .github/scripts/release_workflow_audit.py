#!/usr/bin/env python3
"""
Release workflow audit: checks the GitHub Actions workflows that published each release, and
deletes a release (with its git tag) whose workflows have violations. The workflow files on the
default branch are never changed.

A "release workflow" is a workflow triggered by `release` whose steps, or the .github/scripts/
files and local composite actions those steps use, create, upload to or edit a release (gh
release create/upload/edit, release actions, the releases REST API). A release event runs the
workflow files of the release's TAG, so these are read from the tag. The auditors
(release-audit.yml, release-workflow-audit.yml, release-version-check.yml) only delete releases
or turn them back into drafts and aren't checked.

Used by .github/workflows/release-workflow-audit.yml in these steps:

  tags    Per published release, on the release workflows at its tag:
            unsafe_practices          third-party actions not pinned to a full commit SHA,
                                      downloads piped into a shell, attacker-controlled event
                                      fields (issue or PR titles, branch names, ...) expanded inside
                                      scripts, pull_request_target triggers, write-all permissions,
                                      jobs that upload files to a release without passing the build
                                      gate (build-gate.yml), and jobs that upload files to a release
                                      that they downloaded instead of building them. Checksum files
                                      (SHA256SUMS) don't count as uploads for the last two.
            changed_release_workflow  a tag whose commit isn't on the default branch, with a release
                                      workflow, script or composite action in a version that was
                                      never on the default branch
          The same unsafe_practices check on the default branch gives the "control" result.
          License Guard, the branding and malware checks and ClamAV already run on each tag's
          whole tree (workflows included) in the Release audit (release-audit.yml).
  decide  Deletes the releases with violations, together with their tags.

Safety rules, because a deleted release and tag can't be restored:
  - Only a definite finding counts. A check that couldn't run is reported and deletes nothing.
  - unsafe_practices on a tag only counts if the default branch passes it right now. Otherwise
    the finding isn't specific to the release (most likely a new rule or a problem on the
    default branch, which is reported) and no release is deleted for it.
  - If more releases than --max-deletions would be deleted in one run, none are, and an issue
    asks a maintainer to look.

Each step writes JSON: {"<tag>": {"<check>": {"status": "pass|violation|error|skipped", "details": [...]}}}.
"""

import argparse
import os
import re
import shlex
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import release_audit
from release_audit import (
    ERROR,
    PASS,
    VIOLATION,
    read_json,
    result,
    run,
    tail,
    write_json,
)

WORKFLOWS_DIR = ".github/workflows"
# Auditors: they delete releases or turn them back into drafts, they don't publish them. Never
# audit them (an audit must not be able to switch itself off).
PROTECTED = (".github/workflows/release-audit.yml", ".github/workflows/release-workflow-audit.yml",
             ".github/workflows/release-version-check.yml")
BUILD_GATE = re.compile(r"^\./\.github/workflows/build-gate\.ya?ml$")

# Writes to a release: create, upload, edit (not download or delete).
RELEASE_WRITE_RE = re.compile(r"""
    \bgh\s+release\s+(?:create|upload|edit)\b
  | \b(?:softprops/action-gh-release|ncipollo/release-action|actions/create-release
       |actions/upload-release-asset|svenstaro/upload-release-action)\b
  | \b(?:createRelease|updateRelease|uploadReleaseAsset)\b
  | \buploads\.github\.com\b
  | (?:-X|--method)\s*["']?(?:POST|PATCH)\b[^\n]*/releases\b
  | /releases\b[^\n]*(?:-X|--method)\s*["']?(?:POST|PATCH)\b
  | ["'](?:POST|PATCH)["'][^\n]*/releases\b
  | /releases\b[^\n]*["'](?:POST|PATCH)["']
""", re.VERBOSE)
# Ways to upload files whose names can't be read from a command line: always count as files.
OPAQUE_UPLOAD_RE = re.compile(r"\b(?:softprops/action-gh-release|ncipollo/release-action|actions/upload-release-asset"
                              r"|svenstaro/upload-release-action|uploadReleaseAsset)\b|\buploads\.github\.com\b")
GH_RELEASE_RE = re.compile(r"\bgh\s+release\s+(create|upload)\b(.*)")
# gh release create/upload options that take a value (the rest are switches).
GH_VALUE_FLAGS = {"-R", "--repo", "-t", "--title", "-n", "--notes", "-F", "--notes-file", "--target",
                  "--discussion-category", "--notes-start-tag"}
CHECKSUM_FILE_RE = re.compile(r"(?i)(?:^|/)(?:SHA256SUMS|checksums?(?:\.txt)?|[^/]*\.sha256)$")
SCRIPT_REF_RE = re.compile(r"\.github/scripts/[A-Za-z0-9_.-]+")
ACTION_REF_RE = re.compile(r"\./\.github/actions/[A-Za-z0-9_.-]+")
USES_LINE_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^\s'\"#]+)", re.MULTILINE)
TRUSTED_ACTION_OWNERS = {"actions", "github"}
FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PIPE_TO_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
                              r"|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b")
# Event fields anyone can set (titles, bodies, branch names, commit messages).
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{[^}]*\b(?:github\.event\.(?:issue\.(?:title|body)|comment\.body|review\.body|review_comment\.body"
    r"|pull_request\.(?:title|body|head\.ref|head\.label)|head_commit\.(?:message|author\.(?:name|email))|commits"
    r"|workflow_run\.(?:head_branch|head_commit\.message|display_title)|release\.(?:name|body)"
    r"|discussion\.(?:title|body)|pages)|github\.head_ref)\b[^}]*\}\}")
# Fetching files from outside the run (to upload them instead of what was built).
FETCH_RE = re.compile(r"\b(?:curl|wget)\b[^\n]*(?:\s-[A-Za-z]*[oO]\b|\s--output\b|\s--remote-name\b|\s>\s)"
                      r"|\bgh\s+(?:release|run)\s+download\b|/releases/assets/")


# ---------- reading a tree ----------

class Tree:
    """Files of a checkout's working tree (ref=None) or of a commit."""

    def __init__(self, root, ref=None):
        self.root, self.ref = root, ref

    def git(self, *args):
        rc, out, err = run(["git", "-C", self.root, *args], timeout=300)
        if rc != 0:
            raise RuntimeError(f"git {args[0]} failed: {tail(err, 300)}")
        return out

    def list(self, folder):
        if self.ref:
            out = self.git("ls-tree", "-r", "--name-only", f"{self.ref}:{folder}") if self.exists(folder) else ""
            return sorted(f"{folder}/{p}" for p in out.splitlines() if p)
        base = os.path.join(self.root, folder)
        return sorted(os.path.relpath(os.path.join(d, f), self.root).replace(os.sep, "/")
                      for d, _, fs in os.walk(base) for f in fs)

    def exists(self, path):
        if self.ref:
            return run(["git", "-C", self.root, "cat-file", "-e", f"{self.ref}:{path}"])[0] == 0
        return os.path.exists(os.path.join(self.root, path))

    def read(self, path):
        if not self.exists(path):
            return None
        if self.ref:
            return self.git("show", f"{self.ref}:{path}")
        return release_audit.read_text(os.path.join(self.root, path))

    def blob(self, path):
        return self.git("rev-parse", f"{self.ref or 'HEAD'}:{path}").strip()


# ---------- finding release workflows ----------

def triggers(doc):
    on = doc.get("on", doc.get(True))  # YAML 1.1 reads a bare `on` key as True
    if isinstance(on, str):
        return {on}
    return set(on) if isinstance(on, (list, dict)) else set()


def step_text(step):
    parts = [str(step.get("run", "")), str(step.get("uses", ""))]
    parts += [str(v) for v in (step.get("with") or {}).values()]
    return "\n".join(parts)


def job_text(job):
    if job.get("uses"):
        return str(job["uses"])
    return "\n".join(step_text(s) for s in job.get("steps") or [] if isinstance(s, dict))


def helper_files(tree, text):
    """The .github/scripts/ files and local composite action files text uses, recursively."""
    found, todo = {}, [text]
    while todo:
        t = todo.pop()
        refs = set(SCRIPT_REF_RE.findall(t))
        for action in ACTION_REF_RE.findall(t):
            refs.update(tree.list(action[2:]))
        for ref in sorted(refs - set(found)):
            body = tree.read(ref)
            if body is not None:
                found[ref] = body
                todo.append(body)
    return found


def release_workflows(tree, release_triggered=False):
    """{path: {"text", "doc", "jobs": {job: {"job", "text", "helpers"}}, "files", "error"}} for every
    workflow that writes to releases."""
    out = {}
    for path in tree.list(WORKFLOWS_DIR):
        if not path.endswith((".yml", ".yaml")) or path in PROTECTED:
            continue
        text = tree.read(path)
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            doc, error = None, f"not valid YAML: {exc}"
        else:
            error = None if isinstance(doc, dict) else "not a workflow (no mapping at the top)"
        jobs = {}
        for name, job in ((doc or {}).get("jobs") or {}).items() if not error else ():
            if isinstance(job, dict):
                jt = job_text(job)
                jobs[name] = {"job": job, "text": jt, "helpers": helper_files(tree, jt)}
        helpers = helper_files(tree, text)
        if not RELEASE_WRITE_RE.search("\n".join([text, *helpers.values()])):
            continue
        if release_triggered and not error and "release" not in triggers(doc):
            continue
        out[path] = {"text": text, "doc": doc, "jobs": jobs, "error": error,
                     "files": {path: text, **helpers}}
    return out


# ---------- unsafe practices ----------

def upload_files(text):
    """Files a script uploads to a release with gh release create/upload. None if they can't be told."""
    files = []
    text = re.sub(r"\\\n", " ", text)
    for m in GH_RELEASE_RE.finditer(text):
        cmd = re.split(r"\s(?:;|&&|\|\||\||then\b)", m.group(2))[0]
        try:
            args = shlex.split(cmd, comments=True)
        except ValueError:
            return None
        positional, skip = [], False
        for arg in args:
            if skip:
                skip = False
            elif arg in GH_VALUE_FLAGS:
                skip = True
            elif not arg.startswith("-"):
                positional.append(arg)
        files += positional[1:]  # the first one is the tag
    return files


def uploads_build_output(text):
    if OPAQUE_UPLOAD_RE.search(text):
        return True
    files = upload_files(text)
    return files is None or any(not CHECKSUM_FILE_RE.search(f.split("#")[0]) for f in files)


def needs(job):
    n = job.get("needs") or []
    return [n] if isinstance(n, str) else list(n)


def passes_gate(jobs, name, seen=None):
    seen = seen or set()
    for dep in needs(jobs[name]["job"]):
        if dep in seen or dep not in jobs:
            continue
        seen.add(dep)
        if BUILD_GATE.match(str(jobs[dep]["job"].get("uses", ""))) or passes_gate(jobs, dep, seen):
            return True
    return False


def unpinned(uses):
    if uses.startswith("./"):
        return False
    if uses.startswith("docker://"):
        return "@sha256:" not in uses
    owner, _, ref = uses.partition("@")
    return owner.split("/")[0].lower() not in TRUSTED_ACTION_OWNERS and not FULL_SHA_RE.match(ref)


def permissions_write_all(node):
    return isinstance(node, dict) and node.get("permissions") == "write-all"


def check_unsafe(path, wf):
    if wf["error"]:
        return result(ERROR, [f"{path}: {wf['error']}"])
    doc, found = wf["doc"], []
    if "pull_request_target" in triggers(doc):
        found.append(f"{path}: runs on pull_request_target, with a token that can write releases, for code "
                     "from pull requests")
    if permissions_write_all(doc):
        found.append(f"{path}: permissions: write-all")
    composite = {p: t for p, t in wf["files"].items() if p.startswith(".github/actions/")}
    uses = [str(s.get("uses")) for j in wf["jobs"].values() for s in j["job"].get("steps") or []
            if isinstance(s, dict) and s.get("uses")]
    uses += [str(j["job"]["uses"]) for j in wf["jobs"].values() if j["job"].get("uses")]
    uses += [u for t in composite.values() for u in USES_LINE_RE.findall(t)]
    for u in sorted(set(uses)):
        if unpinned(u):
            found.append(f"{path}: third-party action `{u}` isn't pinned to a full commit SHA")
    scripts = {p: t for p, t in wf["files"].items() if p != path}
    for name, j in wf["jobs"].items():
        if permissions_write_all(j["job"]):
            found.append(f"{path}: job `{name}` has permissions: write-all")
        steps = [s for s in j["job"].get("steps") or [] if isinstance(s, dict)]
        inline = [str(s.get("run", "")) for s in steps] + [str((s.get("with") or {}).get("script", "")) for s in steps]
        for t in inline:
            for m in UNTRUSTED_EXPR_RE.finditer(t):
                found.append(f"{path}: job `{name}` expands `{m.group(0)}` inside a script (pass it in env: instead)")
        all_text = "\n".join([j["text"], *j["helpers"].values()])
        for where, t in [(path, j["text"]), *j["helpers"].items()]:
            if PIPE_TO_SHELL_RE.search(t):
                found.append(f"{where}: job `{name}` pipes a download into a shell")
        if RELEASE_WRITE_RE.search(all_text) and uploads_build_output(all_text):
            if not passes_gate(wf["jobs"], name):
                found.append(f"{path}: job `{name}` uploads files to a release without needing the build gate "
                             "(build-gate.yml)")
            if FETCH_RE.search(all_text):
                found.append(f"{path}: job `{name}` uploads files to a release and also downloads files, so it "
                             "may publish files it didn't build")
    for where, t in scripts.items():
        for m in UNTRUSTED_EXPR_RE.finditer(t):
            if where.startswith(".github/actions/"):
                found.append(f"{where}: expands `{m.group(0)}` inside a script")
    return result(VIOLATION, sorted(set(found))) if found else result(PASS)


# ---------- tags ----------

def main_blobs(root, ref, paths):
    """{path: {every blob the path ever had on ref}}"""
    # -m: also the diffs of merge commits, where a conflict resolution can produce a version that
    # no other commit has.
    rc, stdout, err = run(["git", "-C", root, "log", ref, "-m", "--format=", "--raw", "--no-abbrev", "--no-renames",
                           "--", *paths], timeout=1800)
    if rc != 0:
        raise RuntimeError(f"git log failed: {tail(err, 300)}")
    known = {p: set() for p in paths}
    for line in stdout.splitlines():
        m = re.match(r"^:\d+ \d+ [0-9a-f]+ ([0-9a-f]+) \w+\t(.+)$", line)
        if m and m.group(2) in known and set(m.group(1)) != {"0"}:
            known[m.group(2)].add(m.group(1))
    return known


def check_changed(root, main_ref, tag):
    tree = Tree(root, f"refs/tags/{tag}")
    # A tag on the default branch's history ran exactly what the default branch had then.
    rc, _, err = run(["git", "-C", root, "merge-base", "--is-ancestor", f"refs/tags/{tag}^{{commit}}", main_ref])
    if rc == 0:
        return result(PASS)
    if rc != 1:
        return result(ERROR, [f"couldn't compare {tag} with {main_ref}: {tail(err, 300)}"])
    try:
        wfs = release_workflows(tree, release_triggered=True)
        paths = sorted({p for wf in wfs.values() for p in wf["files"]})
        if not paths:
            return result(PASS, ["no release workflow runs on this release"])
        known = main_blobs(root, main_ref, paths)
        bad = [p for p in paths if tree.blob(p) not in known[p]]
    except RuntimeError as exc:
        return result(ERROR, [str(exc)])
    if bad:
        return result(VIOLATION, [f"{p}: this version was never on the default branch" for p in bad])
    return result(PASS)


def check_unsafe_tree(tree):
    """unsafe_practices over every release workflow of a tree."""
    try:
        wfs = release_workflows(tree, release_triggered=True)
    except RuntimeError as exc:
        return result(ERROR, [str(exc)])
    if not wfs:
        return result(PASS, ["no release workflow runs on this release"])
    rs = [check_unsafe(path, wf) for path, wf in wfs.items()]
    bad = [d for r in rs if r["status"] == VIOLATION for d in r["details"]]
    errors = [d for r in rs if r["status"] == ERROR for d in r["details"]]
    return result(VIOLATION, bad) if bad else result(ERROR, errors) if errors else result(PASS)


def cmd_tags(a):
    root = os.path.abspath(a.repo)
    tags = [t for t in release_audit.read_text(a.tags).splitlines() if t.strip()]
    out = {"(control)": {"unsafe_practices": check_unsafe_tree(Tree(root, a.main))}}
    for t in tags:
        out[t] = {"unsafe_practices": check_unsafe_tree(Tree(root, f"refs/tags/{t}")),
                  "changed_release_workflow": check_changed(root, a.main, t)}
    print_results(out)
    write_json(a.out, out)


def print_results(out):
    for name, checks in out.items():
        print(name)
        for k, v in checks.items():
            print(f"  {k}: {v['status']}" + "".join(f"\n    {d}" for d in v["details"]))


# ---------- decide ----------

def bullet(details):
    return [f"  - `{d.strip().replace('`', chr(39))}`" for d in details]


def cmd_decide(a):
    repo = os.environ["GITHUB_REPOSITORY"]
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_url = f"{server}/{repo}/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}"
    data = read_json(a.results)
    control = data.pop("(control)", {}).get("unsafe_practices", result(ERROR, ["no control result"]))
    trusted = {"changed_release_workflow"} | ({"unsafe_practices"} if control["status"] == PASS else set())

    summary = ["## Release workflow audit", ""]
    if control["status"] != PASS:
        summary += [(f"The default branch's release workflows currently fail or couldn't run `unsafe_practices` "
                     f"({control['status']}), so no release is deleted for it. Fix the default branch first:"),
                    *bullet(control["details"]), ""]
        if control["status"] == VIOLATION:
            print("::error::The default branch's release workflows have unsafe practices: see the summary")
    to_delete, errors = {}, {}
    summary += ["| Release | Result |", "| --- | --- |"]
    for tag, checks in data.items():
        bad = {c: r for c, r in checks.items() if r["status"] == VIOLATION and c in trusted}
        failed = {c: r for c, r in checks.items() if r["status"] == ERROR}
        if bad:
            to_delete[tag] = bad
        if failed:
            errors[tag] = failed
        summary.append(f"| `{tag}` | " + ("❌ violation: " + ", ".join(bad) if bad else
                                         "⚠️ couldn't check: " + ", ".join(failed) if failed else "✅ clean") + " |")
    summary.append("")

    def reasons(bad):
        return [line for c, r in bad.items() for line in (f"- **{c}**", *bullet(r["details"]))]

    hold = len(to_delete) > a.max_deletions
    deleted, failed_deletes = [], []
    if to_delete and hold:
        msg = (f"{len(to_delete)} releases would be deleted in one run, more than the limit of {a.max_deletions}. "
               "Nothing was deleted: this many at once is more likely a false positive than real violations.")
        print(f"::error::{msg}")
        summary += [f"> [!WARNING]\n> {msg}", ""]
    for tag in [] if hold else to_delete:
        if a.dry_run:
            print(f"[dry run] would delete release and tag {tag}")
            continue
        rc, _, err = run(["gh", "release", "delete", tag, "--repo", repo, "--cleanup-tag", "--yes"], timeout=120)
        if rc == 0:
            print(f"Deleted release and tag {tag}")
            deleted.append(tag)
        else:
            print(f"::error::Couldn't delete {tag}: {tail(err, 300)}")
            failed_deletes.append((tag, tail(err, 300)))

    body = []
    for tag, bad in to_delete.items():
        state = "deleted" if tag in deleted else "dry run" if a.dry_run and not hold else "not deleted"
        body += [f"### `{tag}` ({state})", *reasons(bad), ""]
    for tag, err in failed_deletes:
        body.append(f"- Couldn't delete `{tag}`: {err}")
    summary += body
    for tag, failed in errors.items():
        summary += [f"### `{tag}`: checks that couldn't run (nothing deleted for them)", *reasons(failed), ""]

    if body and not a.dry_run:
        if hold:
            intro = (f"{len(to_delete)} releases were flagged, more than the limit of {a.max_deletions}, so none was "
                     "deleted. If these are real violations, run the **Release workflow audit** by hand with a "
                     "higher `max_deletions`; otherwise fix the check on the default branch.")
            title = f"Release workflow audit: {len(to_delete)} releases flagged, none deleted"
        else:
            intro = ("The workflows that published these releases (the versions at their tags, which are the ones a "
                     "release runs) have violations, so the releases were deleted together with their git tags. "
                     "The workflow files themselves weren't changed. A deleted release can't be restored: fix the "
                     "workflow and publish a new release.")
            title = ("Release workflow audit: deleted " + ", ".join(deleted) if deleted else
                     "Release workflow audit: couldn't delete " + ", ".join(t for t, _ in failed_deletes))
        release_audit.open_issue(repo, title, "\n".join([intro, "", f"Audit run: {run_url}", "", *body]))

    text = "\n".join(summary)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text + "\n")
    return 1 if hold or failed_deletes else 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tags")
    t.add_argument("--repo", required=True, help="checkout of the default branch with all history and tags")
    t.add_argument("--main", required=True, help="the default branch's ref in that checkout")
    t.add_argument("--tags", required=True, help="file with one release tag per line")
    t.add_argument("--out", required=True)
    d = sub.add_parser("decide")
    d.add_argument("--results", required=True, help="output of tags")
    d.add_argument("--max-deletions", type=int, default=10)
    d.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    return {"tags": cmd_tags, "decide": cmd_decide}[a.cmd](a) or 0


if __name__ == "__main__":
    sys.exit(main())
