#!/usr/bin/env python3
"""
Release workflow audit: checks the GitHub Actions workflows that publish releases, and removes
a workflow that has violations.

A "release workflow" is a workflow whose steps, or the .github/scripts/ files and local composite
actions those steps use, create, upload to or edit a release (gh release create/upload/edit,
release actions, the releases REST API). The auditors (release-audit.yml, release-workflow-audit.yml,
release-version-check.yml) only delete releases or turn them back into drafts, and are never
audited or removed here.

Used by .github/workflows/release-workflow-audit.yml in these steps:

  scan        Checks every release workflow on the default branch:
                unsafe_practices  third-party actions not pinned to a full commit SHA, downloads
                                  piped into a shell, attacker-controlled event fields (issue or
                                  PR titles, branch names, ...) expanded inside run: scripts,
                                  pull_request_target triggers, write-all permissions, jobs that
                                  upload files to a release without passing the build gate
                                  (build-gate.yml), and jobs that upload files to a release that
                                  they downloaded instead of building them
                license_guard     License Guard's findings in the workflow's files
                branding          Dortania's or the former name used for this project
                malware_patterns  the "high" malware techniques over the workflow's files
                clamav            ClamAV over the workflow's files
              Checksum files (SHA256SUMS) generated from a release's own files don't count as
              uploads for the last two unsafe practices.
  tags        A release event runs the workflow files of the release's TAG, not the default
              branch's. A tag whose commit is on the default branch passes. For any other
              published release, every release workflow at its tag (and the
              scripts and composite actions it uses) has to be a version that was on the default
              branch at some point. One that never was is a violation, and the release is deleted
              together with its tag, which removes that workflow version.
  publishers  Reads the releases the Release audit (release-audit.yml) deleted and finds the
              release workflows that published them: runs with event "release" on their tag, of
              workflows that create releases or upload built files to them (not those that only
              add checksums or edit release notes). Each of these workflows counts as a violation.
  decide      Removes the workflows with violations from the default branch (one commit per
              workflow, made by the Contents API with WORKFLOW_TOKEN, a token that may change
              workflow files) and deletes the flagged releases and tags. Opens one issue per run
              (label "release-workflow-removed").

Safety rules:
  - Only definite findings count. A check that couldn't run is reported and removes nothing.
  - ClamAV "Heuristics.*" and "PUA.*" detections are reported but don't count.
  - A workflow is only removed if the file on the default branch is still the version that was
    audited. If it changed since, the next run audits the new version.
  - If more workflows than --max-removals, or more releases than --max-deletions, would go in one
    run, none of them do and an issue asks a maintainer to look.
  - A removed workflow comes back with `git revert` of its removal commit. A deleted release
    doesn't come back.

Each step writes JSON: {"<workflow path or tag>": {"<check>": {"status": "...", "details": [...]}}}.
"""

import argparse
import json
import os
import re
import shlex
import shutil
import sys
import tempfile

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import branding_check
import release_audit
from release_audit import (
    ERROR,
    PASS,
    SKIPPED,
    VIOLATION,
    clamav,
    read_json,
    result,
    run,
    tail,
    write_json,
)

WORKFLOWS_DIR = ".github/workflows"
# Auditors: they delete releases or turn them back into drafts, they don't publish them. Never
# audit or remove them (an audit must not be able to switch itself off).
PROTECTED = (".github/workflows/release-audit.yml", ".github/workflows/release-workflow-audit.yml",
             ".github/workflows/release-version-check.yml")
BUILD_GATE = re.compile(r"^\./\.github/workflows/build-gate\.ya?ml$")
ISSUE_LABEL = "release-workflow-removed"
BOT = {"name": "github-actions[bot]", "email": "41898282+github-actions[bot]@users.noreply.github.com"}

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
CREATE_RELEASE_RE = re.compile(r"\bgh\s+release\s+create\b|\bcreateRelease\b|\b(?:softprops/action-gh-release"
                               r"|ncipollo/release-action|actions/create-release)\b")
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


def publishes(wf):
    """Creates releases or uploads built files to them (not only checksums or release notes)."""
    for j in wf["jobs"].values():
        text = "\n".join([j["text"], *j["helpers"].values()])
        if CREATE_RELEASE_RE.search(text) or (RELEASE_WRITE_RE.search(text) and uploads_build_output(text)):
            return True
    return False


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


# ---------- the release checks on the workflows' files ----------

def by_file(paths, findings, file_of):
    """Splits finding lines by the file they're about."""
    out = {p: [] for p in paths}
    for line in findings:
        f = file_of(line)
        if f in out:
            out[f].append(line)
    return out


def content_checks(checker, files):
    """{check: {file: result}} for the files (path -> text) of all release workflows."""
    out, paths = {}, sorted(files)

    # Branding: the same rules as License Guard and the Branding check.
    out["branding"] = {}
    for p in paths:
        hits = [f"{p}:{n}: {branding_check.RULES[rule][0]}: {line.strip()[:160]}"
                for rule, lines in branding_check.scan_text(files[p]).items() for n, line in lines] \
            if branding_check.applies(p) else []
        out["branding"][p] = result(VIOLATION, hits) if hits else result(PASS)

    # License Guard's full audit of the default branch, findings kept per file.
    upstream = os.environ.get("UPSTREAM_REPO", "")
    if upstream:
        res, violations = release_audit.license_guard_violations(checker, checker, upstream)
    else:
        res, violations = result(SKIPPED, ["UPSTREAM_REPO not set"]), []
    out["license_guard"] = {}
    for p in paths:
        mine = [v for v in violations if v.get("path") == p]
        out["license_guard"][p] = result(VIOLATION, release_audit.describe_violations(mine)) if mine else \
            res if res["status"] in (ERROR, SKIPPED) else result(PASS)

    # Malware techniques and ClamAV over copies of just these files (same relative paths, so the
    # scanners recognise their own files).
    work = tempfile.mkdtemp(prefix="release-workflows-")
    try:
        for p in paths:
            dst = os.path.join(work, p)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "w", encoding="utf-8") as f:
                f.write(files[p])
        out["malware_patterns"] = malware_patterns(checker, work, paths)
        res = clamav(work)
        out["clamav"] = {p: res if res["status"] == ERROR else result(PASS) for p in paths}
        if res["status"] in (VIOLATION, PASS):
            hits = [d for d in res["details"] if not d.startswith(("(heuristic", "heuristic"))]
            for p, lines in by_file(paths, hits, lambda d: d.split(": ", 1)[0]).items():
                if lines:
                    out["clamav"][p] = result(VIOLATION, lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return out


def malware_patterns(checker, work, paths):
    script = os.path.join(checker, ".github/scripts/malware_tree_scan.js")
    rules = os.path.join(checker, ".github/malware-rules.js")
    if not os.path.isfile(rules):
        rules = os.path.join(checker, ".github/workflows/malware-scan.yml")
    if not os.path.isfile(script) or not os.path.isfile(rules):
        return {p: result(SKIPPED, ["no malware scanner or rules on the default branch"]) for p in paths}
    # The rules are run as code: always this checkout's copy, given as an absolute path.
    rc, stdout, err = run(["node", script, work], env={"ALL_FILES": "1", "RULES_FILE": rules})
    if rc == 0:
        return {p: result(PASS) for p in paths}
    findings = [l for l in release_audit.error_lines(stdout) if l.startswith("::error file=")]
    if rc != 1 or not findings:
        return {p: result(ERROR, [f"malware_tree_scan.js failed (exit {rc}): {tail(err or stdout, 500)}"])
                for p in paths}
    split = by_file(paths, findings, lambda l: re.match(r"::error file=([^,:]+)", l).group(1))
    return {p: result(VIOLATION, lines) if lines else result(PASS) for p, lines in split.items()}


def cmd_scan(a):
    checker = os.path.abspath(a.repo)
    tree = Tree(checker)
    wfs = release_workflows(tree)
    files = {p: t for wf in wfs.values() for p, t in wf["files"].items()}
    content = content_checks(checker, files) if files else {}
    out = {}
    for path, wf in wfs.items():
        checks = {"unsafe_practices": check_unsafe(path, wf)}
        for name, per_file in content.items():
            rs = [per_file[p] for p in wf["files"]]
            bad = [d for r in rs if r["status"] == VIOLATION for d in r["details"]]
            errs = [d for r in rs if r["status"] == ERROR for d in r["details"]]
            checks[name] = result(VIOLATION, bad) if bad else result(ERROR, errs[:1]) if errs else \
                result(SKIPPED, rs[0]["details"]) if rs and all(r["status"] == SKIPPED for r in rs) else result(PASS)
        out[path] = {"blob": tree.blob(path), "files": sorted(wf["files"]), "checks": checks}
    print_results(out)
    write_json(a.out, out)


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


def check_tag(root, main_ref, tag):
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


def cmd_tags(a):
    root = os.path.abspath(a.repo)
    tags = [t for t in release_audit.read_text(a.tags).splitlines() if t.strip()]
    out = {t: {"changed_release_workflow": check_tag(root, a.main, t)} for t in tags}
    print_results(out)
    write_json(a.out, out)


# ---------- publishers ----------

def cmd_publishers(a):
    """The release workflows that ran for the releases the Release audit deleted."""
    out = {}
    if not a.flagged or not os.path.exists(a.flagged):
        print("No releases deleted by the Release audit to look at.")
        write_json(a.out, {"dry_run": False, "workflows": out})
        return
    flagged = read_json(a.flagged)
    repo = os.environ["GITHUB_REPOSITORY"]
    release_wfs = {p for p, wf in release_workflows(Tree(os.path.abspath(a.repo))).items() if publishes(wf)}
    for tag, reasons in flagged.get("releases", {}).items():
        rc, stdout, err = run(["gh", "api", "--paginate", f"repos/{repo}/actions/runs?event=release&branch={tag}&per_page=100",
                               "--jq", ".workflow_runs[] | {path, html_url}"], timeout=300)
        if rc != 0:
            raise RuntimeError(f"couldn't list the workflow runs of {tag}: {tail(err, 300)}")
        for r in gh_lines(stdout):
            path = r["path"].split("@")[0]
            if path in release_wfs and not any(i["tag"] == tag for i in out.get(path, [])):
                out.setdefault(path, []).append({"tag": tag, "run": r["html_url"], "reasons": reasons,
                                                 "audit": flagged.get("run", "")})
    write_json(a.out, {"dry_run": flagged.get("dry_run", False), "workflows": out})
    for path, items in out.items():
        print(f"{path}: published " + ", ".join(i.get("tag", "?") for i in items))


def gh_lines(text):
    """gh --jq prints one JSON object per line."""
    return [json.loads(l) for l in text.splitlines() if l.strip()]


# ---------- decide ----------

def print_results(out):
    for name, data in out.items():
        checks = data.get("checks", data)
        print(name)
        for k, v in checks.items():
            print(f"  {k}: {v['status']}" + "".join(f"\n    {d}" for d in v["details"]))


def bullet(details):
    lines = []
    for d in details:
        indent = "    " if d.startswith(release_audit.DETAIL_INDENT) else "  "
        lines.append(f"{indent}- `{d.strip().replace('`', chr(39))}`")
    return lines


def remove_workflow(repo, branch, path, blob, token, message):
    """Deletes path on branch with the Contents API, if it's still the audited version."""
    env = {"GH_TOKEN": token}
    current = release_audit.gh_api(f"repos/{repo}/contents/{path}?ref={branch}", "--jq", ".sha", env=env)
    current = str(current).strip()
    if current != blob:
        return f"changed since the audit (now {current[:12]}), left for the next run"
    release_audit.gh_api("-X", "DELETE", f"repos/{repo}/contents/{path}", env=env, input_json={
        "message": message, "sha": blob, "branch": branch, "committer": BOT, "author": BOT})
    return None


def cmd_decide(a):
    repo = os.environ["GITHUB_REPOSITORY"]
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_url = f"{server}/{repo}/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}"
    token = os.environ.get("WORKFLOW_TOKEN", "")
    scan = read_json(a.workflows) if os.path.exists(a.workflows) else {}
    tags = read_json(a.tags) if a.tags and os.path.exists(a.tags) else {}
    pubs = read_json(a.publishers) if a.publishers and os.path.exists(a.publishers) else {"workflows": {}}

    # Workflows to remove: own findings, plus having published a release the Release audit deleted.
    remove, errors = {}, {}
    for path, data in scan.items():
        if path in PROTECTED:
            continue
        for c, r in data["checks"].items():
            if r["status"] == VIOLATION:
                remove.setdefault(path, {})[c] = r["details"]
            elif r["status"] == ERROR:
                errors.setdefault(path, {})[c] = r["details"]
    pub_dry = pubs.get("dry_run", False)
    for path, items in pubs.get("workflows", {}).items():
        if path in PROTECTED or path not in scan:
            continue
        details = []
        for i in items:
            details.append(f"published release {i['tag']} ({i['run']}), deleted by the Release audit ({i['audit']})")
            details += [release_audit.DETAIL_INDENT + r.strip().lstrip("- ").strip("`*") for r in i.get("reasons", [])]
        if pub_dry and not a.dry_run:
            print(f"::notice::{path} published releases the Release audit flagged in a dry run; not removed")
            continue
        remove.setdefault(path, {})["published_deleted_release"] = details
    bad_tags = {t: d["changed_release_workflow"]["details"] for t, d in tags.items()
                if d["changed_release_workflow"]["status"] == VIOLATION}
    tag_errors = {t: d["changed_release_workflow"]["details"] for t, d in tags.items()
                  if d["changed_release_workflow"]["status"] == ERROR}

    summary = ["## Release workflow audit", "", "| Workflow | Result |", "| --- | --- |"]
    for path in scan:
        summary.append(f"| `{path}` | " + ("❌ violation: " + ", ".join(remove[path]) if path in remove else
                                          "⚠️ couldn't check: " + ", ".join(errors[path]) if path in errors else
                                          "✅ clean") + " |")
    summary += ["", f"Releases checked for changed release workflows: {len(tags)}, flagged: {len(bad_tags)}", ""]

    held, removed, failed, deleted = [], [], [], []
    if len(remove) > a.max_removals:
        held.append(f"{len(remove)} workflows would be removed in one run, more than the limit of {a.max_removals}")
    if len(bad_tags) > a.max_deletions:
        held.append(f"{len(bad_tags)} releases would be deleted in one run, more than the limit of {a.max_deletions}")
    if held:
        msg = "; ".join(held) + ". Nothing was removed or deleted: this many at once is more likely a false positive."
        print(f"::error::{msg}")
        summary += [f"> [!WARNING]\n> {msg}", ""]
    elif a.dry_run:
        for path in remove:
            print(f"[dry run] would remove {path}")
        for tag in bad_tags:
            print(f"[dry run] would delete release and tag {tag}")
    else:
        branch = a.branch
        for path in remove:
            if not token:
                failed.append((path, "WORKFLOW_TOKEN isn't set, so the workflow can't be removed"))
                continue
            message = (f"Remove {os.path.basename(path)}: release workflow audit found violations\n\n"
                       f"Removed automatically by the release workflow audit: {run_url}\n"
                       f"Restore with `git revert` of this commit once the violations are fixed.")
            try:
                why = remove_workflow(repo, branch, path, scan[path]["blob"], token, message)
            except RuntimeError as exc:
                why = str(exc)
            if why:
                print(f"::error::Couldn't remove {path}: {why}")
                failed.append((path, why))
            else:
                print(f"Removed {path}")
                removed.append(path)
        for tag in bad_tags:
            rc, _, err = run(["gh", "release", "delete", tag, "--repo", repo, "--cleanup-tag", "--yes"], timeout=120)
            if rc == 0:
                print(f"Deleted release and tag {tag}")
                deleted.append(tag)
            else:
                print(f"::error::Couldn't delete {tag}: {tail(err, 300)}")
                failed.append((tag, tail(err, 300)))

    body = []
    for path, checks in remove.items():
        state = "removed" if path in removed else "dry run" if a.dry_run and not held else "not removed"
        body.append(f"### `{path}` ({state})")
        for c, details in checks.items():
            body += [f"- **{c}**", *bullet(details)]
        body.append("")
    for tag, details in bad_tags.items():
        state = "deleted" if tag in deleted else "dry run" if a.dry_run and not held else "not deleted"
        body += [f"### Release `{tag}` ({state})", "- **changed_release_workflow**", *bullet(details), ""]
    for what, why in failed:
        body += [f"- Couldn't remove/delete `{what}`: {why}"]
    summary += body
    for path, checks in errors.items():
        summary += [f"### `{path}`: checks that couldn't run (nothing removed for them)"]
        for c, details in checks.items():
            summary += [f"- **{c}**", *bullet(details)]
    for tag, details in tag_errors.items():
        summary += [f"### `{tag}`: couldn't check (nothing deleted)", *bullet(details)]

    if body and not a.dry_run:
        if held:
            intro = ("; ".join(held) + ". Nothing was removed or deleted. If these are real violations, run the "
                     "**Release workflow audit** by hand with higher limits; otherwise fix the check on the default "
                     "branch.")
        else:
            intro = ("The release workflow audit found violations in these release workflows or releases. Removed "
                     "workflows come back with `git revert` of their removal commit once the violations are fixed. "
                     "Deleted releases can't be restored: publish a new release.")
        title = ("Release workflow audit: " + ("flagged, nothing removed" if held else
                 "removed " + ", ".join(os.path.basename(p) for p in removed + deleted) if removed or deleted else
                 "couldn't remove " + ", ".join(w for w, _ in failed)))
        release_audit.open_issue(repo, title, "\n".join([intro, "", f"Audit run: {run_url}", "", *body]),
                                 label=ISSUE_LABEL,
                                 label_description="A release workflow was removed by the release workflow audit")

    text = "\n".join(summary)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text + "\n")
    return 1 if held or failed else 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--repo", required=True, help="checkout of the default branch")
    s.add_argument("--out", required=True)
    t = sub.add_parser("tags")
    t.add_argument("--repo", required=True, help="checkout of the default branch with all history and tags")
    t.add_argument("--main", required=True, help="the default branch's ref in that checkout")
    t.add_argument("--tags", required=True, help="file with one release tag per line")
    t.add_argument("--out", required=True)
    p = sub.add_parser("publishers")
    p.add_argument("--repo", required=True, help="checkout of the default branch")
    p.add_argument("--flagged", help="flagged.json from the Release audit")
    p.add_argument("--out", required=True)
    d = sub.add_parser("decide")
    d.add_argument("--workflows", required=True, help="output of scan")
    d.add_argument("--tags", help="output of tags")
    d.add_argument("--publishers", help="output of publishers")
    d.add_argument("--branch", required=True, help="the default branch")
    d.add_argument("--max-removals", type=int, default=2)
    d.add_argument("--max-deletions", type=int, default=10)
    d.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    return {"scan": cmd_scan, "tags": cmd_tags, "publishers": cmd_publishers, "decide": cmd_decide}[a.cmd](a) or 0


if __name__ == "__main__":
    sys.exit(main())
