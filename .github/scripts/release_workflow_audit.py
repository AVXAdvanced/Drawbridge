#!/usr/bin/env python3
"""
Release workflow audit: checks the GitHub Actions workflows of each release, and deletes a
release (with its git tag) whose workflows have violations. The workflow files on the default
branch are never changed. One tracker issue lists the default branch's workflows that violate.

Every workflow is checked, with the scripts (.github/scripts/) and local composite actions it
uses. A release event, and the push of a tag, run the workflow files of the TAG, so for each
release they're read from its tag. The auditors (release-audit.yml, release-workflow-audit.yml,
release-version-check.yml) delete releases or turn them back into drafts and aren't checked.

Used by .github/workflows/release-workflow-audit.yml in these steps:

  tags    Per published release, on the workflows at its tag, and on the default branch's
          workflows (the "control"):
            unsafe_practices  third-party actions not pinned to a full commit SHA, downloads piped
                              into a shell, attacker-controlled event fields (issue or PR titles,
                              branch names, ...) expanded inside scripts, write-all permissions,
                              pull_request_target workflows that run the pull request's code (check
                              it out over the workspace or execute files from it; fetching it as
                              data to scan is fine), jobs that upload files to a release without
                              passing the build gate (build-gate.yml), and jobs that upload files to
                              a release that they downloaded instead of building them. Checksum
                              files (SHA256SUMS) don't count as uploads for the last two.
            branding          Dortania's or the former name used for this project
            malware_patterns  the "high" malware techniques
            clamav            ClamAV (Heuristics.* and PUA.* detections don't count)
            license_guard     License Guard's findings in these files (default branch only: the
                              Release audit, release-audit.yml, runs it on every tag's tree)
            changed_workflow  a tag whose commit isn't on the default branch, with a workflow,
                              script or composite action in a version that was never on it
          Each version of a file is only scanned once, however many releases share it.
  decide  Deletes the releases with violations, together with their tags, and keeps one tracker
          issue listing the default branch's violating workflows (closed when there are none).

Safety rules, because a deleted release and tag can't be restored:
  - Only a definite finding counts. A check that couldn't run is reported and deletes nothing.
  - A finding on a tag only counts if the default branch doesn't have the same finding right now
    (line numbers aside). Otherwise it isn't specific to the release (most likely a new rule or a
    problem on the default branch, which the tracker issue lists) and no release is deleted for it.
  - If more releases than --max-deletions would be deleted in one run, none are, and an issue
    asks a maintainer to look.

tags writes JSON: {"<tag> or (control)": {"checks": {"<check>": {"status": "pass|violation|error|
skipped", "details": [...]}}, "workflows": {"<workflow>": ["<check with a finding in it>", ...]},
"files": {"<workflow>": ["<its file and the scripts and composite actions it uses>", ...]}}}.
"""

import argparse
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
CONTROL = "(control)"
# Auditors: they delete releases or turn them back into drafts, they don't publish them. Never
# audit them (an audit must not be able to switch itself off).
PROTECTED = (".github/workflows/release-audit.yml", ".github/workflows/release-workflow-audit.yml",
             ".github/workflows/release-version-check.yml")
# The malware scanners describe the techniques they look for.
SCANNER_FILES = (".github/scripts/malware_tree_scan.js", ".github/scripts/kext_scan.js",
                 ".github/workflows/malware-scan.yml", ".github/workflows/pr-malware-gate.yml")
BUILD_GATE = re.compile(r"^\./\.github/workflows/build-gate\.ya?ml$")
TRACKER_LABEL = "workflow-violations"
TRACKER_TITLE = "Workflows with violations (release workflow audit)"
CONTENT_CHECKS = ("branding", "malware_patterns", "clamav")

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
COMMENT_LINE_RE = re.compile(r"^\s*(?:#|//).*$", re.MULTILINE)
# Event fields anyone can set (titles, bodies, branch names, commit messages).
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{[^}]*\b(?:github\.event\.(?:issue\.(?:title|body)|comment\.body|review\.body|review_comment\.body"
    r"|pull_request\.(?:title|body|head\.ref|head\.label)|head_commit\.(?:message|author\.(?:name|email))|commits"
    r"|workflow_run\.(?:head_branch|head_commit\.message|display_title)|release\.(?:name|body)"
    r"|discussion\.(?:title|body)|pages)|github\.head_ref)\b[^}]*\}\}")
# Fetching files from outside the run (to upload them instead of what was built).
FETCH_RE = re.compile(r"\b(?:curl|wget)\b[^\n]*(?:\s-[A-Za-z]*[oO]\b|\s--output\b|\s--remote-name\b|\s>\s)"
                      r"|\bgh\s+(?:release|run)\s+download\b|/releases/assets/")
# The pull request's code under pull_request_target.
PR_HEAD_RE = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref|repo)|github\.head_ref|merge_commit_sha"
                        r"|refs/pull/")
# git commands that put the PR's code into the current folder (`git -C <folder> ...` doesn't match).
GIT_PR_CHECKOUT_RE = re.compile(r"\bgit\s+(?:-c\s+\S+\s+)*(?:checkout|switch|merge|pull|reset)\b[^\n]*"
                                r"(?:pr-head|pr/head|refs/pull|FETCH_HEAD|HEAD_SHA|head\.sha|head_ref)")
# Folders the PR's code is put into as data.
DATA_DIR_RES = (re.compile(r"\bgit\s+init\s+(?:-q\s+)?[\"']?([\w./$-]+)"),
                re.compile(r"\bgit\s+-C\s+[\"']?([\w./$-]+)"),
                re.compile(r"\btar\s+-x\S*\s+(?:\S+\s+)*?-C\s+[\"']?([\w./$-]+)"))


def exec_from_re(folder):
    """Commands that run code from folder."""
    f = re.escape(folder.strip("\"'").rstrip("/"))
    return re.compile(
        rf"\b(?:python3?|bash|sh|zsh|node|ruby|perl|pwsh|source)\s+(?:-\S+\s+)*[\"']?(?:\./)?{f}/"
        rf"|(?:^|[\s;&|(])[\"']?\./{f}/"
        rf"|\b(?:npm|yarn|pnpm)\s+(?:ci|install|run|exec)\b[^\n]*(?:--prefix|-C|--cwd)\s+[\"']?{f}\b"
        rf"|\bpip3?\s+install\b[^\n]*\s[\"']?(?:\./)?{f}\b|\bmake\s+-C\s+[\"']?{f}\b", re.MULTILINE)


# ---------- reading a tree ----------

class Tree:
    """Files of a commit (ref) in a checkout."""

    def __init__(self, root, ref):
        self.root, self.ref = root, ref
        self._blobs = None

    def git(self, *args):
        rc, out, err = run(["git", "-C", self.root, *args], timeout=300)
        if rc != 0:
            raise RuntimeError(f"git {args[0]} failed: {tail(err, 300)}")
        return out

    def blobs(self):
        """{path: blob} of everything under .github/"""
        if self._blobs is None:
            out = self.git("ls-tree", "-r", self.ref, "--", ".github")
            self._blobs = {line.split("\t", 1)[1]: line.split()[2] for line in out.splitlines()
                           if line.split()[1] == "blob"}
        return self._blobs

    def list(self, folder):
        return sorted(p for p in self.blobs() if p.startswith(folder.rstrip("/") + "/"))

    def read(self, path):
        return self.git("cat-file", "blob", self.blobs()[path]) if path in self.blobs() else None

    def blob(self, path):
        return self.blobs()[path]


# ---------- finding workflows ----------

def triggers(doc):
    on = doc.get("on", doc.get(True))  # YAML 1.1 reads a bare `on` key as True
    if isinstance(on, str):
        return {on}
    return set(on) if isinstance(on, (list, dict)) else set()


def step_text(step):
    parts = [str(step.get("run", "")), str(step.get("uses", ""))]
    parts += [str(v) for v in (step.get("with") or {}).values()]
    return "\n".join(parts)


def job_steps(job):
    return [s for s in job.get("steps") or [] if isinstance(s, dict)]


def job_text(job):
    if job.get("uses"):
        return str(job["uses"])
    return "\n".join(step_text(s) for s in job_steps(job))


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


def workflows(tree):
    """{path: {"text", "doc", "jobs": {job: {"job", "text", "helpers"}}, "files", "error"}} for every
    workflow but the auditors."""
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
        out[path] = {"text": text, "doc": doc, "jobs": jobs, "error": error,
                     "files": {path: text, **helper_files(tree, text)}}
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


def runs_pr_code(name, job):
    """Why job runs the pull request's code, or None. Fetching it into a folder as data is fine,
    as long as nothing in that folder is executed."""
    data_dirs = set()
    for s in job_steps(job):
        uses, w, script = str(s.get("uses", "")), s.get("with") or {}, str(s.get("run", ""))
        if uses.startswith("actions/checkout") and (PR_HEAD_RE.search(str(w.get("ref", "")))
                                                   or PR_HEAD_RE.search(str(w.get("repository", "")))):
            if not w.get("path"):
                return f"job `{name}` checks the pull request's code out over the workspace"
            data_dirs.add(str(w["path"]))
        if re.search(r"\bgh\s+pr\s+checkout\b", script):
            return f"job `{name}` checks the pull request's code out with gh pr checkout"
        if GIT_PR_CHECKOUT_RE.search(script):
            return f"job `{name}` checks the pull request's code out in the workspace"
        for rx in DATA_DIR_RES:
            data_dirs.update(m.group(1) for m in rx.finditer(script))
        for d in sorted(data_dirs):
            if d not in (".", "./") and exec_from_re(d).search(script):
                return f"job `{name}` runs files from `{d}`, where the pull request's code is"
    return None


def check_unsafe(path, wf):
    if wf["error"]:
        return result(ERROR, [f"{path}: {wf['error']}"])
    doc, found = wf["doc"], []
    if permissions_write_all(doc):
        found.append(f"{path}: permissions: write-all")
    composite = {p: t for p, t in wf["files"].items() if p.startswith(".github/actions/")}
    uses = [str(s.get("uses")) for j in wf["jobs"].values() for s in job_steps(j["job"]) if s.get("uses")]
    uses += [str(j["job"]["uses"]) for j in wf["jobs"].values() if j["job"].get("uses")]
    uses += [u for t in composite.values() for u in USES_LINE_RE.findall(t)]
    for u in sorted(set(uses)):
        if unpinned(u):
            found.append(f"{path}: third-party action `{u}` isn't pinned to a full commit SHA")
    pr_target = "pull_request_target" in triggers(doc)
    for name, j in wf["jobs"].items():
        if permissions_write_all(j["job"]):
            found.append(f"{path}: job `{name}` has permissions: write-all")
        if pr_target:
            why = runs_pr_code(name, j["job"])
            if why:
                found.append(f"{path}: runs on pull_request_target (write token and secrets) and {why}")
        steps = job_steps(j["job"])
        inline = [str(s.get("run", "")) for s in steps] + [str((s.get("with") or {}).get("script", "")) for s in steps]
        for t in inline:
            for m in UNTRUSTED_EXPR_RE.finditer(t):
                found.append(f"{path}: job `{name}` expands `{m.group(0)}` inside a script (pass it in env: instead)")
        for where, t in [(path, j["text"]), *j["helpers"].items()]:
            if where not in SCANNER_FILES and PIPE_TO_SHELL_RE.search(COMMENT_LINE_RE.sub("", t)):
                found.append(f"{where}: pipes a download into a shell")
        all_text = "\n".join([j["text"], *j["helpers"].values()])
        if RELEASE_WRITE_RE.search(all_text) and uploads_build_output(all_text):
            if not passes_gate(wf["jobs"], name):
                found.append(f"{path}: job `{name}` uploads files to a release without needing the build gate "
                             "(build-gate.yml)")
            if FETCH_RE.search(all_text):
                found.append(f"{path}: job `{name}` uploads files to a release and also downloads files, so it "
                             "may publish files it didn't build")
    for where, t in composite.items():
        for m in UNTRUSTED_EXPR_RE.finditer(t):
            found.append(f"{where}: expands `{m.group(0)}` inside a script")
    return result(VIOLATION, sorted(set(found))) if found else result(PASS)


# ---------- the release checks on the workflows' files ----------

def file_of(finding):
    """The file a finding line is about."""
    if " — " in finding:  # License Guard: "<title> — <path>"
        return finding.rsplit(" — ", 1)[1].strip()
    return re.split(r"[:,]", re.sub(r"^::error file=", "", finding.strip()), maxsplit=1)[0]


def malware_patterns(checker, folder, paths):
    script = os.path.join(checker, ".github/scripts/malware_tree_scan.js")
    rules = os.path.join(checker, ".github/malware-rules.js")
    if not os.path.isfile(rules):
        rules = os.path.join(checker, ".github/workflows/malware-scan.yml")
    if not os.path.isfile(script) or not os.path.isfile(rules):
        return {p: result(SKIPPED, ["no malware scanner or rules on the default branch"]) for p in paths}
    # The rules are run as code: always the default branch's copy, given as an absolute path.
    rc, stdout, err = run(["node", script, folder], env={"ALL_FILES": "1", "RULES_FILE": rules})
    if rc == 0:
        return {p: result(PASS) for p in paths}
    findings = [l for l in release_audit.error_lines(stdout) if l.startswith("::error file=")]
    if rc != 1 or not findings:
        return {p: result(ERROR, [f"malware_tree_scan.js failed (exit {rc}): {tail(err or stdout, 500)}"])
                for p in paths}
    hits = {p: [l for l in findings if file_of(l) == p] for p in paths}
    return {p: result(VIOLATION, h) if h else result(PASS) for p, h in hits.items()}


def scan_files(checker, trees):
    """Branding, malware techniques and ClamAV over every version of the files in trees
    ({name: {path: (blob, text)}}). Returns {(path, blob): {check: result}}."""
    out, work, dirs = {}, tempfile.mkdtemp(prefix="workflow-files-"), {}
    try:
        for n, files in enumerate(trees.values()):
            for path, (blob, text) in files.items():
                if (path, blob) in out:
                    continue
                hits = [f"{path}:{line_no}: {branding_check.RULES[rule][0]}: {line.strip()[:160]}"
                        for rule, lines in branding_check.scan_text(text).items() for line_no, line in lines] \
                    if branding_check.applies(path) else []
                out[(path, blob)] = {"branding": result(VIOLATION, hits) if hits else result(PASS)}
                # One folder per tree, with the files at their own relative paths, so the malware
                # scanner recognises its own files.
                dst = os.path.join(work, str(n), path)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, "w", encoding="utf-8") as f:
                    f.write(text)
                dirs.setdefault(str(n), {})[path] = blob
        for n, files in dirs.items():
            for path, res in malware_patterns(checker, os.path.join(work, n), sorted(files)).items():
                out[(path, files[path])]["malware_patterns"] = res
        res = clamav(work)
        for n, files in dirs.items():
            for path, blob in files.items():
                hits = [d.split("/", 1)[1] for d in res["details"]
                        if res["status"] == VIOLATION and d.startswith(f"{n}/{path}: ")]
                out[(path, blob)]["clamav"] = result(VIOLATION, hits) if hits else \
                    res if res["status"] == ERROR else result(PASS)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return out


def license_guard(checker):
    """License Guard's audit of the default branch: (findings by file, overall result)."""
    upstream = os.environ.get("UPSTREAM_REPO", "")
    if not upstream:
        return {}, result(SKIPPED, ["UPSTREAM_REPO not set"])
    res = release_audit.check_license_guard(checker, checker, upstream)
    per_file, current = {}, None
    if res["status"] == VIOLATION:
        # Named "<title> — <path>", each followed by its indented lines.
        for d in res["details"][1:]:
            if not d.startswith(release_audit.DETAIL_INDENT):
                current = file_of(d)
            per_file.setdefault(current, []).append(d)
    return per_file, res


# ---------- changed workflows ----------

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


def check_changed(root, main_ref, tag, tree, paths):
    # A tag on the default branch's history ran exactly what the default branch had then.
    rc, _, err = run(["git", "-C", root, "merge-base", "--is-ancestor", f"refs/tags/{tag}^{{commit}}", main_ref])
    if rc == 0:
        return result(PASS)
    if rc != 1:
        return result(ERROR, [f"couldn't compare {tag} with {main_ref}: {tail(err, 300)}"])
    try:
        known = main_blobs(root, main_ref, paths)
        bad = [p for p in paths if tree.blob(p) not in known[p]]
    except RuntimeError as exc:
        return result(ERROR, [str(exc)])
    return result(VIOLATION, [f"{p}: this version was never on the default branch" for p in bad]) if bad \
        else result(PASS)


# ---------- tags ----------

def combine(results):
    bad = [d for r in results if r["status"] == VIOLATION for d in r["details"]]
    errors = [d for r in results if r["status"] == ERROR for d in r["details"]]
    if bad:
        return result(VIOLATION, list(dict.fromkeys(bad)))
    if errors:
        return result(ERROR, list(dict.fromkeys(errors))[:3])
    if results and all(r["status"] == SKIPPED for r in results):
        return results[0]
    return result(PASS)


def findings_by_workflow(wfs, checks):
    """{workflow: [checks with a finding in its files]}"""
    out = {}
    for c, r in checks.items():
        for d in r["details"] if r["status"] == VIOLATION else []:
            if d.startswith(release_audit.DETAIL_INDENT):
                continue
            f = file_of(d)
            for p, wf in wfs.items():
                if f in wf["files"] and c not in out.setdefault(p, []):
                    out[p].append(c)
    return out


def cmd_tags(a):
    root = os.path.abspath(a.repo)
    tags = [t for t in release_audit.read_text(a.tags).splitlines() if t.strip()]
    trees = {CONTROL: Tree(root, a.main), **{t: Tree(root, f"refs/tags/{t}") for t in tags}}
    found, files, out = {}, {}, {}
    for name, tree in trees.items():
        try:
            found[name] = workflows(tree)
            files[name] = {p: (tree.blob(p), t) for wf in found[name].values() for p, t in wf["files"].items()}
        except RuntimeError as exc:
            out[name] = {"checks": {"workflows": result(ERROR, [str(exc)])}, "workflows": {}}
    scanned = scan_files(root, files)
    lg_files, lg_res = license_guard(root)

    for name, wfs in found.items():
        checks = {"unsafe_practices": combine([check_unsafe(p, wf) for p, wf in wfs.items()])}
        for c in CONTENT_CHECKS:
            checks[c] = combine([scanned[(p, b)][c] for p, (b, _) in files[name].items()])
        if name == CONTROL:
            mine = [d for p in files[name] for d in lg_files.get(p, [])]
            checks["license_guard"] = result(VIOLATION, mine) if mine else \
                lg_res if lg_res["status"] in (ERROR, SKIPPED) else result(PASS)
        else:
            checks["changed_workflow"] = check_changed(root, a.main, name, trees[name], sorted(files[name]))
        out[name] = {"checks": checks, "workflows": findings_by_workflow(wfs, checks),
                     "files": {p: sorted(wf["files"]) for p, wf in wfs.items()}}
    print_results(out)
    write_json(a.out, out)


def print_results(out):
    for name, data in out.items():
        print(name)
        for k, v in data["checks"].items():
            print(f"  {k}: {v['status']}" + "".join(f"\n    {d}" for d in v["details"]))


# ---------- decide ----------

def normalize(finding):
    """A finding without line numbers, to compare a tag's with the default branch's."""
    return re.sub(r"(?::|,line=)\d+(?=[:,])", "", finding.strip())


def bullet(details):
    return [("    " if d.startswith(release_audit.DETAIL_INDENT) else "  ") + f"- `{d.strip().replace('`', chr(39))}`"
            for d in details]


def by_workflow(data, checks):
    return [f"- `{wf}`: " + ", ".join(c for c in cs if c in checks)
            for wf, cs in sorted(data.get("workflows", {}).items()) if any(c in checks for c in cs)]


def update_tracker(repo, control, run_url, dry_run):
    """One open issue listing the default branch's workflows that violate; closed when there are none."""
    bad = {c: r for c, r in control["checks"].items() if r["status"] == VIOLATION}
    rc, stdout, err = run(["gh", "api", f"repos/{repo}/issues?labels={TRACKER_LABEL}&state=open&per_page=10",
                           "--jq", ".[] | select(.pull_request == null) | .number"], timeout=120)
    if rc != 0:
        print(f"::warning::Couldn't look up the tracker issue: {tail(err, 300)}")
        return
    open_issues = stdout.split()
    if dry_run:
        print(f"[dry run] tracker issue: {len(bad)} check(s) with violations, open: {open_issues or 'none'}")
        return
    if not bad:
        for n in open_issues:
            release_audit.gh_api("-X", "POST", f"repos/{repo}/issues/{n}/comments",
                                 input_json={"body": f"No workflow violates anymore ({run_url}). Closing."})
            release_audit.gh_api("-X", "PATCH", f"repos/{repo}/issues/{n}", input_json={"state": "closed"})
        return
    body = [("The release workflow audit found violations in these workflows on the default branch (with the "
             "scripts and composite actions they use). While the default branch has a finding, no release is "
             "deleted for the same finding, so please fix them here."), "", f"Last audit run: {run_url}", "",
            "### Workflows", *by_workflow(control, bad), ""]
    for c, r in bad.items():
        body += [f"### {c}", *bullet(r["details"]), ""]
    text = "\n".join(body)[:60000]
    if open_issues:
        release_audit.gh_api("-X", "PATCH", f"repos/{repo}/issues/{open_issues[0]}", input_json={"body": text})
        print(f"Updated tracker issue #{open_issues[0]}")
        return
    try:
        release_audit.gh_api("-X", "POST", f"repos/{repo}/labels", input_json={
            "name": TRACKER_LABEL, "color": "d93f0b", "description": "Workflows the release workflow audit flags"})
    except RuntimeError:
        pass  # already exists
    issue = release_audit.gh_api("-X", "POST", f"repos/{repo}/issues",
                                 input_json={"title": TRACKER_TITLE, "body": text, "labels": [TRACKER_LABEL]})
    print(f"Opened tracker issue #{issue['number']}")


def cmd_decide(a):
    repo = os.environ["GITHUB_REPOSITORY"]
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_url = f"{server}/{repo}/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}"
    data = read_json(a.results)
    control = data.pop(CONTROL, {"checks": {}, "workflows": {}})
    # A tag's finding only counts if the default branch hasn't got it too; a check the default
    # branch couldn't run doesn't count at all.
    known = {c: {normalize(d) for d in r["details"]} for c, r in control["checks"].items() if r["status"] == VIOLATION}
    untrusted = {c for c, r in control["checks"].items() if r["status"] in (ERROR, SKIPPED)} - {"license_guard"}

    summary = ["## Release workflow audit", "", "### Default branch", ""]
    summary += [f"- `{c}`: {r['status']}" for c, r in control["checks"].items()]
    summary += ["", *by_workflow(control, control["checks"]), "", "| Release | Result |", "| --- | --- |"]
    to_delete, errors = {}, {}
    for tag, entry in data.items():
        bad, failed = {}, {}
        for c, r in entry["checks"].items():
            if r["status"] == ERROR:
                failed[c] = r
            elif r["status"] == VIOLATION and c not in untrusted:
                new = [d for d in r["details"] if normalize(d) not in known.get(c, set())]
                if new:
                    bad[c] = result(VIOLATION, new)
        if bad:
            to_delete[tag] = bad
        if failed:
            errors[tag] = failed
        summary.append(f"| `{tag}` | " + ("❌ violation: " + ", ".join(bad) if bad else
                                         "⚠️ couldn't check: " + ", ".join(failed) if failed else "✅ clean") + " |")
    summary.append("")

    def reasons(tag, bad):
        # The workflows behind the findings that count (not those the default branch has too).
        lines = []
        for wf, wf_files in sorted(data[tag].get("files", {}).items()):
            cs = [c for c, r in bad.items() if any(file_of(d) in wf_files for d in r["details"]
                                                   if not d.startswith(release_audit.DETAIL_INDENT))]
            if cs:
                lines.append(f"- workflow `{wf}`: " + ", ".join(cs))
        return lines + [line for c, r in bad.items() for line in (f"- **{c}**", *bullet(r["details"]))]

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
        body += [f"### `{tag}` ({state})", *reasons(tag, bad), ""]
    body += [f"- Couldn't delete `{tag}`: {err}" for tag, err in failed_deletes]
    summary += body
    for tag, failed in errors.items():
        summary += [f"### `{tag}`: checks that couldn't run (nothing deleted for them)",
                    *[line for c, r in failed.items() for line in (f"- **{c}**", *bullet(r["details"]))], ""]

    if body and not a.dry_run:
        if hold:
            intro = (f"{len(to_delete)} releases were flagged, more than the limit of {a.max_deletions}, so none was "
                     "deleted. If these are real violations, run the **Release workflow audit** by hand with a "
                     "higher `max_deletions`; otherwise fix the check on the default branch.")
            title = f"Release workflow audit: {len(to_delete)} releases flagged, none deleted"
        else:
            intro = ("The workflows of these releases (the versions at their tags, which are the ones a release "
                     "runs) have violations the default branch doesn't have, so the releases were deleted together "
                     "with their git tags. The workflow files themselves weren't changed. A deleted release can't "
                     "be restored: publish a new release from the default branch.")
            title = ("Release workflow audit: deleted " + ", ".join(deleted) if deleted else
                     "Release workflow audit: couldn't delete " + ", ".join(t for t, _ in failed_deletes))
        release_audit.open_issue(repo, title, "\n".join([intro, "", f"Audit run: {run_url}", "", *body]))
    if control["checks"]:
        update_tracker(repo, control, run_url, a.dry_run)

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
    d.add_argument("--max-deletions", type=int, default=3000)
    d.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    return {"tags": cmd_tags, "decide": cmd_decide}[a.cmd](a) or 0


if __name__ == "__main__":
    sys.exit(main())
