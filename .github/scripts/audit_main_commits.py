"""Audit the commits on main and Preview (audit-main.yml).

The "Main Security" and "Preview Branch" rulesets require signed commits and a pull request on these two
branches, with no bypass. But an admin can edit or turn off a ruleset, and nothing would then show that a
branch took a commit it should not have. So every commit on them after the baseline must be one of:

  owner     GitHub reports its signature verified, and its committer is the repository's owner;
  merged    GitHub reports its signature verified, AND it is part of a merged pull request into main or
            Preview (GET /repos/{repo}/commits/{sha}/pulls), whoever committed it: GitHub (web-flow:
            merges, rebases, Dependabot, edits on github.com) or a contributor whose own commits a merge
            commit brought in. A commit pushed or made on github.com straight onto either is still a
            finding. Both bases count on both branches: they are merged into each other, and GitHub names
            only the pull request that first brought a commit in. So a reviewed commit of one branch
            pushed straight onto the other is not a finding by this rule; on main, the next one covers it.

On main, every commit on its first-parent line after MAIN_SOURCE_BASELINE (each step main itself took) must
also be the merge of a pull request from this repository's Preview, whoever signed or committed it. The
required check "Only Preview into main" refuses any other pull request; this shows if one got past it.

Anything else is a finding. This is detection, not prevention: whoever can push to the branch can also
change this script and its workflow.

Usage: audit_main_commits.py audit [BEFORE AFTER]
       audit_main_commits.py report < findings
       audit_main_commits.py failed
Env:   GH_REPO         owner/repo (required)
       GH_TOKEN        contents, pull-requests: read for audit; issues: write for report and failed
       AUDITED_BRANCH  the audited branch (required); report and failed keep the issues of main or Preview
       AUDITED_SHA     the audited commit, for report (optional; see audited_tip_is_current)
       RUN_URL         the run, linked from the issue (optional)
       AUDIT_BASELINE, AUDIT_SOURCE_BASELINE
                       TESTS ONLY: replace BASELINE_COMMIT and MAIN_SOURCE_BASELINE

audit:  run in a full clone with HEAD on the branch. Checks, newest first and once each: every commit after the
        baseline committed in the last WINDOW_DAYS days, the newest MIN_COMMITS whatever their dates (a
        back-dated commit is still checked) and, given a pushed range, every commit in BEFORE..AFTER (and a
        finding if AFTER does not contain BEFORE: a rewritten branch). Prints one finding per line,
        "<sha>\\t<author>\\t<reason>", on stdout; nothing when all is well.
report: reads those lines on stdin and keeps one issue per branch in step, found by its exact title: opened when
        there are findings, a comment with the new list added when they change (no list is ever edited, so runs
        that finish out of order cannot hide each other's findings), closed with a comment when there are none.
        Exits 1 on findings. Also closes the issue `failed` opens.
failed: the audit itself failed (an API error, a missing baseline, a rewritten branch), so nothing
        was checked: opens the issue "The audit of <branch> failed", or comments on it if it is already open.
Exit:   0 = clean, 1 = findings, 2 = the audit could not run.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time

# How far back the audit looks, and how many commits it checks whatever their dates.
WINDOW_DAYS = 90
MIN_COMMITS = 50
# The newest commit on main without a verified signature (2026-07-20): it and its ancestors are not
# audited. After a finding has been dealt with (reverted, key rotated), move this to the newest commit
# reviewed.
BASELINE_COMMIT = "61d77d713b48bc72a283ab5e6834475da0fd54af"
# The audited branches and the ruleset that protects each. A commit the owner did not commit must belong to
# a pull request merged into one of them.
RULESETS = {"main": "Main Security", "Preview": "Preview Branch"}
# The tip of main when it began to take pull requests from Preview only (2026-12-27); older ones came from any
# branch. Move it, like BASELINE_COMMIT, past a finding that has been dealt with.
MAIN_SOURCE_BASELINE = "b35b34c79d61a3cf5d3d47bc0f39ae28da8a258b"
ZERO_SHA = "0" * 40
PAGE_SIZE = 100

_SHA = re.compile(r"[0-9a-f]{40}")
_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


class AuditError(Exception):
    """The audit could not run to the end."""


def program(name):
    """The full path of a program on PATH, so what starts is never left to the system's own lookup."""
    path = shutil.which(name)
    if path is None:
        raise AuditError(f"{name} is not installed or not on PATH")
    return path


def run(args, stdin=None):
    """Run a command and return its stdout; AuditError if it fails."""
    result = subprocess.run([program(args[0]), *args[1:]], input=stdin, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise AuditError(f"{' '.join(args[:3])} failed: {result.stderr.strip()[:300]}")
    return result.stdout


def succeeds(args):
    """True if the command exits 0."""
    return subprocess.run([program(args[0]), *args[1:]], capture_output=True, check=False).returncode == 0


def log(message):
    print(message, file=sys.stderr)


def repo_from_env(env):
    repo = env.get("GH_REPO", "")
    if not _REPO.fullmatch(repo):
        raise AuditError(f"GH_REPO must be owner/repo, not {repo!r}")
    return repo, repo.split("/", 1)[0]


def branch_from_env(env):
    branch = env.get("AUDITED_BRANCH", "")
    if branch not in RULESETS:
        raise AuditError(f"AUDITED_BRANCH must be one of {', '.join(RULESETS)}, not {branch!r}")
    return branch


def issue_title(branch):
    return f"Unexpected commit on {branch}"


def failed_issue_title(branch):
    return f"The audit of {branch} failed"


def clean(text):
    """Make text safe for one Markdown table cell: printable ASCII, no pipe, backtick, angle bracket or @."""
    text = "".join(c if " " <= c <= "~" else " " for c in text)
    text = text.translate(str.maketrans("|`<>", "/'()")).replace("@", " at ")
    return text[:200]


def finding(sha, reason, cmd=run):
    try:
        author = clean(cmd(["git", "show", "-s", "--format=%an", sha]).strip())
    except AuditError:
        author = ""
    return f"{sha}\t{author or 'unknown'}\t{clean(reason)}"


def commits_to_audit(baseline, now, pushed=None, cmd=run, ok=succeeds):
    """Return (SHAs to check newest first, once each; the pushed tip if the branch was rewritten, else None)."""
    since = now - WINDOW_DAYS * 86400
    newest = cmd(["git", "rev-list", "--topo-order", f"--max-count={MIN_COMMITS}", "HEAD", "--not", baseline]).split()
    recent = []
    for line in cmd(["git", "rev-list", "--topo-order", "--format=%ct %H", "--no-commit-header",
                     "HEAD", "--not", baseline]).splitlines():
        stamp, sha = line.split()
        if int(stamp) >= since:
            recent.append(sha)
    in_range, rewritten = [], None
    if pushed and pushed[0] != ZERO_SHA:
        before, after = pushed
        if ok(["git", "merge-base", "--is-ancestor", before, after]):
            # --not baseline: commits the baseline covers are not findings here either (a PR that
            # must land an unsigned commit moves the baseline past it).
            in_range = cmd(["git", "rev-list", "--topo-order", f"{before}..{after}", "--not", baseline]).split()
        else:
            rewritten = after
    return list(dict.fromkeys(newest + recent + in_range)), rewritten


def api(path, cmd=run):
    return json.loads(cmd(["gh", "api", path]))


def merged_pulls(repo, sha, get=api):
    """Return the merged pull requests GitHub names for a commit."""
    pulls = get(f"repos/{repo}/commits/{sha}/pulls?per_page={PAGE_SIZE}")
    if len(pulls) >= PAGE_SIZE:
        raise AuditError(f"{sha} is in {PAGE_SIZE}+ pull requests; the audit reads one page")
    return [p for p in pulls if p.get("merged_at")]


def audit_source(repo, sha, get=api):
    """Return why a commit on main's first-parent line is a finding, or None if it merged Preview."""
    for pull in merged_pulls(repo, sha, get):
        head = pull.get("head") or {}
        if (pull.get("merge_commit_sha") == sha and (pull.get("base") or {}).get("ref") == "main"
                and head.get("ref") == "Preview" and (head.get("repo") or {}).get("full_name") == repo):
            return None
    return "main took it other than by merging a pull request from Preview"


def audit_commit(repo, owner, sha, get=api):
    """Return why a commit is a finding, or None if it is allowed."""
    commit = get(f"repos/{repo}/commits/{sha}")
    verification = (commit.get("commit") or {}).get("verification") or {}
    login = (commit.get("committer") or {}).get("login")
    if verification.get("verified") is not True:
        return f"no verified signature (GitHub: {verification.get('reason') or 'unknown'})"
    if login == owner:
        return None
    if any((p.get("base") or {}).get("ref") in RULESETS for p in merged_pulls(repo, sha, get)):
        return None
    return (f"signed and verified, committed by {login or '(no GitHub account)'}, "
            f"but not part of a merged pull request into {' or '.join(RULESETS)}")


def audit(args, env, now=None, cmd=run, ok=succeeds, get=api):
    """Return the finding lines."""
    repo, owner = repo_from_env(env)
    if len(args) not in (0, 2):
        raise AuditError("usage: audit_main_commits.py audit [BEFORE AFTER]")
    if args and not all(_SHA.fullmatch(a) for a in args):
        raise AuditError("the pushed range must be two full SHAs")
    branch = env.get("AUDITED_BRANCH")
    if not branch:
        raise AuditError("AUDITED_BRANCH is not set")
    baseline = env.get("AUDIT_BASELINE") or BASELINE_COMMIT
    source_baseline = env.get("AUDIT_SOURCE_BASELINE") or MAIN_SOURCE_BASELINE
    for base in [baseline, source_baseline] if branch == "main" else [baseline]:
        if not ok(["git", "cat-file", "-e", f"{base}^{{commit}}"]):
            raise AuditError(f"the baseline {base} is not in this clone (a shallow checkout? fetch-depth: 0)")
        if not ok(["git", "merge-base", "--is-ancestor", base, "HEAD"]):
            raise AuditError(f"the baseline {base} is not an ancestor of HEAD: the branch was rewritten")
    shas, rewritten = commits_to_audit(baseline, time.time() if now is None else now, args or None, cmd, ok)
    findings = []
    if rewritten:
        findings.append(finding(rewritten, "the branch was rewritten: the push does not contain the previous tip", cmd))
    for sha in shas:
        reason = audit_commit(repo, owner, sha, get)
        if reason:
            findings.append(finding(sha, reason, cmd))
    if branch == "main":
        # No window: main takes few merges, and a finding must stay until the baseline is moved past it.
        for sha in cmd(["git", "rev-list", "--first-parent", "HEAD", "--not", source_baseline]).split():
            reason = audit_source(repo, sha, get)
            if reason:
                findings.append(finding(sha, reason, cmd))
    log(f"audited {len(shas)} commit(s) after {baseline[:12]}")
    return findings


def parse_findings(text):
    lines = [line for line in text.splitlines() if line.strip()]
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 3 or not _SHA.fullmatch(fields[0]):
            raise AuditError(f"not a finding line: {clean(line)!r}")
    return lines


LIST_HEADER = "| Commit | Author | Why |"


def issue_body(findings, branch):
    rows = []
    for line in findings:
        sha, author, reason = line.split("\t")
        rows.append(f"| `{sha}` | {clean(author)} | {clean(reason)} |")
    return "\n".join([
        (f"The audit of `{branch}` (`.github/scripts/audit_main_commits.py`) found commits that are neither signed "
         "and verified by the owner, nor signed and part of a merged pull request into `main` or `Preview`, or that "
         "`main` took other than by merging a pull request from `Preview`:"),
        "",
        LIST_HEADER,
        "|---|---|---|",
        *rows,
        "",
        (f"**Someone may have pushed to `{branch}` past the \"{RULESETS[branch]}\" ruleset.** "
         "Check that the ruleset is still active with no bypass, look at what each commit changed, revert what is not yours, and review "
         "the audit log, deploy keys, tokens and workflow runs since. Then move `BASELINE_COMMIT` (and "
         "`MAIN_SOURCE_BASELINE`, for how `main` took a commit) in the script past the reviewed commits; a changed list is added as a comment, and "
         "this issue closes on the next clean run."),
    ])


def open_issue_number(title, cmd=run):
    issues = json.loads(cmd(["gh", "issue", "list", "--state", "open", "--limit", "100",
                             "--search", f'in:title "{title}"', "--json", "number,title"]))
    return next((str(i["number"]) for i in issues if i["title"] == title), None)


def audited_tip_is_current(env, cmd=run):
    """True if the audited commit (AUDITED_SHA) is still the branch's tip, or if none is given.

    Push runs are never queued behind each other (a newer pending run would replace an older one and lose
    its pushed range), so they may finish out of order. Only the run that audited the current tip may
    close an issue; any run may add its findings to it, and none edits what another one wrote. As the branch
    can move while a run reports, close_issue and keep_open below check again after they act and err towards
    an open issue.
    """
    sha = env.get("AUDITED_SHA", "")
    if not sha:
        return True
    if not _SHA.fullmatch(sha):
        raise AuditError(f"AUDITED_SHA must be a full commit SHA, not {sha!r}")
    repo, _ = repo_from_env(env)
    return cmd(["gh", "api", f"repos/{repo}/commits/{branch_from_env(env)}", "--jq", ".sha"]).strip() == sha


def close_issue(number, comment, env, cmd=run):
    """Close the issue; reopen it if the branch moved on meanwhile (the run of the new tip may have just
    written to it, and a newer run closes it again when that run is clean). Errs towards open."""
    cmd(["gh", "issue", "close", number, "--comment", comment])
    if audited_tip_is_current(env, cmd):
        log(f"closed issue #{number}")
        return
    cmd(["gh", "issue", "reopen", number, "--comment",
         "Reopened: the branch moved on while this run closed the issue; the audit of the new tip decides."])
    log(f"the branch moved on while closing issue #{number}: reopened it")


def keep_open(number, cmd=run):
    """Reopen the issue if a clean run closed it while this run, which has findings, wrote to it."""
    if cmd(["gh", "issue", "view", number, "--json", "state", "--jq", ".state"]).strip() != "OPEN":
        cmd(["gh", "issue", "reopen", number, "--comment",
             "Reopened: a run closed this issue while another one still had findings for it."])
        log(f"reopened issue #{number}")


def latest_list(number, cmd=run):
    """The issue's newest list of findings: its body, or the last comment by the workflow that holds one."""
    posts = json.loads(cmd(["gh", "issue", "view", number, "--json", "body,comments"]))
    lists = [c["body"] for c in posts["comments"]
             if (c.get("author") or {}).get("login") == "github-actions" and LIST_HEADER in c["body"]]
    return lists[-1] if lists else posts["body"]


def report(text, env, cmd=run):
    """Keep the issue in step with the findings; return the exit code."""
    findings = parse_findings(text)
    branch, run_url = branch_from_env(env), env.get("RUN_URL", "")
    current = audited_tip_is_current(env, cmd)
    if not current:
        log(f"{branch} has moved on since this run's commit: only a newer run may close the issues")
    failed_issue = open_issue_number(failed_issue_title(branch), cmd)
    if failed_issue and current:
        close_issue(failed_issue, f"The audit ran to the end again. {run_url}".strip(), env, cmd)
    existing = open_issue_number(issue_title(branch), cmd)
    if not findings:
        if existing and current:
            close_issue(existing, f"Clean again: every audited commit on {branch} is allowed. {run_url}".strip(),
                        env, cmd)
        log("no finding")
        return 0
    body = issue_body(findings, branch)
    if not existing:
        cmd(["gh", "issue", "create", "--title", issue_title(branch), "--body-file", "-"], body)
    elif body.strip() not in latest_list(existing, cmd).replace("\r\n", "\n"):
        # Always a comment, never an edit of the list: the branch may have moved since `current` was read, and a
        # newer run may already have written its findings.
        audited = f"commit `{env['AUDITED_SHA']}`" if env.get("AUDITED_SHA") else f"`{branch}`"
        note = f"The findings changed. The audit of {audited} found:\n\n{body}\n\n{run_url}".strip()
        cmd(["gh", "issue", "comment", existing, "--body-file", "-"], note)
    else:
        log(f"issue #{existing} already lists these findings")
    if existing:
        keep_open(existing, cmd)
    shas = " ".join(line.split("\t", 1)[0] for line in findings)
    print(f"::error::{len(findings)} unexpected commit(s) on {branch}: {shas}")
    return 1


def failed(env, cmd=run):
    branch, run_url = branch_from_env(env), env.get("RUN_URL") or "(no run link)"
    existing = open_issue_number(failed_issue_title(branch), cmd)
    if existing:
        cmd(["gh", "issue", "comment", existing, "--body", f"Failed again: {run_url}"])
        return
    body = "\n".join([
        (f"The audit of `{branch}` (`.github/scripts/audit_main_commits.py`, run by `audit-main.yml`) failed before "
         f"it finished, so the commits on `{branch}` were not checked: {run_url}"),
        "",
        (f"Read the run's log. An API error or an outage: run *Audit main and Preview* on `{branch}` again. "
         f"*the baseline ... is not an ancestor of HEAD* or *is not in this clone*: `{branch}` was rewritten or the baseline moved; treat a "
         "rewrite like a finding. This issue closes on the next run that finishes."),
    ])
    cmd(["gh", "issue", "create", "--title", failed_issue_title(branch), "--body-file", "-"], body)


def main(argv, env=None, stdin=None):
    env = os.environ if env is None else env
    command = argv[1] if len(argv) > 1 else ""
    try:
        if command == "audit":
            for line in audit(argv[2:], env):
                print(line)
            return 0
        if command == "report" and len(argv) == 2:
            repo_from_env(env)
            return report((stdin or sys.stdin).read(), env)
        if command == "failed" and len(argv) == 2:
            repo_from_env(env)
            failed(env)
            return 0
        raise AuditError("usage: audit_main_commits.py audit [BEFORE AFTER] | report | failed")
    except AuditError as error:
        # stderr: the workflow captures stdout as the findings, which would swallow this.
        print(f"::error::{error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
