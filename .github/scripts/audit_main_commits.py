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
            pushed straight onto the other is not a finding. A pull request into main counts only if it
            came from this repository's Preview branch (or was merged before SOURCE_RULE_SINCE): the
            required check "Only Preview into main" refuses any other, and this shows if one got past it.

Anything else is a finding. This is detection, not prevention: whoever can push to the branch can also
change this script and its workflow.

Usage: audit_main_commits.py audit [BEFORE AFTER]
       audit_main_commits.py report < findings
       audit_main_commits.py failed
Env:   GH_REPO         owner/repo (required)
       GH_TOKEN        contents, pull-requests: read for audit; issues: write for report and failed
       AUDITED_BRANCH  main or Preview, whose issues to keep (required for report and failed)
       AUDITED_SHA     the audited commit, for report (optional; see audited_tip_is_current)
       RUN_URL         the run, linked from the issue (optional)
       AUDIT_BASELINE  TESTS ONLY: replaces BASELINE_COMMIT

audit:  run in a full clone with HEAD on the branch. Checks, newest first and once each: every commit after the
        baseline committed in the last WINDOW_DAYS days, the newest MIN_COMMITS whatever their dates (a
        back-dated commit is still checked) and, given a pushed range, every commit in BEFORE..AFTER (and a
        finding if AFTER does not contain BEFORE: a rewritten branch). Prints one finding per line,
        "<sha>\\t<author>\\t<reason>", on stdout; nothing when all is well.
report: reads those lines on stdin and keeps one issue per branch in step, found by its exact title: opened when
        there are findings, its body replaced (and a comment added) when they change, closed with a
        comment when there are none. Exits 1 on findings. Also closes the issue `failed` opens.
failed: the audit itself failed (an API error, a missing baseline, a rewritten branch), so nothing
        was checked: opens the issue "The audit of <branch> failed", or comments on it if it is already open.
Exit:   0 = clean, 1 = findings, 2 = the audit could not run.
"""

import json
import os
import re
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
# main takes pull requests from Preview only since this time; older ones came from any branch.
SOURCE_RULE_SINCE = "2026-12-27T01:00:00Z"
ZERO_SHA = "0" * 40
PAGE_SIZE = 100

_SHA = re.compile(r"[0-9a-f]{40}")
_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


class AuditError(Exception):
    """The audit could not run to the end."""


def run(args, stdin=None):
    """Run a command and return its stdout; AuditError if it fails."""
    result = subprocess.run(args, input=stdin, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise AuditError(f"{' '.join(args[:3])} failed: {result.stderr.strip()[:300]}")
    return result.stdout


def succeeds(args):
    """True if the command exits 0."""
    return subprocess.run(args, capture_output=True, check=False).returncode == 0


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


def from_preview(repo, pull):
    """True if a merged pull request into main came from this repository's Preview, or predates that rule."""
    head = pull.get("head") or {}
    source = (head.get("repo") or {}).get("full_name")
    return pull["merged_at"] < SOURCE_RULE_SINCE or (source == repo and head.get("ref") == "Preview")


def audit_commit(repo, owner, sha, get=api):
    """Return why a commit is a finding, or None if it is allowed."""
    commit = get(f"repos/{repo}/commits/{sha}")
    verification = (commit.get("commit") or {}).get("verification") or {}
    login = (commit.get("committer") or {}).get("login")
    if verification.get("verified") is not True:
        return f"no verified signature (GitHub: {verification.get('reason') or 'unknown'})"
    if login == owner:
        return None
    pulls = get(f"repos/{repo}/commits/{sha}/pulls?per_page={PAGE_SIZE}")
    if len(pulls) >= PAGE_SIZE:
        raise AuditError(f"{sha} is in {PAGE_SIZE}+ pull requests; the audit reads one page")
    merged = [(p, (p.get("base") or {}).get("ref")) for p in pulls if p.get("merged_at")]
    if any(base == "Preview" or (base == "main" and from_preview(repo, p)) for p, base in merged):
        return None
    if any(base == "main" for _, base in merged):
        return "part of a pull request merged into main that did not come from Preview"
    return (f"signed and verified, committed by {login or '(no GitHub account)'}, "
            f"but not part of a merged pull request into {' or '.join(RULESETS)}")


def audit(args, env, now=None, cmd=run, ok=succeeds, get=api):
    """Return the finding lines."""
    repo, owner = repo_from_env(env)
    if len(args) not in (0, 2):
        raise AuditError("usage: audit_main_commits.py audit [BEFORE AFTER]")
    if args and not all(_SHA.fullmatch(a) for a in args):
        raise AuditError("the pushed range must be two full SHAs")
    baseline = env.get("AUDIT_BASELINE") or BASELINE_COMMIT
    if not ok(["git", "cat-file", "-e", f"{baseline}^{{commit}}"]):
        raise AuditError(f"the baseline {baseline} is not in this clone (a shallow checkout? fetch-depth: 0)")
    if not ok(["git", "merge-base", "--is-ancestor", baseline, "HEAD"]):
        raise AuditError(f"the baseline {baseline} is not an ancestor of HEAD: the branch was rewritten")
    shas, rewritten = commits_to_audit(baseline, time.time() if now is None else now, args or None, cmd, ok)
    findings = []
    if rewritten:
        findings.append(finding(rewritten, "the branch was rewritten: the push does not contain the previous tip", cmd))
    for sha in shas:
        reason = audit_commit(repo, owner, sha, get)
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


def issue_body(findings, branch):
    rows = []
    for line in findings:
        sha, author, reason = line.split("\t")
        rows.append(f"| `{sha}` | {clean(author)} | {clean(reason)} |")
    return "\n".join([
        (f"The audit of `{branch}` (`.github/scripts/audit_main_commits.py`) found commits that are neither signed "
         "and verified by the owner, nor signed and part of a merged pull request into `Preview`, or from `Preview` into `main`:"),
        "",
        "| Commit | Author | Why |",
        "|---|---|---|",
        *rows,
        "",
        (f"**Someone may have pushed to `{branch}` past the \"{RULESETS[branch]}\" ruleset.** "
         "Check that the ruleset is still active with no bypass, look at what each commit changed, revert what is not yours, and review "
         "the audit log, deploy keys, tokens and workflow runs since. Then move `BASELINE_COMMIT` in the "
         "script past the reviewed commits; this issue closes on the next clean run."),
    ])


def open_issue_number(title, cmd=run):
    issues = json.loads(cmd(["gh", "issue", "list", "--state", "open", "--limit", "100",
                             "--search", f'in:title "{title}"', "--json", "number,title"]))
    return next((str(i["number"]) for i in issues if i["title"] == title), None)


def audited_tip_is_current(env, cmd=run):
    """True if the audited commit (AUDITED_SHA) is still the branch's tip, or if none is given.

    Push runs are never queued behind each other (a newer pending run would replace an older one and lose
    its pushed range), so they may finish out of order. Only the run that audited the current tip may
    close an issue or rewrite its list; an older one can only add to it. As the branch can move while a run
    reports, close_issue and keep_open below check again after they act and err towards an open issue.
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


def report(text, env, cmd=run):
    """Keep the issue in step with the findings; return the exit code."""
    findings = parse_findings(text)
    branch, run_url = branch_from_env(env), env.get("RUN_URL", "")
    current = audited_tip_is_current(env, cmd)
    if not current:
        log(f"{branch} has moved on since this run's commit: a newer run closes or rewrites the issues")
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
    elif not current:
        note = f"An older run also found:\n\n{body}\n\n{run_url}"
        cmd(["gh", "issue", "comment", existing, "--body-file", "-"], note)
    elif cmd(["gh", "issue", "view", existing, "--json", "body", "--jq", ".body"]).strip() != body.strip():
        cmd(["gh", "issue", "edit", existing, "--body-file", "-"], body)
        cmd(["gh", "issue", "comment", existing, "--body",
             f"The findings changed; the list above is updated. {run_url}".strip()])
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
